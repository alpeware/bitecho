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
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.fressian :as fressian]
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

(defn- diag-fx
  ([code detail] (diag-fx code :error detail))
  ([code severity detail]
   (merge {:fx/type :fx/diagnose
           :code code
           :severity severity}
          detail)))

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

(defn- valid-asset-id?
  [a]
  (or (= :ECHO a)
      (and (vector? a)
           (= 2 (count a))
           (valid-hex-64? (first a))
           (keyword? (second a)))))

(defn- normalize-asset-id
  [a]
  (if (and (vector? a) (= 2 (count a)) (string? (first a)))
    [(str/lower-case (str/trim (first a))) (second a)]
    a))

(defn- valid-scalar-meta-val?
  [v]
  (or (nil? v) (boolean? v) (keyword? v)
      (and (integer? v) (<= (- max-safe-int) (long v) max-safe-int))
      (and (string? v) (<= (count v) 128))))

(defn- valid-meta-map?
  [m]
  (and (map? m)
       (<= (count m) default-max-meta-keys)
       (every? (fn [[k v]] (and (keyword? k) (valid-scalar-meta-val? v))) m)))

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
  (derive-cell-id {:network-uri (:network-uri sh)
                   :network-genesis-cid (:network-genesis-cid sh)
                   :origin-kind ok
                   :origin-id oid
                   :shadow-rev rev}))

(defn init-shadow-state
  "Initializes an ephemeral `[:cell-shadow]` state slice (`0` atoms, `0` I/O)."
  ([] (init-shadow-state {}))
  ([opts]
   {:schema-version 1
    :mode (if (contains? valid-modes (:mode opts)) (:mode opts) :shadow-read-only)
    :network-uri (str (or (:network-uri opts) "devnet.bitecho.org"))
    :network-genesis-cid (str/lower-case (str (or (:network-genesis-cid opts) "")))
    :max-active-cells-per-principal (sh-long opts :max-active-cells-per-principal default-max-active-cells-per-principal)
    :max-active-cells-global (sh-long opts :max-active-cells-global default-max-active-cells-global)
    :max-nullifiers (sh-long opts :max-nullifiers default-max-nullifiers)
    :max-settled-cells (sh-long opts :max-settled-cells default-max-settled-cells)
    :cell-horizon-epochs (sh-long opts :cell-horizon-epochs default-cell-horizon-epochs)
    :nullifier-retain-epochs (sh-long opts :nullifier-retain-epochs default-nullifier-retain-epochs)
    :healthy? true
    :cells {}
    :by-origin {}
    :rev-by-origin {}
    :settled-cells {}
    :nullifiers {}
    :totals-by-origin {}
    :totals-by-custody {:bootstrap 0 :team 0 :partners 0 :ecosystem 0 :commercial 0}
    :burn-totals {:commercial-burn 0 :custody-burn 0 :sunset-burn 0}
    :divergence-count 0
    :conservation-error-count 0
    :puzzle-cid-drift-count 0
    :mirror-error-count 0
    :last-verified-epoch -1}))

;; =============================================================================
;; Internal Accounting Helpers
;; =============================================================================

(defn- latch-diag
  [sh code detail]
  (let [ck (get diag-counter-keys code)
        sh' (cond-> (assoc sh :healthy? false) ck (update ck (fnil inc 0)))]
    [sh' [(diag-fx code detail)]]))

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
    (valid-hex-64? puzzle-cid)
    {:ok? true :cid (normalize-hex-64 puzzle-cid)}

    (string? puzzle-source)
    (puzzle-ops/try-puzzle-cid puzzle-source {:strict? true})

    :else
    {:ok? false :error :cell-missing-puzzle-cid}))

(defn- record-consumed-cell
  "Moves `old-cell` out of `:cells`, inserts its nullifier & settled tombstone respecting caps.
   In `:shadow-read-only`/`:genesis-reserved`, saturation latches `:healthy? false` + `:fx/diagnose`
   without throwing; in `:active-cutover`, rejects fail-closed."
  [sh old-cell spend-kind spent-ep]
  (let [nf (derive-nullifier {:network-uri (:network-uri sh)
                              :network-genesis-cid (:network-genesis-cid sh)
                              :cell-id (:cell-id old-cell)
                              :spend-kind spend-kind
                              :spent-epoch spent-ep})
        nf-map (:nullifiers sh)
        sc-map (:settled-cells sh)
        max-nf (sh-long sh :max-nullifiers default-max-nullifiers)
        max-sc (sh-long sh :max-settled-cells default-max-settled-cells)
        retain (sh-long sh :nullifier-retain-epochs default-nullifier-retain-epochs)
        active-cutover? (= :active-cutover (:mode sh))]
    (cond
      (contains? nf-map nf)
      (let [[sh' fx'] (latch-diag sh :cell-double-spend-nullifier {:cell-id (:cell-id old-cell) :nullifier nf})]
        {:ok? false :state sh' :effects fx'})

      (and (>= (count nf-map) max-nf)
           (every? (fn [[_ ep]] (< (- (long spent-ep) (long ep)) retain)) nf-map))
      (let [[sh' fx'] (latch-diag sh :cell-nullifier-window-saturated
                                  {:nullifier-count (count nf-map) :max-nullifiers max-nf :epoch spent-ep})]
        {:ok? (not active-cutover?) :saturated? true :state sh' :effects fx' :nullifier nf})

      :else
      (let [settled-status (case spend-kind
                             :release :released
                             :refund :refunded
                             :claim :claimed
                             :sunset-burn :sunset-burned
                             :spent)
            consumed (assoc old-cell
                            :status settled-status
                            :nullifier nf
                            :spent-epoch (long spent-ep))
            sc-sat? (>= (count sc-map) max-sc)
            sh1 (-> sh
                    (update :cells dissoc (:cell-id old-cell))
                    (update :by-origin dissoc [(:origin-kind old-cell) (:origin-id old-cell)])
                    (add-cell-totals old-cell (- (long (:amount old-cell))))
                    (assoc-in [:nullifiers nf] (long spent-ep))
                    (cond-> (not sc-sat?)
                      (assoc-in [:settled-cells (:cell-id old-cell)] consumed)))]
        (if sc-sat?
          (let [[sh2 fx2] (latch-diag sh1 :cell-settled-cap-exceeded
                                      {:settled-count (count sc-map) :max-settled-cells max-sc})]
            {:ok? (not active-cutover?) :saturated? true :state sh2 :effects fx2 :nullifier nf})
          {:ok? true :state sh1 :effects [] :nullifier nf})))))

(defn- record-burn-totals
  [sh old-cell spend-kind burn-amt]
  (let [b (long (or burn-amt 0))]
    (if (<= b 0)
      sh
      (cond
        (= :sunset-burn spend-kind)
        (update-in sh [:burn-totals :sunset-burn] (fnil + 0) b)

        (some? (:custody-bucket old-cell))
        (update-in sh [:burn-totals :custody-burn] (fnil + 0) b)

        :else
        (update-in sh [:burn-totals :commercial-burn] (fnil + 0) b)))))

;; =============================================================================
;; Core Shadow Transition Reducer (O(1) per touched entity)
;; =============================================================================

(defn- apply-lock-op
  [sh {:keys [origin-kind origin-id owner amount asset-id custody-bucket
              seq epoch expires-epoch chartered? meta] :as op-map}]
  (let [eff-asset (normalize-asset-id (if (some? asset-id) asset-id :ECHO))
        eff-meta (or meta {})
        eff-owner (or owner "")
        p-res (resolve-puzzle-cid op-map)
        max-per-owner (sh-long sh :max-active-cells-per-principal default-max-active-cells-per-principal)
        max-global (sh-long sh :max-active-cells-global default-max-active-cells-global)]
    (cond
      (not (contains? valid-origin-kinds origin-kind))
      (latch-diag sh :cell-invalid-origin-kind {:origin-kind origin-kind})

      (not (and (string? origin-id) (not (str/blank? origin-id))))
      (latch-diag sh :cell-invalid-origin-id {:origin-kind origin-kind :origin-id origin-id})

      (not (valid-asset-id? eff-asset))
      (latch-diag sh :cell-invalid-asset-id {:asset-id asset-id})

      (not (safe-nonneg-int? amount))
      (latch-diag sh :cell-invalid-amount {:amount amount})

      (not (contains? valid-custody-buckets custody-bucket))
      (latch-diag sh :cell-invalid-custody-bucket {:custody-bucket custody-bucket})

      (not (valid-meta-map? eff-meta))
      (latch-diag sh :cell-meta-bound-exceeded {:meta-keys (when (map? eff-meta) (count eff-meta))})

      (not (:ok? p-res))
      (latch-diag sh (if (= :sci-runtime-not-loaded (:error p-res))
                       :cell-shadow-sci-unloaded
                       :cell-shadow-puzzle-cid-drift)
                  {:origin-kind origin-kind :origin-id origin-id :error (:error p-res)})

      (contains? (:by-origin sh) [origin-kind origin-id])
      (latch-diag sh :cell-origin-already-live {:origin-kind origin-kind :origin-id origin-id})

      (or (>= (count (:cells sh)) max-global)
          (and (string? eff-owner) (not (str/blank? eff-owner))
               (>= (active-count-for-owner sh eff-owner) max-per-owner)))
      (latch-diag sh :cell-active-cap-exceeded
                  {:origin-kind origin-kind :origin-id origin-id :owner eff-owner
                   :active-global (count (:cells sh)) :max-global max-global})

      :else
      (let [okey [origin-kind origin-id]
            rev (if (contains? (:rev-by-origin sh) okey)
                  (inc (long (get-in sh [:rev-by-origin okey])))
                  0)
            cid (cell-id-for sh origin-kind origin-id rev)
            cell {:entity/type :economy/cell
                  :cell-id cid
                  :origin-kind origin-kind
                  :origin-id origin-id
                  :owner eff-owner
                  :amount (long amount)
                  :asset-id eff-asset
                  :puzzle-cid (:cid p-res)
                  :custody-bucket custody-bucket
                  :seq (long (or seq 1))
                  :shadow-rev rev
                  :epoch (long (or epoch 0))
                  :expires-epoch (when (some? expires-epoch) (long expires-epoch))
                  :status :live
                  :nullifier nil
                  :spent-epoch nil
                  :chartered? (boolean chartered?)
                  :meta eff-meta}
            sh' (-> sh
                    (assoc-in [:cells cid] cell)
                    (assoc-in [:by-origin okey] cid)
                    (assoc-in [:rev-by-origin okey] rev)
                    (add-cell-totals cell (long amount)))]
        [sh' []]))))

(defn- apply-consume-op
  [sh {:keys [origin-kind origin-id spend-kind released-net burn-amount epoch]}]
  (let [okey [origin-kind origin-id]
        cid (get-in sh [:by-origin okey])
        old-cell (when cid (get-in sh [:cells cid]))
        net-raw (nil->0 released-net)
        burn-raw (nil->0 burn-amount)]
    (cond
      (not (and (string? origin-id) (not (str/blank? origin-id))))
      (latch-diag sh :cell-invalid-origin-id {:origin-kind origin-kind :origin-id origin-id})

      (nil? old-cell)
      (latch-diag sh :cell-shadow-divergence {:reason :missing-live-cell :origin-kind origin-kind :origin-id origin-id})

      (and (= :vault origin-kind) (= :refund spend-kind))
      (latch-diag sh :cell-vault-refund-forbidden {:origin-id origin-id})

      (or (not (safe-nonneg-int? net-raw))
          (not (safe-nonneg-int? burn-raw)))
      (latch-diag sh :cell-invalid-amount {:origin-kind origin-kind :origin-id origin-id
                                           :released-net released-net :burn-amount burn-amount})

      :else
      (let [in-amt (long (:amount old-cell))
            net-amt (long net-raw)
            b-amt (long burn-raw)]
        (if (not= in-amt (+ net-amt b-amt))
          (latch-diag sh :cell-shadow-conservation-mismatch
                      {:origin-kind origin-kind :origin-id origin-id :in in-amt :net net-amt :burn b-amt})
          (let [cres (record-consumed-cell sh old-cell (or spend-kind :release) (long (or epoch 0)))]
            (if (or (:saturated? cres) (not (:ok? cres)))
              [(:state cres) (:effects cres)]
              [(record-burn-totals (:state cres) old-cell spend-kind b-amt) (:effects cres)])))))))

(defn- apply-relock-op
  [sh {:keys [origin-kind origin-id spend-kind new-amount released-net burn-amount
              gross-delta validator-credit seq epoch next-puzzle-cid]}]
  (let [okey [origin-kind origin-id]
        cid (get-in sh [:by-origin okey])
        old-cell (when cid (get-in sh [:cells cid]))
        net-raw (nil->0 released-net)
        burn-raw (nil->0 burn-amount)
        vcred-raw (nil->0 validator-credit)]
    (cond
      (not (and (string? origin-id) (not (str/blank? origin-id))))
      (latch-diag sh :cell-invalid-origin-id {:origin-kind origin-kind :origin-id origin-id})

      (nil? old-cell)
      (latch-diag sh :cell-shadow-divergence {:reason :missing-live-cell :origin-kind origin-kind :origin-id origin-id})

      (or (not (safe-nonneg-int? new-amount))
          (not (safe-nonneg-int? net-raw))
          (not (safe-nonneg-int? burn-raw))
          (not (safe-nonneg-int? vcred-raw))
          (and (some? gross-delta) (not (safe-nonneg-int? gross-delta))))
      (latch-diag sh :cell-invalid-amount {:new-amount new-amount :released-net released-net
                                           :burn-amount burn-amount :gross-delta gross-delta
                                           :validator-credit validator-credit})

      (and (some? next-puzzle-cid) (nil? (normalize-hex-64 next-puzzle-cid)))
      (latch-diag sh :cell-shadow-puzzle-cid-drift {:origin-kind origin-kind :origin-id origin-id
                                                    :next-puzzle-cid next-puzzle-cid})

      ;; L2: Voucher-channel gross delta d = released-net + burn-amount; enforce overflow-free 25/0 floor!
      (and (= :voucher-channel origin-kind)
           (= :voucher-settle spend-kind)
           (let [net-amt (long net-raw)
                 b-amt (long burn-raw)
                 eff-gross (if (some? gross-delta) (long gross-delta) (+ net-amt b-amt))]
             (or (pos? (long vcred-raw))
                 (not= eff-gross (+ net-amt b-amt))
                 (not (voucher-burn-floor-met? b-amt eff-gross)))))
      (latch-diag sh :cell-voucher-burn-floor-violated
                  {:origin-id origin-id :gross-delta gross-delta :burn burn-amount :validator-credit validator-credit})

      :else
      (let [in-amt (long (:amount old-cell))
            out-amt (long new-amount)
            net-amt (long net-raw)
            b-amt (long burn-raw)]
        (if (not= in-amt (+ out-amt net-amt b-amt))
          (latch-diag sh :cell-shadow-conservation-mismatch
                      {:origin-kind origin-kind :origin-id origin-id
                       :in in-amt :out out-amt :net net-amt :burn b-amt})
          (let [cres (record-consumed-cell sh old-cell (or spend-kind :spend) (long (or epoch 0)))]
            (if (or (:saturated? cres) (not (:ok? cres)))
              [(:state cres) (:effects cres)]
              (let [sh1 (record-burn-totals (:state cres) old-cell spend-kind b-amt)]
                (if (zero? out-amt)
                  [sh1 (:effects cres)]
                  (let [next-rev (inc (long (get-in sh1 [:rev-by-origin okey] (:shadow-rev old-cell))))
                        next-cid (cell-id-for sh1 origin-kind origin-id next-rev)
                        next-p (if (some? next-puzzle-cid)
                                 (normalize-hex-64 next-puzzle-cid)
                                 (:puzzle-cid old-cell))
                        new-cell (assoc old-cell
                                        :cell-id next-cid
                                        :amount out-amt
                                        :puzzle-cid next-p
                                        :seq (long (if (some? seq) seq (:seq old-cell)))
                                        :shadow-rev next-rev
                                        :epoch (long (or epoch (:epoch old-cell)))
                                        :status :live
                                        :nullifier nil
                                        :spent-epoch nil)
                        sh2 (-> sh1
                                (assoc-in [:cells next-cid] new-cell)
                                (assoc-in [:by-origin okey] next-cid)
                                (assoc-in [:rev-by-origin okey] next-rev)
                                (add-cell-totals new-cell out-amt))]
                    [sh2 (:effects cres)]))))))))))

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
  (let [boot-cells (filterv #(and (= :live (:status %))
                                  (= :bootstrap (:custody-bucket %)))
                            (vals (:cells sh)))]
    (reduce
     (fn [[acc-sh acc-fx] c]
       (let [okey [(:origin-kind c) (:origin-id c)]
             cres (record-consumed-cell acc-sh c :sunset-burn (long current-epoch))
             sh1 (if (:ok? cres)
                   (-> (record-burn-totals (:state cres) c :sunset-burn (:amount c))
                       (update-in [:rev-by-origin okey] (fnil inc 0)))
                   (:state cres))]
         [sh1 (into acc-fx (:effects cres))]))
     [sh []]
     boot-cells)))

;; =============================================================================
;; Bounded Pruning & Parity Verification
;; =============================================================================

(defn prune-shadow-state
  "Prunes settled cells older than `:cell-horizon-epochs` (`168`) and nullifiers older
   than `:nullifier-retain-epochs` (`>= max(72, 168)`). NEVER prunes `:live` cells."
  [sh current-epoch]
  (let [cur-ep (long (or current-epoch 0))
        c-hor (sh-long sh :cell-horizon-epochs default-cell-horizon-epochs)
        n-ret (max default-nullifier-retain-epochs (sh-long sh :nullifier-retain-epochs default-nullifier-retain-epochs))
        settled' (into {} (filter (fn [[_ c]] (< (- cur-ep (sh-long c :spent-epoch cur-ep)) c-hor))) (:settled-cells sh))
        nullifiers' (into {} (filter (fn [[_ ep]] (< (- cur-ep (long ep)) n-ret))) (:nullifiers sh))]
    (assoc sh :settled-cells settled' :nullifiers nullifiers')))

(def ^:private mirrored-origin-kinds
  [:escrow :bounty-escrow :vault :htlc :voucher-channel])

(def ^:private legacy-default-puzzle-cids
  (into {} (map (fn [ok] [ok (sha256-canonical-hex ["bitecho-legacy-lock-puzzle-v1" (name ok)])])) valid-origin-kinds))

(defn- legacy-submap
  [st ok]
  (or (case ok
        :escrow (:escrows st)
        :bounty-escrow (:bounty-escrows st)
        :vault (:vaults st)
        :htlc (let [cands (keep #(let [m (get-in st %)] (when (map? m) m))
                                [[:htlcs] [:htlc-ledger :htlcs] [:bridge/htlc :htlcs] [:durable :bridge/htlc :htlcs]])]
                (or (some #(when (seq %) %) cands) (first cands)))
        :voucher-channel (get-in st [:rollup-ledger :escrows])
        nil)
      {}))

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

(defn- extract-legacy-entry
  ([ok raw default-ep] (extract-legacy-entry ok raw default-ep nil nil))
  ([ok raw default-ep oid chartered-vaults]
   (when (map? raw)
     (let [[live? amt owner cb asset meta-raw]
           (case ok
             :escrow (let [a (long (or (:amount raw) 0))]
                       [(and (= :locked (:status raw)) (>= a 0)) a (some raw [:payer :depositor :sender]) nil nil
                        {:receiver (:receiver raw) :deliverable-hash (:deliverable-hash raw)}])
             :bounty-escrow (let [a (long (or (some raw [:gross-amount :reward-amount :amount]) 0))]
                              [(and (#{:open :locked} (:status raw)) (>= a 0)) a (some raw [:maintainer-pubkey :creator :owner]) nil nil
                               {:gross-amount a :solver (some raw [:solver :builder-pubkey])}])
             :vault (let [a (long (or (:balance raw) 0)) c (:custody-bucket raw) vc (when (valid-custody-buckets c) c)]
                      [(and (not (#{:dissolved :sunset-burned} (:status raw))) (pos? a)) a (some raw [:owner-principal-id :payer :entity-uri :owner]) vc nil
                       {:entity-uri (:entity-uri raw) :threshold (:threshold raw) :custody-bucket vc}])
             :htlc (let [a (long (or (:amount raw) 0))]
                     [(and (= :locked (:status raw)) (>= a 0)) a (some raw [:sender :owner]) nil
                      (normalize-asset-id (or (:asset-id raw) :ECHO))
                      {:receiver (:receiver raw) :hashlock (:hashlock raw)}])
             :voucher-channel (let [rem-a (max 0 (- (long (or (:cap raw) 0)) (long (or (:spent raw) 0))))]
                                [(and (not (:refunded? raw)) (= :ECHO (or (:asset-id raw) :ECHO)) (pos? rem-a))
                                 rem-a (some raw [:payer :owner :depositor]) nil nil
                                 {:provider (:provider raw) :subnet-id (:subnet-id raw)}])
             nil)
           exp-raw (some raw [:timelock-epoch :expires-epoch :expiry-epoch])
           chartered? (and (= :vault ok)
                           (boolean (or (:chartered? raw)
                                        (and (set? chartered-vaults)
                                             (or (contains? chartered-vaults oid)
                                                 (contains? chartered-vaults (str oid)))))))]
       (when (some? amt)
         {:live? (boolean live?)
          :amount amt
          :asset-id (or asset :ECHO)
          :status (:status raw)
          :owner (str (or owner ""))
          :custody-bucket cb
          :chartered? chartered?
          :burn-amount (if (#{:escrow :bounty-escrow} ok)
                         (long (or (:take-amount raw) (:protocol-take raw) 0))
                         0)
          :meta (sanitize-meta-map meta-raw)
          :puzzle-cid (or (normalize-hex-64 (:puzzle-cid raw))
                          (if (= :htlc ok)
                            (when (:hashlock raw) puzzle-ops/standard-htlc-cid-hex)
                            (normalize-hex-64 (:puzzle-hash raw)))
                          (legacy-default-puzzle-cids ok))
          :epoch (long (or (:created-epoch raw) (:epoch raw) default-ep 0))
          :expires-epoch (when (some? exp-raw) (long exp-raw))})))))

(defn- state-epoch
  [st d]
  (long (or (:epoch st) (get-in st [:durable :bridge/config :current-epoch]) d)))

(defn verify-shadow-parity
  "Compares Cell-Shadow per-`[origin-kind asset-id]` locked totals against all 5 legacy locked-value
   maps (`:escrows`, `:bounty-escrows`, `:vaults`, `:htlcs`/`:htlc-ledger`/`:bridge/htlc`,
   `[:rollup-ledger :escrows]`) across every asset present in either legacy state or `:totals-by-origin`.
   Emits counted `:fx/diagnose` `:cell-shadow-divergence` and latches `:healthy? false` on any mismatch."
  [sh legacy-state]
  (let [ch-set (or (:chartered-vaults legacy-state) #{})
        leg-totals (reduce (fn [acc ok]
                             (reduce-kv (fn [m k v]
                                          (let [i (extract-legacy-entry ok v 0 k ch-set)]
                                            (if (and i (:live? i))
                                              (update m [ok (or (:asset-id i) :ECHO)] (fnil + 0) (long (:amount i)))
                                              m)))
                                        acc (legacy-submap legacy-state ok)))
                           {} mirrored-origin-kinds)
        shad-totals (or (:totals-by-origin sh) {})
        diffs (keep (fn [[ok asset :as k]]
                      (let [leg (long (get leg-totals k 0))
                            shad (long (get shad-totals k 0))]
                        (when (not= leg shad)
                          {:origin-kind ok :asset-id asset :legacy leg :shadow shad})))
                    (into (set (keys leg-totals)) (keys shad-totals)))]
    (if (empty? diffs)
      [(assoc sh :last-verified-epoch (state-epoch legacy-state (:last-verified-epoch sh))) []]
      (latch-diag sh :cell-shadow-divergence {:diffs (vec diffs)}))))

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
        fail (fn [err detail] {:ok? false :error err :effects [(diag-fx err detail)]})]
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
               (let [new-id (derive-cell-id {:network-uri n-uri
                                             :network-genesis-cid n-gen
                                             :origin-kind (:origin-kind c)
                                             :origin-id (:origin-id c)
                                             :shadow-rev (:shadow-rev c)})
                     c' (cond-> (assoc c :cell-id new-id)
                          rebase? (assoc :epoch 0
                                         :expires-epoch (when (some? (:expires-epoch c))
                                                          (let [e (long (:expires-epoch c))]
                                                            (if (< e pre-ep) 0 (max 1 (- e pre-ep)))))))]
                 [(assoc cm new-id c')
                  (assoc bm [(:origin-kind c) (:origin-id c)] new-id)]))
             [{} {}]
             (:cells sh))]
        {:ok? true
         :network-uri n-uri
         :network-genesis-cid n-gen
         :cells cells'
         :by-origin by-origin'
         :rev-by-origin (or (:rev-by-origin sh) {})
         :nullifiers {}
         :effects []}))))

;; =============================================================================
;; Wave 50 & Gate G-C2a: Hydration, Consensus Rehydration, O(1) Mirror & /statusz
;; =============================================================================

(defn- lock-op
  [ok oid info ep]
  (cond-> {:op :lock :origin-kind ok :origin-id (str oid) :owner (:owner info) :amount (:amount info)
           :asset-id (or (:asset-id info) :ECHO) :custody-bucket (:custody-bucket info)
           :chartered? (boolean (:chartered? info)) :meta (or (:meta info) {})
           :puzzle-cid (:puzzle-cid info) :epoch ep}
    (some? (:expires-epoch info)) (assoc :expires-epoch (:expires-epoch info))))

(defn- err-msg-str [e] #?(:clj (.getMessage ^Throwable e) :cljs (str e)))

(defn hydrate-shadow-from-legacy-state
  "Wave 50 / Gate G-C1B: Pure deterministic one-time hydration of all 5 currently locked legacy
   ledgers (`:escrows`, `:bounty-escrows`, `:vaults`, `:htlcs`/`:htlc-ledger`/`:bridge/htlc`,
   `[:rollup-ledger :escrows]`) into an ephemeral `[:cell-shadow]` slice, followed by
   `verify-shadow-parity`. Returns `[shadow-st fx-vec]`."
  ([legacy-state] (hydrate-shadow-from-legacy-state legacy-state nil))
  ([legacy-state opts]
   (try
     (let [ep (state-epoch legacy-state (or (:finalized-epoch legacy-state) 0))
           ch-set (or (:chartered-vaults legacy-state) #{})
           sh0 (init-shadow-state
                (merge {:mode :shadow-read-only
                        :network-uri (or (:network-uri opts) (:network-uri legacy-state) "devnet.bitecho.org")
                        :network-genesis-cid (or (:network-genesis-cid opts) (:network-genesis-cid legacy-state) "")}
                       (when (map? opts) opts)))
           [sh1 fx1]
           (reduce
            (fn [acc ok]
              (let [m (legacy-submap legacy-state ok)]
                (reduce (fn [[s fx] oid]
                          (let [info (extract-legacy-entry ok (m oid) ep oid ch-set)]
                            (if (and info (:live? info))
                              (let [[s' f'] (apply-shadow-op s (lock-op ok oid info (:epoch info)))]
                                [s' (into fx f')])
                              [s fx])))
                        acc (sort-by str (keys m)))))
            [sh0 []] mirrored-origin-kinds)
           [sh2 fx2] (verify-shadow-parity sh1 legacy-state)]
       [sh2 (into fx1 fx2)])
     (catch #?(:clj Throwable :cljs :default) e
       (latch-diag (init-shadow-state opts) :cell-shadow-mirror-error {:stage :hydrate :message (err-msg-str e)})))))

(defn rehydrate-shadow-from-consensus-cells
  "Gate G-C2a: Purely reconstructs `:cell-shadow` working indexes (`:by-origin`,
   `:totals-by-origin`, `:totals-by-custody`, `:burn-totals`, `:cells`, `:nullifiers`,
   `:rev-by-origin`, `:mode`) directly from persisted consensus `[:cells]`, `[:cell-nullifiers]`,
   and `[:rev-by-origin]` (for `:active-cutover` boot and `:receive-checkpoint`), then verifies
   `verify-shadow-parity` against dual-written legacy ledgers. Returns `[shadow-st fx-vec]`."
  ([state] (rehydrate-shadow-from-consensus-cells state nil))
  ([state opts]
   (try
     (let [mode (or (:mode opts) (:cell-shadow-mode state) (get-in state [:config :cell-shadow-mode]) :active-cutover)
           sh0 (assoc (init-shadow-state
                       (merge {:mode mode
                               :network-uri (or (:network-uri opts) (:network-uri state) (get-in state [:config :network-uri]) "devnet.bitecho.org")
                               :network-genesis-cid (or (:network-genesis-cid opts) (:network-genesis-cid state) (get-in state [:config :network-genesis-cid]) "")}
                              (when (map? opts) opts)))
                      :nullifiers (into {} (map (fn [[k v]] [(str k) (long (or v 0))])) (or (:cell-nullifiers state) {}))
                      :rev-by-origin (into {} (map (fn [[k v]] [k (long (or v 0))])) (or (:rev-by-origin state) {}))
                      :burn-totals (or (get-in state [:cell-shadow :burn-totals])
                                       {:commercial-burn 0 :custody-burn 0 :sunset-burn 0}))
           cells-in (or (:cells state) {})
           [sh1 fx1]
           (reduce
            (fn [[s fx] cid]
              (let [c (get cells-in cid)
                    ok (when (map? c) (:origin-kind c))
                    oid (when (map? c) (:origin-id c))
                    amt (when (map? c) (:amount c))
                    asset (when (map? c) (normalize-asset-id (or (:asset-id c) :ECHO)))
                    okey [ok oid]]
                (cond
                  (or (not (map? c))
                      (not= cid (:cell-id c))
                      (not= :live (:status c))
                      (not (contains? valid-origin-kinds ok))
                      (not (and (string? oid) (not (str/blank? oid))))
                      (not (safe-nonneg-int? amt))
                      (not (valid-asset-id? asset)))
                  (let [[s' f'] (latch-diag s :cell-shadow-mirror-error {:stage :rehydrate :cell-id cid})]
                    [s' (into fx f')])

                  (contains? (:by-origin s) okey)
                  (let [[s' f'] (latch-diag s :cell-origin-already-live {:origin-kind ok :origin-id oid :cell-id cid})]
                    [s' (into fx f')])

                  :else
                  (let [c' (assoc c :amount (long amt) :asset-id asset)
                        rev (max (long (get-in s [:rev-by-origin okey] 0)) (long (or (:shadow-rev c') 0)))]
                    [(-> s
                         (assoc-in [:cells cid] c')
                         (assoc-in [:by-origin okey] cid)
                         (assoc-in [:rev-by-origin okey] rev)
                         (add-cell-totals c' (long amt)))
                     fx]))))
            [sh0 []]
            (sort-by str (keys cells-in)))
           [sh2 fx2] (if (false? (:verify-parity? opts))
                       [sh1 []]
                       (verify-shadow-parity sh1 state))]
       [sh2 (into fx1 fx2)])
     (catch #?(:clj Throwable :cljs :default) e
       (latch-diag (init-shadow-state opts) :cell-shadow-mirror-error {:stage :rehydrate :message (err-msg-str e)})))))

(defn- mirror-entity-delta
  [sh ok oid prev-info next-info ep]
  (let [oid-s (str oid)
        next-live? (boolean (and next-info (:live? next-info)))
        cid (get-in sh [:by-origin [ok oid-s]])
        old-amt (when cid (long (or (get-in sh [:cells cid :amount]) (:amount prev-info) 0)))]
    (cond
      (and (not cid) next-live?)
      (apply-shadow-op sh (lock-op ok oid-s next-info (:epoch next-info)))

      (and cid (not next-live?))
      (let [s? (and (= :vault ok) (= :bootstrap (:custody-bucket prev-info))
                    (= :sunset-burned (:status next-info)))
            sb? (or (and (= :escrow ok) (= :released (:status next-info)))
                    (and (= :bounty-escrow ok) (= :settled (:status next-info))))
            burn (cond s? old-amt
                       sb? (max 0 (min old-amt (long (or (:burn-amount next-info) 0))))
                       :else 0)
            sk (cond s? :sunset-burn
                     (= :htlc ok) (case (:status next-info) :claimed :claim :refunded :refund :release)
                     (and (= :escrow ok) (= :refunded (:status next-info))) :refund
                     :else :release)]
        (apply-shadow-op sh {:op :consume :origin-kind ok :origin-id oid-s
                             :spend-kind sk
                             :released-net (- old-amt burn) :burn-amount burn :epoch ep}))

      (and cid next-live?)
      (let [new-amt (long (:amount next-info))
            old-cell (get-in sh [:cells cid])
            new-p (:puzzle-cid next-info)
            p-changed? (and new-p (not= (:puzzle-cid old-cell) new-p))
            recreate! (fn []
                        (let [[s1 f1] (apply-shadow-op sh {:op :consume :origin-kind ok :origin-id oid-s
                                                           :spend-kind :spend :released-net old-amt :burn-amount 0 :epoch ep})
                              [s2 f2] (apply-shadow-op s1 (lock-op ok oid-s next-info ep))]
                          [s2 (into f1 f2)]))]
        (cond
          (= old-amt new-amt)
          (cond
            (or (not= (:owner old-cell) (:owner next-info))
                (not= (:custody-bucket old-cell) (:custody-bucket next-info))
                (not= (:expires-epoch old-cell) (:expires-epoch next-info))
                (not= (:asset-id old-cell) (:asset-id next-info))
                (not= (boolean (:chartered? old-cell)) (boolean (:chartered? next-info))))
            (recreate!)
            p-changed?
            (apply-shadow-op sh {:op :relock :origin-kind ok :origin-id oid-s :spend-kind :spend
                                 :new-amount new-amt :released-net 0 :burn-amount 0 :next-puzzle-cid new-p :epoch ep})
            :else [sh []])

          (< new-amt old-amt)
          (let [delta (- old-amt new-amt)
                vc? (= :voucher-channel ok)
                ps? (and (= :vault ok) (= :bootstrap (:custody-bucket prev-info))
                         (boolean (#{:sunset-burned :partial-sunset} (:status next-info))))
                burn (cond ps? delta vc? (quot (+ delta 3) 4) :else 0)]
            (apply-shadow-op sh (cond-> {:op :relock :origin-kind ok :origin-id oid-s
                                         :spend-kind (cond ps? :sunset-burn vc? :voucher-settle :else :spend)
                                         :new-amount new-amt :released-net (- delta burn) :burn-amount burn :epoch ep}
                                  vc? (assoc :gross-delta delta)
                                  p-changed? (assoc :next-puzzle-cid new-p))))

          :else (recreate!)))

      :else [sh []])))

(def ^:private active-mirror-modes
  #{:shadow-read-only :genesis-reserved :active-cutover})

(defn mirror-state-transition
  "Wave 50 / Gate G-C2a: Pure O(1) `identical?`-gated Cell-Shadow transition observer (`0` atoms, `0` I/O).
   Supports `:shadow-read-only`, `:genesis-reserved`, and `:active-cutover` (O(1) no-op when `:disabled`).
   Fast-paths untouched locked-value sub-maps via Clojure persistent-map pointer identity (`identical?`).
   Re-hydrates cleanly if `next-state` replaced `:cell-shadow` (e.g. checkpoint snapshot install).
   Never throws and never alters legacy state; returns `[shadow-st' fx-vec]`."
  [prev-state next-state]
  (let [prev-sh (:cell-shadow prev-state)
        next-sh (:cell-shadow next-state)
        active-sh (or next-sh prev-sh)
        eff-mode (or (:mode active-sh)
                     (:cell-shadow-mode next-state)
                     (get-in next-state [:config :cell-shadow-mode])
                     (:cell-shadow-mode prev-state)
                     (get-in prev-state [:config :cell-shadow-mode])
                     :disabled)]
    (if-not (contains? active-mirror-modes eff-mode)
      [next-sh []]
      (try
        (if (nil? next-sh)
          (let [h-opts {:mode eff-mode
                        :network-uri (or (:network-uri prev-sh) (:network-uri next-state) (get-in next-state [:config :network-uri]) "devnet.bitecho.org")
                        :network-genesis-cid (or (:network-genesis-cid prev-sh) (:network-genesis-cid next-state) (get-in next-state [:config :network-genesis-cid]) "")}]
            (if (and (= :active-cutover eff-mode)
                     (or (seq (:cells next-state)) (seq (:rev-by-origin next-state)) (seq (:cell-nullifiers next-state))))
              (rehydrate-shadow-from-consensus-cells next-state h-opts)
              (hydrate-shadow-from-legacy-state next-state h-opts)))
          (let [base-sh (if (= eff-mode (:mode next-sh)) next-sh (assoc next-sh :mode eff-mode))
                prev-ep (state-epoch prev-state 0)
                next-ep (state-epoch next-state 0)
                prev-ch (or (:chartered-vaults prev-state) #{})
                next-ch (or (:chartered-vaults next-state) #{})
                ch-changed? (not (identical? prev-ch next-ch))
                changed (filterv #(or (not (identical? (legacy-submap prev-state %) (legacy-submap next-state %)))
                                      (and (= :vault %) ch-changed?))
                                 mirrored-origin-kinds)]
            (if (empty? changed)
              [(if (> next-ep prev-ep) (prune-shadow-state base-sh next-ep) base-sh) []]
              (let [[sh1 fx1]
                    (reduce
                     (fn [acc ok]
                       (let [pm (legacy-submap prev-state ok)
                             nm (legacy-submap next-state ok)]
                         (reduce (fn [[s fx] k]
                                   (let [pv (pm k) nv (nm k)]
                                     (if (and (= pv nv)
                                              (or (not= :vault ok)
                                                  (= (contains? prev-ch k) (contains? next-ch k))))
                                       [s fx]
                                       (let [[s' f'] (mirror-entity-delta
                                                      s ok k
                                                      (extract-legacy-entry ok pv prev-ep k prev-ch)
                                                      (extract-legacy-entry ok nv next-ep k next-ch)
                                                      next-ep)]
                                         [s' (into fx f')]))))
                                 acc (sort-by str (into (set (keys pm)) (keys nm))))))
                     [base-sh []] changed)]
                (if (and (= :active-cutover eff-mode) (not (:healthy? sh1)))
                  [sh1 fx1]
                  (let [[sh3 fx3] (verify-shadow-parity (if (> next-ep prev-ep) (prune-shadow-state sh1 next-ep) sh1) next-state)]
                    [sh3 (into fx1 fx3)]))))))
        (catch #?(:clj Throwable :cljs :default) e
          (latch-diag (or active-sh (init-shadow-state {:mode eff-mode}))
                      :cell-shadow-mirror-error {:stage :mirror :message (err-msg-str e)}))))))

(defn shadow-status-summary
  "Wave 50 / Gate G-C2a: Pure JSON-safe `/statusz` summary map for `\"cell_shadow\"`."
  ([sh] (shadow-status-summary sh (or (:mode sh) :disabled)))
  ([sh mode]
   (let [eff (if (contains? valid-modes mode) mode :disabled)
         s (when (and (not= :disabled eff) (map? sh)) sh)
         l0 #(long (or % 0))
         tbo (:totals-by-origin s)
         km (fn [m ks] (into {} (map (fn [k] [(str/replace (name k) "-" "_") (l0 (get m k))]) ks)))]
     {"mode" (name eff)
      "healthy" (if s (boolean (:healthy? s)) true)
      "active_cells" (count (:cells s))
      "settled_cells" (count (:settled-cells s))
      "nullifiers" (count (:nullifiers s))
      "totals_by_origin" (into {} (map (fn [k] [(str/replace (name k) "-" "_") (l0 (get tbo [k :ECHO]))])
                                       mirrored-origin-kinds))
      "totals_by_custody" (km (:totals-by-custody s) [:bootstrap :team :partners :ecosystem :commercial])
      "burn_totals" (km (:burn-totals s) [:commercial-burn :custody-burn :sunset-burn])
      "divergence_count" (l0 (:divergence-count s))
      "conservation_error_count" (l0 (:conservation-error-count s))
      "puzzle_cid_drift_count" (l0 (:puzzle-cid-drift-count s))
      "mirror_error_count" (l0 (:mirror-error-count s))
      "last_verified_epoch" (long (or (:last-verified-epoch s) -1))})))
