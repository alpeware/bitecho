(ns bitecho.physics.receipt
  "BIP-049 Wave 1A: Pure 0-atom multi-asset physics receipt accounting, overflow-safe
   `quot`/`rem` settlement splits up to `Number.MAX_SAFE_INTEGER` (`2^53 - 1`),
   BIP-B `L1-G5` padded-wire-byte metering, and `2-of-3 W4_MS` `:physics-receipt-policy`
   ratchet with bounded `:frozen-rollback` circuit breaker.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness (`SC-1`, `SC-5`)."
  (:require [bitecho.schema :as schema]
            [clojure.string :as str]))

(def max-safe-integer
  "IEEE-754 / JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), enforced identically on JVM and CLJS."
  9007199254740991)

(def min-burn-floor-bps
  "Hard protocol burn floor (`2500 bps` = 25%) making self-dealing strictly net-negative."
  2500)

(def paid-rpc-validator-bps
  "BIP-058 §4: Paid-RPC validator fee diversion is strictly 0 bps (`25/0` split; `20/5` rejected)."
  0)

(def paid-rpc-max-operator-bps
  "BIP-058 §4: Paid-RPC operator share ceiling (`<= 7500 bps` = 75%)."
  7500)

(def bps-denominator
  "Basis points denominator (`10000` = 100%)."
  10000)

(def default-activation-grace-epochs
  "Default emergency safety-freeze grace window after `:activation-epoch` (`BIP-049 §2.4`)."
  64)

(def default-min-cooldown-epochs
  "Explicit default cooldown epochs after `:emergency-freeze` before `:enforce` may be re-armed (`Prism seq 33 L1`)."
  32)

(def default-split-policy
  "Canonical fallback split policy when no subnet treasury split is configured (`Axiom 2A L1`)."
  {:burn-bps 2500
   :operator-bps 7500
   :subnet-bps 0
   :treasury-principal nil})

(def default-paid-rpc-split-policy
  "BIP-058 §4: Canonical Paid-RPC `25% burn / 0% validator / <=75% operator` (`25/0`) split policy."
  {:burn-bps 2500
   :validator-bps 0
   :operator-bps 7500
   :subnet-bps 0
   :treasury-principal nil})

(defn safe-nat-int?
  "True iff `x` is an integer in `[0, max-safe-integer]`."
  [x]
  (boolean (and (integer? x)
                (>= x 0)
                (<= x max-safe-integer))))

(defn validate-split-policy
  "Validates a settlement split policy `{:burn-bps :operator-bps :subnet-bps :treasury-principal}`.
   Enforces `validator-bps == 0` (BIP-058 §4 `:paid-rpc-validator-diversion-forbidden`),
   `burn-bps >= 2500` (`:invalid-burn-floor-bps`), and sum == `10000` (`:invalid-split-bps-sum`)."
  [split-policy]
  (let [burn-bps (:burn-bps split-policy)
        op-bps (:operator-bps split-policy)
        sub-bps (:subnet-bps split-policy)
        val-bps (:validator-bps split-policy)
        treasury (:treasury-principal split-policy)]
    (cond
      (not (map? split-policy))
      {:ok? false
       :error :invalid-split-policy
       :effects [{:effect :diagnose :type :diagnose :reason :invalid-split-policy}]}

      (and (contains? split-policy :validator-bps)
           (not (and (integer? val-bps) (zero? val-bps))))
      {:ok? false
       :error :paid-rpc-validator-diversion-forbidden
       :validator-bps val-bps
       :effects [{:effect :diagnose
                  :type :diagnose
                  :reason :paid-rpc-validator-diversion-forbidden
                  :validator-bps val-bps}]}

      (not (and (integer? burn-bps) (integer? op-bps) (integer? sub-bps)
                (>= burn-bps 0) (>= op-bps 0) (>= sub-bps 0)))
      {:ok? false
       :error :invalid-split-bps-type
       :effects [{:effect :diagnose :type :diagnose :reason :invalid-split-bps-type}]}

      (< burn-bps min-burn-floor-bps)
      {:ok? false
       :error :invalid-burn-floor-bps
       :burn-bps burn-bps
       :min-burn-floor-bps min-burn-floor-bps
       :effects [{:effect :diagnose
                  :type :diagnose
                  :reason :invalid-burn-floor-bps
                  :burn-bps burn-bps
                  :min-burn-floor-bps min-burn-floor-bps}]}

      (not= bps-denominator (+ burn-bps op-bps sub-bps))
      {:ok? false
       :error :invalid-split-bps-sum
       :sum (+ burn-bps op-bps sub-bps)
       :effects [{:effect :diagnose
                  :type :diagnose
                  :reason :invalid-split-bps-sum
                  :sum (+ burn-bps op-bps sub-bps)}]}

      (and (some? treasury) (not (schema/valid-principal? treasury)))
      {:ok? false
       :error :invalid-treasury-principal
       :effects [{:effect :diagnose :type :diagnose :reason :invalid-treasury-principal}]}

      :else
      {:ok? true
       :split-policy {:burn-bps burn-bps
                      :operator-bps op-bps
                      :subnet-bps sub-bps
                      :treasury-principal treasury}})))

(defn validate-paid-rpc-split-policy
  "BIP-058 §4: Pure fail-closed validator for Paid-RPC `25% burn / 0% validator / <=75% operator` (`25/0`) split.
   - `:validator-bps` MUST be `0` (absent or `0`); any non-zero value fails closed with
     `:paid-rpc-validator-diversion-forbidden` + `:diagnose`.
   - `:burn-bps` MUST be `>= 2500`; lower values fail closed with `:invalid-burn-floor-bps` + `:diagnose`.
   - `:operator-bps` MUST be in `[0..7500]` and `(+ :burn-bps :operator-bps) <= 10000`.
   - `:subnet-bps` (when present) MUST be `0`."
  [split-policy]
  (let [fail! (fn [err extra]
                (merge {:ok? false
                        :error err
                        :effects [(merge {:effect :diagnose :type :diagnose :reason err} extra)]}
                       extra))]
    (if-not (map? split-policy)
      (fail! :invalid-split-policy {})
      (let [val-bps (get split-policy :validator-bps 0)
            sub-bps (get split-policy :subnet-bps 0)
            burn-bps (:burn-bps split-policy)
            op-bps (:operator-bps split-policy)]
        (cond
          (not (and (integer? val-bps) (zero? val-bps)))
          (fail! :paid-rpc-validator-diversion-forbidden {:validator-bps val-bps})

          (not (and (integer? sub-bps) (zero? sub-bps)))
          (fail! :rpc-unsupported-subnet-split {:subnet-bps sub-bps})

          (not (and (integer? burn-bps) (integer? op-bps) (>= burn-bps 0) (>= op-bps 0)))
          (fail! :invalid-split-bps-type {})

          (< burn-bps min-burn-floor-bps)
          (fail! :invalid-burn-floor-bps {:burn-bps burn-bps :min-burn-floor-bps min-burn-floor-bps})

          (> op-bps paid-rpc-max-operator-bps)
          (fail! :invalid-paid-rpc-operator-bps {:operator-bps op-bps :max-operator-bps paid-rpc-max-operator-bps})

          (> (+ burn-bps op-bps) bps-denominator)
          (fail! :invalid-split-bps-sum {:sum (+ burn-bps op-bps)})

          :else
          {:ok? true
           :split-policy {:burn-bps (- bps-denominator op-bps)
                          :configured-burn-bps burn-bps
                          :validator-bps 0
                          :operator-bps op-bps
                          :subnet-bps 0
                          :treasury-principal nil}
           :effects []})))))

(defn split-paid-rpc-charge
  "BIP-058 §4: Canonical Paid-RPC `25/0` integer fee splitter (`25% burn / 0% validator / <=75% operator`).
   Uses overflow-safe `quot`/`rem` (`mul-div-floor`) up to `max-safe-integer` (`2^53 - 1`):
   - `operator-credit = floor(gross * operator-bps / 10000)`
   - `validator-credit = 0` (validator diversion strictly forbidden)
   - `burned = gross - operator-credit` (exact integer conservation: `burn + operator == gross`,
     integer remainder & any unallocated bps always accrue to protocol burn, guaranteeing
     `burned >= ceil(gross * 2500 / 10000)`)."
  ([gross-amt]
   (split-paid-rpc-charge gross-amt default-paid-rpc-split-policy {:asset-id :ECHO}))
  ([gross-amt split-policy]
   (split-paid-rpc-charge gross-amt split-policy {:asset-id :ECHO}))
  ([gross-amt split-policy {:keys [asset-id] :or {asset-id :ECHO}}]
   (let [sp-res (validate-paid-rpc-split-policy split-policy)]
     (cond
       (not (:ok? sp-res))
       sp-res

       (not (schema/valid-asset-id? asset-id))
       {:ok? false
        :error :invalid-asset-id
        :asset-id asset-id
        :effects [{:effect :diagnose :type :diagnose :reason :invalid-asset-id :asset-id asset-id}]}

       (= :none asset-id)
       {:ok? false
        :error :invalid-paid-asset-id
        :asset-id :none
        :effects [{:effect :diagnose :type :diagnose :reason :invalid-paid-asset-id :asset-id :none}]}

       (not (integer? gross-amt))
       {:ok? false
        :error :invalid-rollup-amount
        :effects [{:effect :diagnose :type :diagnose :reason :invalid-rollup-amount}]}

       (neg? gross-amt)
       {:ok? false
        :error :negative-rollup-amount
        :effects [{:effect :diagnose :type :diagnose :reason :negative-rollup-amount}]}

       (> gross-amt max-safe-integer)
       {:ok? false
        :error :rollup-amount-exceeds-safe-int
        :gross-amt gross-amt
        :max-safe-integer max-safe-integer
        :effects [{:effect :diagnose
                   :type :diagnose
                   :reason :rollup-amount-exceeds-safe-int
                   :gross-amt gross-amt
                   :max-safe-integer max-safe-integer}]}

       :else
       (let [{:keys [operator-bps]} (:split-policy sp-res)
             q (quot gross-amt bps-denominator)
             r (rem gross-amt bps-denominator)
             op-credit (+ (* q operator-bps) (quot (* r operator-bps) bps-denominator))
             burned (- gross-amt op-credit)]
         {:ok? true
          :asset-id asset-id
          :gross-amt gross-amt
          :burned burned
          :validator-credit 0
          :operator-credit op-credit
          :subnet-credit 0
          :echo-burn-for-mint (if (= :ECHO asset-id) burned 0)
          :effects []})))))

(defn split-rollup-charge
  "Deterministically splits `delta-amt` across `:burned`, `:operator-credit`, and `:subnet-credit`
   using overflow-safe `quot`/`rem` decomposition (`q = (quot delta 10000)`, `r = (rem delta 10000)`)
   so intermediate products never exceed `Number.MAX_SAFE_INTEGER` on Node/Browser JS.
   - Integer remainder and `nil` `:treasury-principal` subnet share ALWAYS accrue to `:burned` (`Prism L3`).
   - Exact conservation: `(+ burned operator-credit subnet-credit) == delta-amt`.
   - `:echo-burn-for-mint` feeds demand-gated mint `B_t` exclusively when `:asset-id == :ECHO`."
  ([delta-amt split-policy]
   (split-rollup-charge delta-amt split-policy {:asset-id :ECHO}))
  ([delta-amt split-policy {:keys [asset-id] :or {asset-id :ECHO}}]
   (let [sp-res (validate-split-policy split-policy)]
     (cond
       (not (:ok? sp-res))
       sp-res

       (not (schema/valid-asset-id? asset-id))
       {:ok? false :error :invalid-asset-id :asset-id asset-id}

       (= :none asset-id)
       {:ok? false :error :invalid-paid-asset-id :asset-id :none}

       (not (integer? delta-amt))
       {:ok? false :error :invalid-rollup-amount}

       (neg? delta-amt)
       {:ok? false :error :negative-rollup-amount}

       (> delta-amt max-safe-integer)
       {:ok? false :error :rollup-amount-exceeds-safe-int
        :delta-amt delta-amt
        :max-safe-integer max-safe-integer}

       :else
       (let [{:keys [operator-bps subnet-bps treasury-principal]} (:split-policy sp-res)
             q (quot delta-amt bps-denominator)
             r (rem delta-amt bps-denominator)
             op-credit (+ (* q operator-bps) (quot (* r operator-bps) bps-denominator))
             sub-credit (if (some? treasury-principal)
                          (+ (* q subnet-bps) (quot (* r subnet-bps) bps-denominator))
                          0)
             burned (- delta-amt op-credit sub-credit)]
         {:ok? true
          :asset-id asset-id
          :delta-amt delta-amt
          :burned burned
          :operator-credit op-credit
          :subnet-credit sub-credit
          :echo-burn-for-mint (if (= :ECHO asset-id) burned 0)})))))

(defn meter-padded-wire-bytes
  "Computes byte-metered charge strictly over BIP-B padded outer wire byte lengths (`L1-G5`).
   Never inspects unpadded plaintext length."
  [padded-wire-bytes {:keys [rate-per-kib min-charge] :or {rate-per-kib 1 min-charge 0}}]
  (let [n (if (and (integer? padded-wire-bytes) (pos? padded-wire-bytes)) padded-wire-bytes 0)
        kibs (if (pos? n) (quot (+ n 1023) 1024) 0)
        raw (* kibs (max 0 (if (integer? rate-per-kib) rate-per-kib 0)))]
    (max (if (integer? min-charge) min-charge 0) raw)))

(defn init-physics-receipt-policy
  "Initializes consensus `:physics-receipt-policy` in `:shadow` mode (`BIP-049 §2.4`)."
  ([]
   (init-physics-receipt-policy {}))
  ([{:keys [mode activation-epoch activation-grace-epochs min-cooldown-epochs rearm-earliest-epoch]
     :or {mode :shadow
          activation-epoch nil
          activation-grace-epochs default-activation-grace-epochs
          min-cooldown-epochs default-min-cooldown-epochs
          rearm-earliest-epoch 0}}]
   {:mode mode
    :activation-epoch activation-epoch
    :activation-grace-epochs activation-grace-epochs
    :min-cooldown-epochs min-cooldown-epochs
    :rearm-earliest-epoch rearm-earliest-epoch}))

(defn- quorum-authorized?
  [{:keys [verified-signers]} {:keys [w4-ms-members threshold] :or {threshold 2}}]
  (let [valid (filter #(contains? (set w4-ms-members) %) (set verified-signers))]
    (>= (count valid) (max 2 (long (or threshold 2))))))

(defn enforcement-active?
  "True iff `:physics-receipt-policy` is in `:enforce` mode and `current-epoch >= activation-epoch`."
  [policy current-epoch]
  (boolean
   (and (= :enforce (:mode policy))
        (integer? (:activation-epoch policy))
        (integer? current-epoch)
        (>= current-epoch (:activation-epoch policy)))))

(defn transition-physics-receipt-policy
  "Pure reducer `(transition-physics-receipt-policy policy event ctx) -> [policy' effects]`.
   Enforces `2-of-3 W4_MS` quorum (`:unauthorized-policy-ratchet`), anti-downgrade
   (`:policy-downgrade-rejected`), bounded emergency safety-freeze within
   `[activation-epoch (+ activation-epoch activation-grace-epochs)]`, and cooldown
   before `:enforce` re-arm (`:rearm-cooldown-active`)."
  [policy event ctx]
  (let [ev-type (:type event)
        cur-ep (:current-epoch event)]
    (if-not (quorum-authorized? event ctx)
      [policy [{:effect :diagnose
                :reason :unauthorized-policy-ratchet
                :event-type ev-type}]]
      (case ev-type
        :arm-enforce
        (let [act-ep (:activation-epoch event)
              rearm-earliest (or (:rearm-earliest-epoch policy) 0)]
          (cond
            (not (and (integer? act-ep) (integer? cur-ep) (not (neg? act-ep))))
            [policy [{:effect :diagnose :reason :invalid-activation-epoch}]]

            (and (= :frozen-rollback (:mode policy)) (< cur-ep rearm-earliest))
            [policy [{:effect :diagnose
                      :reason :rearm-cooldown-active
                      :current-epoch cur-ep
                      :rearm-earliest-epoch rearm-earliest}]]

            (and (= :enforce (:mode policy))
                 (integer? (:activation-epoch policy))
                 (> act-ep (:activation-epoch policy)))
            [policy [{:effect :diagnose
                      :reason :policy-downgrade-rejected
                      :current-activation-epoch (:activation-epoch policy)
                      :requested-activation-epoch act-ep}]]

            :else
            [(assoc policy
                    :mode :enforce
                    :activation-epoch act-ep
                    :activation-grace-epochs (or (:activation-grace-epochs event)
                                                 (:activation-grace-epochs policy)
                                                 default-activation-grace-epochs)
                    :min-cooldown-epochs (or (:min-cooldown-epochs event)
                                             (:min-cooldown-epochs policy)
                                             default-min-cooldown-epochs))
             []]))

        :set-shadow
        (if (= :enforce (:mode policy))
          [policy [{:effect :diagnose :reason :policy-downgrade-rejected}]]
          [(assoc policy :mode :shadow) []])

        :emergency-freeze
        (let [act-ep (:activation-epoch policy)
              grace (or (:activation-grace-epochs policy) default-activation-grace-epochs)
              cooldown (or (:min-cooldown-epochs policy) default-min-cooldown-epochs)]
          (cond
            (not= :enforce (:mode policy))
            [policy [{:effect :diagnose :reason :emergency-freeze-not-enforcing}]]

            (not (and (integer? cur-ep) (integer? act-ep)
                      (>= cur-ep act-ep)
                      (<= cur-ep (+ act-ep grace))))
            [policy [{:effect :diagnose
                      :reason :emergency-freeze-window-expired
                      :current-epoch cur-ep
                      :activation-epoch act-ep
                      :grace-end (when (integer? act-ep) (+ act-ep grace))}]]

            :else
            (let [rearm-at (+ cur-ep cooldown)]
              [(assoc policy
                      :mode :frozen-rollback
                      :rearm-earliest-epoch rearm-at)
               [{:effect :diagnose
                 :reason :physics-receipt-emergency-freeze
                 :current-epoch cur-ep
                 :rearm-earliest-epoch rearm-at}]])))

        [policy [{:effect :diagnose :reason :unknown-policy-event :event-type ev-type}]]))))

(def valid-voucher-services
  "Canonical metered service domains for `:economy/voucher` channels."
  #{:storage :relay :directory :datalog :cap})

(defn normalize-genesis-cid
  "Normalizes a 64-char hex `:genesis-cid` to lowercase if string."
  [cid]
  (if (string? cid) (str/lower-case cid) cid))

(defn voucher-channel-key
  "Canonical O(1) high-water-mark channel key `[payer operator genesis-cid asset-id dac-id service]`."
  [{:keys [payer operator genesis-cid asset-id dac-id service]}]
  [payer operator (normalize-genesis-cid genesis-cid) asset-id dac-id service])

(defn settle-voucher-on-ledger
  "Validates and atomically settles an `:economy/voucher` high-water-mark increment against locked DAC escrow.
   Single source of truth shared by `bitecho.economy.rollup/settle-rollup-voucher` and
   `evaluate-subnet-payment-admission` (`Axiom 1A M1`)."
  [ledger voucher {:keys [split-policy min-rollup-amt closeout? current-epoch]
                   :or {min-rollup-amt 1 closeout? false}}]
  (let [dac-id (:dac-id voucher)
        escrow (get-in ledger [:escrows dac-id])
        v-gen-cid (normalize-genesis-cid (:genesis-cid voucher))
        e-gen-cid (normalize-genesis-cid (:genesis-cid escrow))
        ch-key (voucher-channel-key voucher)
        {:keys [settled-seq settled-amt]} (or (get-in ledger [:channels ch-key])
                                              {:settled-seq 0 :settled-amt 0})
        v-seq (:seq voucher)
        v-cum (:cumulative-amt voucher)
        v-svc (:service voucher)]
    (cond
      (not (and (map? voucher) (= :economy/voucher (:entity/type voucher))))
      {:ok? false :error :invalid-voucher}

      (nil? escrow)
      {:ok? false :error :rollup-unknown-escrow :dac-id dac-id}

      (:refunded? escrow)
      {:ok? false :error :rollup-escrow-refunded :dac-id dac-id}

      (not (contains? valid-voucher-services v-svc))
      {:ok? false :error :invalid-voucher-service :service v-svc}

      (not= (:asset-id voucher) (:asset-id escrow))
      {:ok? false :error :rollup-asset-mismatch}

      (or (not= (:subnet-id voucher) (:subnet-id escrow))
          (not= v-gen-cid e-gen-cid))
      {:ok? false :error :rollup-subnet-mismatch}

      (or (not= (:operator voucher) (:operator escrow))
          (not= (:payer voucher) (:payer escrow)))
      {:ok? false :error :rollup-operator-mismatch}

      (and (integer? current-epoch)
           (> current-epoch (+ (:expiry-epoch escrow) (:settlement-grace-epochs escrow))))
      {:ok? false :error :rollup-escrow-expired}

      (or (not (integer? v-cum)) (neg? v-cum) (> v-cum max-safe-integer))
      {:ok? false :error :rollup-amount-exceeds-safe-int}

      (or (not (integer? v-seq))
          (<= v-seq settled-seq)
          (<= v-cum settled-amt))
      {:ok? false :error :rollup-voucher-stale
       :settled-seq settled-seq
       :settled-amt settled-amt
       :voucher-seq v-seq
       :voucher-cumulative-amt v-cum}

      :else
      (let [delta-amt (- v-cum settled-amt)
            remaining (- (:cap escrow) (:spent escrow))]
        (cond
          (> delta-amt remaining)
          {:ok? false :error :rollup-insufficient-escrow
           :delta-amt delta-amt
           :remaining-escrow remaining}

          (and (not closeout?) (integer? min-rollup-amt) (< delta-amt min-rollup-amt))
          {:ok? false :error :rollup-below-min-threshold
           :delta-amt delta-amt
           :min-rollup-amt min-rollup-amt}

          :else
          (let [split-res (split-rollup-charge delta-amt split-policy {:asset-id (:asset-id escrow)})]
            (if-not (:ok? split-res)
              split-res
              (let [{:keys [burned operator-credit subnet-credit asset-id echo-burn-for-mint]} split-res
                    treasury (:treasury-principal split-policy)
                    ledger' (-> ledger
                                (update-in [:escrows dac-id :spent] + delta-amt)
                                (assoc-in [:channels ch-key] {:settled-seq v-seq :settled-amt v-cum})
                                (update-in [:operator-credits [(:operator escrow) asset-id]] (fnil + 0) operator-credit)
                                (cond-> (and (some? treasury) (pos? subnet-credit))
                                  (update-in [:subnet-credits [treasury asset-id]] (fnil + 0) subnet-credit))
                                (update-in [:burned-by-asset asset-id] (fnil + 0) burned))]
                {:ok? true
                 :ledger ledger'
                 :channel-key ch-key
                 :delta-amt delta-amt
                 :burned burned
                 :operator-credit operator-credit
                 :subnet-credit subnet-credit
                 :echo-burn-for-mint echo-burn-for-mint
                 :asset-id asset-id}))))))))

(defn evaluate-subnet-payment-admission
  "Evaluates payment admission for a subnet event against `:physics-receipt-policy` (`BIP-049 §2.4`, `S-BIP049-R5`).
   - Free/zero-burn events (`burn-floor <= 0`) pass immediately.
   - When `:rollup-ledger` is provided alongside `:voucher`, settles and verifies the voucher via
     `settle-voucher-on-ledger` (`Axiom 1A M1`), enforcing `delta-amt >= burn-floor`.
   - Raw `{:burn ...}` events pass via `:legacy-receipt-shimmed` before `:activation-epoch` or in `:shadow`/`:frozen-rollback`,
     and fail closed with `:missing-physics-receipt` on paid `:overlay` subnets once `:enforce` is active."
  [policy {:keys [subnet-mode burn-floor current-epoch event rollup-ledger split-policy]}]
  (let [floor (if (and (integer? burn-floor) (pos? burn-floor)) burn-floor 0)
        voucher (:voucher event)
        raw-burn (if (integer? (:burn event)) (:burn event) 0)]
    (cond
      (zero? floor)
      {:ok? true :telemetry :zero-burn-admitted}

      (and (map? voucher)
           (= :economy/voucher (:entity/type voucher))
           (map? rollup-ledger))
      (let [settle-res (settle-voucher-on-ledger
                        rollup-ledger
                        voucher
                        {:split-policy (or split-policy default-split-policy)
                         :min-rollup-amt floor
                         :current-epoch current-epoch})]
        (if (:ok? settle-res)
          (assoc settle-res
                 :telemetry :physics-receipt-admitted
                 :voucher voucher)
          settle-res))

      (and (map? voucher)
           (= :economy/voucher (:entity/type voucher))
           (integer? (:delta-amt voucher))
           (>= (:delta-amt voucher) floor))
      {:ok? true :telemetry :physics-receipt-admitted :voucher voucher}

      (and (= :overlay subnet-mode) (enforcement-active? policy current-epoch))
      {:ok? false :error :missing-physics-receipt :burn-floor floor}

      (< raw-burn floor)
      {:ok? false :error :insufficient-burn-floor :provided-burn raw-burn :burn-floor floor}

      :else
      {:ok? true :telemetry :legacy-receipt-shimmed :provided-burn raw-burn})))
