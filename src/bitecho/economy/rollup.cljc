(ns bitecho.economy.rollup
  "Pure 0-atom multi-asset rollup receipt accounting, overflow-safe `quot`/`rem`
   settlement splits up to `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), BIP-B `L1-G5`
   padded-wire-byte metering, `2-of-3 W4_MS` `:physics-receipt-policy` ratchet,
   and O(1) high-water-mark channel rollup ledger (`DAC -> Voucher -> Receipt`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness (`SC-1`, `SC-5`)."
  (:require [bitecho.schema :as schema]
            [clojure.string :as str]))

(def max-safe-integer
  "IEEE-754 / JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), enforced identically on JVM and CLJS."
  9007199254740991)

(def min-burn-floor-bps
  "Hard protocol burn floor (`2500 bps` = 25%) making self-dealing strictly net-negative."
  2500)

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

(def day-zero-exempt-ops
  "Day-zero unauthenticated/bootstrap ops that NEVER gate on Spend-DAC escrow (`BIP-049 §3.4.5`, `Prism L3`)."
  #{:chain-state :faucet-claim :directory-get :register-home-set :discovery :identity-init})

(def default-settlement-grace-epochs
  "Minimum post-expiry grace window before unspent escrow unlocks for payer refund (`>= 2`)."
  2)

(def valid-voucher-services
  "Canonical metered service domains for `:economy/voucher` channels."
  #{:storage :relay :directory :datalog :cap})

(defn safe-nat-int?
  "True iff `x` is an integer in `[0, max-safe-integer]`."
  [x]
  (boolean (and (integer? x)
                (>= x 0)
                (<= x max-safe-integer))))

(defn normalize-genesis-cid
  "Normalizes a 64-char hex `:genesis-cid` to lowercase if string."
  [cid]
  (if (string? cid) (str/lower-case cid) cid))

(defn voucher-channel-key
  "Canonical O(1) high-water-mark channel key `[payer operator genesis-cid asset-id dac-id service]`."
  [{:keys [payer operator genesis-cid asset-id dac-id service]}]
  [payer operator (normalize-genesis-cid genesis-cid) asset-id dac-id service])

(defn channel-key
  "Canonical O(1) high-water-mark channel key `[payer operator genesis-cid asset-id dac-id service]`."
  [m]
  (voucher-channel-key m))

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
       :effects [{:fx/type :fx/diagnose :reason :invalid-split-policy}]}

      (and (contains? split-policy :validator-bps)
           (not (and (integer? val-bps) (zero? val-bps))))
      {:ok? false
       :error :paid-rpc-validator-diversion-forbidden
       :validator-bps val-bps
       :effects [{:fx/type :fx/diagnose
                  :reason :paid-rpc-validator-diversion-forbidden
                  :validator-bps val-bps}]}

      (not (and (integer? burn-bps) (integer? op-bps) (integer? sub-bps)
                (>= burn-bps 0) (>= op-bps 0) (>= sub-bps 0)))
      {:ok? false
       :error :invalid-split-bps-type
       :effects [{:fx/type :fx/diagnose :reason :invalid-split-bps-type}]}

      (< burn-bps min-burn-floor-bps)
      {:ok? false
       :error :invalid-burn-floor-bps
       :burn-bps burn-bps
       :min-burn-floor-bps min-burn-floor-bps
       :effects [{:fx/type :fx/diagnose
                  :reason :invalid-burn-floor-bps
                  :burn-bps burn-bps
                  :min-burn-floor-bps min-burn-floor-bps}]}

      (not= bps-denominator (+ burn-bps op-bps sub-bps))
      {:ok? false
       :error :invalid-split-bps-sum
       :sum (+ burn-bps op-bps sub-bps)
       :effects [{:fx/type :fx/diagnose
                  :reason :invalid-split-bps-sum
                  :sum (+ burn-bps op-bps sub-bps)}]}

      (and (some? treasury) (not (schema/valid-principal? treasury)))
      {:ok? false
       :error :invalid-treasury-principal
       :effects [{:fx/type :fx/diagnose :reason :invalid-treasury-principal}]}

      :else
      {:ok? true
       :split-policy {:burn-bps burn-bps
                      :operator-bps op-bps
                      :subnet-bps sub-bps
                      :treasury-principal treasury}})))

(defn validate-paid-rpc-split-policy
  "BIP-058 §4: Pure fail-closed validator for Paid-RPC `25% burn / 0% validator / <=75% operator` (`25/0`) split."
  [split-policy]
  (let [fail! (fn [err extra]
                (merge {:ok? false
                        :error err
                        :effects [(merge {:fx/type :fx/diagnose :reason err} extra)]}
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
  "BIP-058 §4: Canonical Paid-RPC `25/0` integer fee splitter (`25% burn / 0% validator / <=75% operator`)."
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
        :effects [{:fx/type :fx/diagnose :reason :invalid-asset-id :asset-id asset-id}]}

       (= :none asset-id)
       {:ok? false
        :error :invalid-paid-asset-id
        :asset-id :none
        :effects [{:fx/type :fx/diagnose :reason :invalid-paid-asset-id :asset-id :none}]}

       (not (integer? gross-amt))
       {:ok? false
        :error :invalid-rollup-amount
        :effects [{:fx/type :fx/diagnose :reason :invalid-rollup-amount}]}

       (neg? gross-amt)
       {:ok? false
        :error :negative-rollup-amount
        :effects [{:fx/type :fx/diagnose :reason :negative-rollup-amount}]}

       (> gross-amt max-safe-integer)
       {:ok? false
        :error :rollup-amount-exceeds-safe-int
        :gross-amt gross-amt
        :max-safe-integer max-safe-integer
        :effects [{:fx/type :fx/diagnose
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
   using overflow-safe `quot`/`rem` decomposition."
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
  "Computes byte-metered charge strictly over BIP-B padded outer wire byte lengths (`L1-G5`)."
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
  "Pure reducer `(transition-physics-receipt-policy policy event ctx) -> [policy' effects]`."
  [policy event ctx]
  (let [ev-type (:type event)
        cur-ep (:current-epoch event)]
    (if-not (quorum-authorized? event ctx)
      [policy [{:fx/type :fx/diagnose
                :reason :unauthorized-policy-ratchet
                :event-type ev-type}]]
      (case ev-type
        :arm-enforce
        (let [act-ep (:activation-epoch event)
              rearm-earliest (or (:rearm-earliest-epoch policy) 0)]
          (cond
            (not (and (integer? act-ep) (integer? cur-ep) (not (neg? act-ep))))
            [policy [{:fx/type :fx/diagnose :reason :invalid-activation-epoch}]]

            (and (= :frozen-rollback (:mode policy)) (< cur-ep rearm-earliest))
            [policy [{:fx/type :fx/diagnose
                      :reason :rearm-cooldown-active
                      :current-epoch cur-ep
                      :rearm-earliest-epoch rearm-earliest}]]

            (and (= :enforce (:mode policy))
                 (integer? (:activation-epoch policy))
                 (> act-ep (:activation-epoch policy)))
            [policy [{:fx/type :fx/diagnose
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
          [policy [{:fx/type :fx/diagnose :reason :policy-downgrade-rejected}]]
          [(assoc policy :mode :shadow) []])

        :emergency-freeze
        (let [act-ep (:activation-epoch policy)
              grace (or (:activation-grace-epochs policy) default-activation-grace-epochs)
              cooldown (or (:min-cooldown-epochs policy) default-min-cooldown-epochs)]
          (cond
            (not= :enforce (:mode policy))
            [policy [{:fx/type :fx/diagnose :reason :emergency-freeze-not-enforcing}]]

            (not (and (integer? cur-ep) (integer? act-ep)
                      (>= cur-ep act-ep)
                      (<= cur-ep (+ act-ep grace))))
            [policy [{:fx/type :fx/diagnose
                      :reason :emergency-freeze-window-expired
                      :current-epoch cur-ep
                      :activation-epoch act-ep
                      :grace-end (when (integer? act-ep) (+ act-ep grace))}]]

            :else
            (let [rearm-at (+ cur-ep cooldown)]
              [(assoc policy
                      :mode :frozen-rollback
                      :rearm-earliest-epoch rearm-at)
               [{:fx/type :fx/diagnose
                 :reason :physics-receipt-emergency-freeze
                 :current-epoch cur-ep
                 :rearm-earliest-epoch rearm-at}]])))

        [policy [{:fx/type :fx/diagnose :reason :unknown-policy-event :event-type ev-type}]]))))

(defn settle-voucher-on-ledger
  "Validates and atomically settles an `:economy/voucher` high-water-mark increment against locked DAC escrow."
  [ledger voucher {:keys [split-policy min-rollup-amt closeout? current-epoch]
                   :or {min-rollup-amt 1 closeout? false}}]
  (let [dac-id (:dac-id voucher)
        escrow (get-in ledger [:voucher-channels dac-id])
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
                                (update-in [:voucher-channels dac-id :spent] + delta-amt)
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
  "Evaluates payment admission for a subnet event against `:physics-receipt-policy` (`BIP-049 §2.4`, `S-BIP049-R5`)."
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

(defn day-zero-exempt?
  "True iff a service request is exempt from pre-existing Spend-DAC escrow gating."
  [{:keys [op asset-id burn-floor]}]
  (boolean
   (or (contains? day-zero-exempt-ops op)
       (= :none asset-id)
       (and (integer? burn-floor) (<= burn-floor 0)))))

(defn init-rollup-ledger
  "Initializes an empty pure rollup ledger with `:voucher-channels`, `:channels`, `:operator-credits`,
   `:subnet-credits`, and `:burned-by-asset`."
  []
  {:voucher-channels {}
   :channels {}
   :operator-credits {}
   :subnet-credits {}
   :burned-by-asset {}})

(defn get-channel-anchor
  "Returns chain-committed `{:settled-seq <uint> :settled-amt <uint>}` for `ch-key` (unpaid `/relay/v1/chain-state` anchor)."
  [ledger ch-key]
  (or (get-in ledger [:channels ch-key])
      {:settled-seq 0 :settled-amt 0}))

(defn lock-dac-escrow
  "Locks `cap` for `dac-id` in the rollup ledger with `settlement-grace-epochs >= 2`."
  [ledger {:keys [dac-id payer operator subnet-id genesis-cid asset-id cap expiry-epoch settlement-grace-epochs]
           :or {settlement-grace-epochs default-settlement-grace-epochs}}]
  (cond
    (not (schema/non-blank-string? dac-id))
    {:ok? false :error :invalid-dac-id}

    (contains? (:voucher-channels ledger) dac-id)
    {:ok? false :error :duplicate-dac-escrow :dac-id dac-id}

    (not (and (schema/valid-principal? payer) (schema/valid-principal? operator)))
    {:ok? false :error :invalid-escrow-principal}

    (not (and (schema/non-blank-string? subnet-id) (schema/valid-cid64? genesis-cid)))
    {:ok? false :error :invalid-escrow-subnet}

    (or (not (schema/valid-asset-id? asset-id)) (= :none asset-id))
    {:ok? false :error :invalid-escrow-asset}

    (or (not (integer? cap)) (<= cap 0))
    {:ok? false :error :invalid-escrow-cap}

    (> cap max-safe-integer)
    {:ok? false :error :rollup-amount-exceeds-safe-int}

    (or (not (integer? expiry-epoch)) (neg? expiry-epoch))
    {:ok? false :error :invalid-expiry-epoch}

    (or (not (integer? settlement-grace-epochs)) (< settlement-grace-epochs default-settlement-grace-epochs))
    {:ok? false :error :invalid-settlement-grace-epochs}

    :else
    {:ok? true
     :ledger (assoc-in ledger [:voucher-channels dac-id]
                       {:dac-id dac-id
                        :payer payer
                        :operator operator
                        :subnet-id subnet-id
                        :genesis-cid (normalize-genesis-cid genesis-cid)
                        :asset-id asset-id
                        :cap cap
                        :spent 0
                        :expiry-epoch expiry-epoch
                        :settlement-grace-epochs settlement-grace-epochs
                        :refunded? false})}))

(defn settle-rollup-voucher
  "Validates and atomically settles an `:economy/voucher` high-water-mark increment against locked DAC escrow."
  [ledger voucher opts]
  (settle-voucher-on-ledger ledger voucher opts))

(defn refund-expired-escrow
  "Unlocks and refunds unspent escrow remainder to `:payer` strictly at/after
   `(+ expiry-epoch settlement-grace-epochs)` (`BIP-049 §3.4.2`)."
  [ledger dac-id current-epoch]
  (let [escrow (get-in ledger [:voucher-channels dac-id])]
    (cond
      (nil? escrow)
      {:ok? false :error :rollup-unknown-escrow :dac-id dac-id}

      (:refunded? escrow)
      {:ok? false :error :escrow-already-refunded :dac-id dac-id}

      (or (not (integer? current-epoch))
          (< current-epoch (+ (:expiry-epoch escrow) (:settlement-grace-epochs escrow))))
      {:ok? false :error :escrow-grace-window-active
       :unlock-epoch (+ (:expiry-epoch escrow) (:settlement-grace-epochs escrow))}

      :else
      (let [refund-amt (max 0 (- (:cap escrow) (:spent escrow)))]
        {:ok? true
         :dac-id dac-id
         :payer (:payer escrow)
         :asset-id (:asset-id escrow)
         :refunded-amt refund-amt
         :ledger (assoc-in ledger [:voucher-channels dac-id :refunded?] true)}))))

(defn resync-channel-after-wipe
  "Deterministically resyncs BOTH `:settled-seq` and `:settled-amt` from chain-committed
   `/relay/v1/chain-state` anchor after local `state.fressian` wipe/recycle (`BIP-049 §3.4.5`, `S-BIP049-R6`)."
  [{:keys [settled-seq settled-amt]} {:keys [local-seq local-cumulative-amt]
                                      :or {local-seq 0 local-cumulative-amt 0}}]
  (let [c-seq (if (integer? settled-seq) settled-seq 0)
        c-amt (if (integer? settled-amt) settled-amt 0)
        l-seq (if (integer? local-seq) local-seq 0)
        l-amt (if (integer? local-cumulative-amt) local-cumulative-amt 0)]
    {:next-voucher-seq (inc (max c-seq l-seq))
     :base-cumulative-amt (max c-amt l-amt)}))

(defn build-next-voucher
  "Builds the next monotonic `:economy/voucher` from a resynced channel anchor + `new-charge-amt`."
  [base-voucher {:keys [next-voucher-seq base-cumulative-amt]} new-charge-amt]
  (assoc base-voucher
         :entity/type :economy/voucher
         :seq next-voucher-seq
         :cumulative-amt (+ base-cumulative-amt new-charge-amt)))
