(ns bitecho.physics.receipt
  "BIP-049 Wave 1A: Pure 0-atom multi-asset physics receipt accounting, overflow-safe
   `quot`/`rem` settlement splits up to `Number.MAX_SAFE_INTEGER` (`2^53 - 1`),
   BIP-B `L1-G5` padded-wire-byte metering, and `2-of-3 W4_MS` `:physics-receipt-policy`
   ratchet with bounded `:frozen-rollback` circuit breaker.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness (`SC-1`, `SC-5`)."
  (:require [bitecho.schema :as schema]))

(def max-safe-integer
  "IEEE-754 / JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), enforced identically on JVM and CLJS."
  9007199254740991)

(def min-burn-floor-bps
  "Hard protocol burn floor (`2500 bps` = 25%) making self-dealing strictly net-negative."
  2500)

(def bps-denominator
  "Basis points denominator (`10000` = 100%)."
  10000)

(def default-activation-grace-epochs
  "Default emergency safety-freeze grace window after `:activation-epoch` (`BIP-049 §2.4`)."
  64)

(def default-min-cooldown-epochs
  "Explicit default cooldown epochs after `:emergency-freeze` before `:enforce` may be re-armed (`Prism seq 33 L1`)."
  32)

(defn safe-nat-int?
  "True iff `x` is an integer in `[0, max-safe-integer]`."
  [x]
  (boolean (and (integer? x)
                (>= x 0)
                (<= x max-safe-integer))))

(defn validate-split-policy
  "Validates a settlement split policy `{:burn-bps :operator-bps :subnet-bps :treasury-principal}`.
   Enforces `burn-bps >= 2500` (`:invalid-burn-floor-bps`) and sum == `10000` (`:invalid-split-bps-sum`)."
  [split-policy]
  (let [burn-bps (:burn-bps split-policy)
        op-bps (:operator-bps split-policy)
        sub-bps (:subnet-bps split-policy)
        treasury (:treasury-principal split-policy)]
    (cond
      (not (map? split-policy))
      {:ok? false :error :invalid-split-policy}

      (not (and (integer? burn-bps) (integer? op-bps) (integer? sub-bps)
                (>= burn-bps 0) (>= op-bps 0) (>= sub-bps 0)))
      {:ok? false :error :invalid-split-bps-type}

      (< burn-bps min-burn-floor-bps)
      {:ok? false :error :invalid-burn-floor-bps :burn-bps burn-bps :min-burn-floor-bps min-burn-floor-bps}

      (not= bps-denominator (+ burn-bps op-bps sub-bps))
      {:ok? false :error :invalid-split-bps-sum :sum (+ burn-bps op-bps sub-bps)}

      (and (some? treasury) (not (schema/valid-principal? treasury)))
      {:ok? false :error :invalid-treasury-principal}

      :else
      {:ok? true
       :split-policy {:burn-bps burn-bps
                      :operator-bps op-bps
                      :subnet-bps sub-bps
                      :treasury-principal treasury}})))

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
    (>= (count valid) (max 1 (long threshold)))))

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

            (and (enforcement-active? policy cur-ep)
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

(defn evaluate-subnet-payment-admission
  "Evaluates payment admission for a subnet event against `:physics-receipt-policy` (`BIP-049 §2.4`, `S-BIP049-R5`).
   - Free/zero-burn events (`burn-floor <= 0`) pass immediately.
   - Escrow-backed `:economy/voucher` events with `delta-amt >= burn-floor` pass with `:physics-receipt-admitted`.
   - Raw `{:burn ...}` events pass via `:legacy-receipt-shimmed` before `:activation-epoch` or in `:shadow`/`:frozen-rollback`,
     and fail closed with `:missing-physics-receipt` on paid `:overlay` subnets once `:enforce` is active."
  [policy {:keys [subnet-mode burn-floor current-epoch event]}]
  (let [floor (if (and (integer? burn-floor) (pos? burn-floor)) burn-floor 0)
        voucher (:voucher event)
        raw-burn (if (integer? (:burn event)) (:burn event) 0)]
    (cond
      (zero? floor)
      {:ok? true :telemetry :zero-burn-admitted}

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
