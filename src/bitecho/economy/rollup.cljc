(ns bitecho.economy.rollup
  "BIP-049 Wave 1A: Pure 0-atom O(1) high-water-mark channel rollup ledger (`DAC -> Voucher -> Receipt`),
   escrow lock & grace-window refund, day-zero cold-start exemptions, and dual
   `(:settled-seq, :settled-amt)` state-recycle resync (`S-BIP049-R4`, `S-BIP049-R6`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness (`SC-1`, `SC-5`)."
  (:require [bitecho.physics.receipt :as receipt]
            [bitecho.schema :as schema]))

(def valid-services
  "Canonical metered service domains for `:economy/voucher` channels."
  #{:storage :relay :directory :datalog :cap})

(def day-zero-exempt-ops
  "Day-zero unauthenticated/bootstrap ops that NEVER gate on Spend-DAC escrow (`BIP-049 §3.4.5`, `Prism L3`)."
  #{:chain-state :faucet-claim :directory-get :register-home-set :discovery :identity-init})

(def default-settlement-grace-epochs
  "Minimum post-expiry grace window before unspent escrow unlocks for payer refund (`>= 2`)."
  2)

(defn day-zero-exempt?
  "True iff a service request is exempt from pre-existing Spend-DAC escrow gating."
  [{:keys [op asset-id burn-floor]}]
  (boolean
   (or (contains? day-zero-exempt-ops op)
       (= :none asset-id)
       (and (integer? burn-floor) (<= burn-floor 0)))))

(defn channel-key
  "Canonical O(1) high-water-mark channel key `[payer operator genesis-cid asset-id dac-id service]`."
  [{:keys [payer operator genesis-cid asset-id dac-id service]}]
  [payer operator genesis-cid asset-id dac-id service])

(defn init-rollup-ledger
  "Initializes an empty pure rollup ledger with `:escrows`, `:channels`, `:operator-credits`,
   `:subnet-credits`, and `:burned-by-asset`."
  []
  {:escrows {}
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

    (contains? (:escrows ledger) dac-id)
    {:ok? false :error :duplicate-dac-escrow :dac-id dac-id}

    (not (and (schema/valid-principal? payer) (schema/valid-principal? operator)))
    {:ok? false :error :invalid-escrow-principal}

    (not (and (schema/non-blank-string? subnet-id) (schema/valid-cid64? genesis-cid)))
    {:ok? false :error :invalid-escrow-subnet}

    (or (not (schema/valid-asset-id? asset-id)) (= :none asset-id))
    {:ok? false :error :invalid-escrow-asset}

    (or (not (integer? cap)) (<= cap 0) (> cap receipt/max-safe-integer))
    {:ok? false :error :rollup-amount-exceeds-safe-int}

    (or (not (integer? expiry-epoch)) (neg? expiry-epoch))
    {:ok? false :error :invalid-expiry-epoch}

    (or (not (integer? settlement-grace-epochs)) (< settlement-grace-epochs default-settlement-grace-epochs))
    {:ok? false :error :invalid-settlement-grace-epochs}

    :else
    {:ok? true
     :ledger (assoc-in ledger [:escrows dac-id]
                       {:dac-id dac-id
                        :payer payer
                        :operator operator
                        :subnet-id subnet-id
                        :genesis-cid genesis-cid
                        :asset-id asset-id
                        :cap cap
                        :spent 0
                        :expiry-epoch expiry-epoch
                        :settlement-grace-epochs settlement-grace-epochs
                        :refunded? false})}))

(defn settle-rollup-voucher
  "Validates and atomically settles an `:economy/voucher` high-water-mark increment against locked DAC escrow.
   Rejects fail-closed on:
   - missing escrow (`:rollup-unknown-escrow`)
   - cross-asset (`:rollup-asset-mismatch`), cross-subnet (`:rollup-subnet-mismatch`), non-pinned operator (`:rollup-operator-mismatch`)
   - regression/replay `seq <= settled-seq` or `cumulative-amt <= settled-amt` (`:rollup-voucher-stale`)
   - `cumulative-amt` or `delta-amt` > `max-safe-integer` (`:rollup-amount-exceeds-safe-int`)
   - `delta-amt > remaining-escrow` (`:rollup-insufficient-escrow`)
   - non-closeout `delta-amt < min-rollup-amt` (`:rollup-below-min-threshold`)."
  [ledger voucher {:keys [split-policy min-rollup-amt closeout? current-epoch]
                   :or {min-rollup-amt 1 closeout? false}}]
  (let [dac-id (:dac-id voucher)
        escrow (get-in ledger [:escrows dac-id])
        ch-key (channel-key voucher)
        {:keys [settled-seq settled-amt]} (get-channel-anchor ledger ch-key)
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

      (not (contains? valid-services v-svc))
      {:ok? false :error :invalid-voucher-service :service v-svc}

      (not= (:asset-id voucher) (:asset-id escrow))
      {:ok? false :error :rollup-asset-mismatch}

      (or (not= (:subnet-id voucher) (:subnet-id escrow))
          (not= (:genesis-cid voucher) (:genesis-cid escrow)))
      {:ok? false :error :rollup-subnet-mismatch}

      (or (not= (:operator voucher) (:operator escrow))
          (not= (:payer voucher) (:payer escrow)))
      {:ok? false :error :rollup-operator-mismatch}

      (and (integer? current-epoch)
           (> current-epoch (+ (:expiry-epoch escrow) (:settlement-grace-epochs escrow))))
      {:ok? false :error :rollup-escrow-expired}

      (or (not (integer? v-cum)) (neg? v-cum) (> v-cum receipt/max-safe-integer))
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
          (let [split-res (receipt/split-rollup-charge delta-amt split-policy {:asset-id (:asset-id escrow)})]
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

(defn refund-expired-escrow
  "Unlocks and refunds unspent escrow remainder to `:payer` strictly at/after
   `(+ expiry-epoch settlement-grace-epochs)` (`BIP-049 §3.4.2`)."
  [ledger dac-id current-epoch]
  (let [escrow (get-in ledger [:escrows dac-id])]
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
         :ledger (assoc-in ledger [:escrows dac-id :refunded?] true)}))))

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
