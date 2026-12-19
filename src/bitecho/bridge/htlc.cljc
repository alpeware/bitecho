(ns bitecho.bridge.htlc
  "BIP-051 Wave 1: Pure 0-atom Epoch-Timelocked HTLC Library & Single-Reducer
   Generation-Tagged Bridge Coordination Lifecycle (`SC-1`, `SC-3`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Library-only in Wave 1 (`0` edits to `state_machine.cljc`, `streamlet/core.cljc`,
     or live shells); Wave 2 HTLC kernel wiring is gated on `S-BIP051-R2x`.
   - Consensus-epoch timelocks only (never wall-clock ms), with exclusive boundary:
     `claim` valid strictly at `current-epoch < timelock-epoch`; `refund` valid
     strictly at `current-epoch >= timelock-epoch` (`Axiom/Prism L1`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.physics.receipt :as receipt]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def min-safety-delta-epochs
  "Minimum asymmetric timelock delta (`timelock-in >= timelock-out + 16`) preventing
   initiator/responder claim-vs-refund race attacks."
  16)

(def max-timelock-horizon-epochs
  "Maximum bounded timelock horizon above `current-epoch` (`Lumen L1`, ~30 days at 10s epochs)."
  259200)

(def preimage-byte-length
  "Canonical SHA-256 HTLC preimage length in bytes."
  32)

(defn- normalize-hex [s]
  (when (string? s) (str/lower-case (str/trim s))))

(defn validate-swap-timelocks
  "Validates asymmetric cross-domain HTLC timelocks (`BIP-051 §3.1`, `Lumen L1`):
   - `timelock-out > current-epoch` and `timelock-in > current-epoch`
   - `timelock-in >= (+ timelock-out min-safety-delta-epochs)` (`>= 16`)
   - `timelock-in <= (+ current-epoch max-timelock-horizon-epochs)`."
  [{:keys [current-epoch timelock-in timelock-out safety-delta-epochs]
    :or {safety-delta-epochs min-safety-delta-epochs}}]
  (let [eff-delta (max min-safety-delta-epochs (long (or safety-delta-epochs min-safety-delta-epochs)))]
    (cond
      (not (and (integer? current-epoch) (>= current-epoch 0)
                (integer? timelock-in) (integer? timelock-out)))
      {:ok? false :error :htlc-invalid-timelock}

      (or (<= timelock-out current-epoch) (<= timelock-in current-epoch))
      {:ok? false :error :htlc-timelock-expired
       :current-epoch current-epoch :timelock-out timelock-out :timelock-in timelock-in}

      (> timelock-in (+ current-epoch max-timelock-horizon-epochs))
      {:ok? false :error :htlc-timelock-horizon-exceeded
       :timelock-in timelock-in :max-epoch (+ current-epoch max-timelock-horizon-epochs)}

      (< (- timelock-in timelock-out) eff-delta)
      {:ok? false :error :htlc-unsafe-timelock-delta
       :delta (- timelock-in timelock-out) :required-delta eff-delta}

      :else
      {:ok? true :delta (- timelock-in timelock-out)})))

(defn init-htlc-ledger
  "Initializes a pure HTLC ledger `{:balances {[principal asset] amt} :htlcs {} :used-hashlocks #{}}`."
  ([] (init-htlc-ledger {}))
  ([initial-balances]
   {:balances (or initial-balances {})
    :htlcs {}
    :used-hashlocks #{}}))

(defn lock-htlc
  "Atomically locks `:amount` of `:asset-id` from `:sender` into an epoch-timelocked HTLC.
   Rejects duplicate `:htlc-id`, duplicate `:hashlock` (`Axiom/Prism L1`), self-swap,
   invalid hashlock/amount, expired/over-horizon timelock, or insufficient balance."
  [ledger {:keys [htlc-id sender receiver asset-id amount hashlock timelock-epoch current-epoch pair-role]
           :or {pair-role :initiator}}]
  (let [norm-hl (normalize-hex hashlock)
        bal (long (get-in ledger [:balances [sender asset-id]] 0))]
    (cond
      (not (schema/non-blank-string? htlc-id))
      {:ok? false :error :htlc-invalid-id}

      (contains? (:htlcs ledger) htlc-id)
      {:ok? false :error :htlc-duplicate-id :htlc-id htlc-id}

      (not (and (schema/valid-principal? sender) (schema/valid-principal? receiver)))
      {:ok? false :error :htlc-invalid-principal}

      (= sender receiver)
      {:ok? false :error :htlc-self-swap-rejected}

      (or (not (schema/valid-asset-id? asset-id)) (= :none asset-id))
      {:ok? false :error :htlc-invalid-asset}

      (or (not (integer? amount)) (< amount 1))
      {:ok? false :error :htlc-invalid-amount}

      (> amount receipt/max-safe-integer)
      {:ok? false :error :htlc-amount-exceeds-safe-int}

      (not (schema/valid-cid64? norm-hl))
      {:ok? false :error :htlc-invalid-hashlock}

      (contains? (:used-hashlocks ledger) norm-hl)
      {:ok? false :error :htlc-duplicate-hashlock :hashlock norm-hl}

      (or (not (integer? current-epoch)) (not (integer? timelock-epoch)) (<= timelock-epoch current-epoch))
      {:ok? false :error :htlc-timelock-expired :current-epoch current-epoch :timelock-epoch timelock-epoch}

      (> timelock-epoch (+ current-epoch max-timelock-horizon-epochs))
      {:ok? false :error :htlc-timelock-horizon-exceeded}

      (< bal amount)
      {:ok? false :error :htlc-insufficient-balance :balance bal :required amount}

      :else
      (let [entry {:entity/type :bridge/htlc
                   :htlc-id htlc-id
                   :sender sender
                   :receiver receiver
                   :asset-id asset-id
                   :amount amount
                   :hashlock norm-hl
                   :timelock-epoch timelock-epoch
                   :pair-role pair-role
                   :status :locked}
            ledger' (-> ledger
                        (assoc-in [:balances [sender asset-id]] (- bal amount))
                        (assoc-in [:htlcs htlc-id] entry)
                        (update :used-hashlocks conj norm-hl))]
        {:ok? true :htlc entry :ledger ledger'}))))

(defn claim-htlc
  "Claims a `:locked` HTLC strictly before `:timelock-epoch` (`current-epoch < timelock-epoch`)
   by presenting the exact 32-byte `:preimage` whose lowercase `SHA-256` equals `:hashlock`."
  [ledger {:keys [htlc-id caller preimage current-epoch]}]
  (let [entry (get-in ledger [:htlcs htlc-id])]
    (cond
      (nil? entry)
      {:ok? false :error :htlc-not-found :htlc-id htlc-id}

      (not= :locked (:status entry))
      {:ok? false :error :htlc-already-settled :status (:status entry)}

      (not= caller (:receiver entry))
      {:ok? false :error :htlc-unauthorized-claim}

      (or (not (integer? current-epoch)) (>= current-epoch (:timelock-epoch entry)))
      {:ok? false :error :htlc-timelock-expired
       :current-epoch current-epoch :timelock-epoch (:timelock-epoch entry)}

      (or (not (schema/byte-buffer-like? preimage))
          (not= preimage-byte-length (fressian/count-bytes preimage))
          (not= (:hashlock entry) (str/lower-case (crypto/sha256-hex preimage))))
      {:ok? false :error :htlc-preimage-mismatch}

      :else
      (let [k [(:receiver entry) (:asset-id entry)]
            ledger' (-> ledger
                        (assoc-in [:htlcs htlc-id :status] :claimed)
                        (assoc-in [:htlcs htlc-id :settled-epoch] current-epoch)
                        (update-in [:balances k] (fnil + 0) (:amount entry)))]
        {:ok? true :htlc-id htlc-id :amount (:amount entry) :ledger ledger'}))))

(defn refund-htlc
  "Refunds a `:locked` HTLC strictly at/after `:timelock-epoch` (`current-epoch >= timelock-epoch`)
   back to `:sender` (exclusive boundary with `claim-htlc`, `Axiom/Prism L1`)."
  [ledger {:keys [htlc-id current-epoch]}]
  (let [entry (get-in ledger [:htlcs htlc-id])]
    (cond
      (nil? entry)
      {:ok? false :error :htlc-not-found :htlc-id htlc-id}

      (not= :locked (:status entry))
      {:ok? false :error :htlc-already-settled :status (:status entry)}

      (or (not (integer? current-epoch)) (< current-epoch (:timelock-epoch entry)))
      {:ok? false :error :htlc-timelock-active
       :current-epoch current-epoch :timelock-epoch (:timelock-epoch entry)}

      :else
      (let [k [(:sender entry) (:asset-id entry)]
            ledger' (-> ledger
                        (assoc-in [:htlcs htlc-id :status] :refunded)
                        (assoc-in [:htlcs htlc-id :settled-epoch] current-epoch)
                        (update-in [:balances k] (fnil + 0) (:amount entry)))]
        {:ok? true :htlc-id htlc-id :amount (:amount entry) :ledger ledger'}))))

;; =============================================================================
;; Single-Reducer Generation-Tagged Bridge Lifecycle (`Rule 4`, `Rule 5`)
;; =============================================================================

(defn init-bridge-conn
  "Initializes ephemeral generation-tagged bridge coordination state (`<= 1` atom invariant)."
  ([] (init-bridge-conn {}))
  ([{:keys [generation] :or {generation 1}}]
   {:phase :open
    :generation (long generation)
    :bridge {:in-flight {}}
    :diagnostics {:dropped 0
                  :last-error nil
                  :causes {}}}))

(defn- bridge-diag
  [conn code detail]
  (let [dropped' (inc (long (get-in conn [:diagnostics :dropped] 0)))
        conn' (-> conn
                  (assoc-in [:diagnostics :dropped] dropped')
                  (assoc-in [:diagnostics :last-error] code)
                  (update-in [:diagnostics :causes code] (fnil inc 0)))]
    [conn' [(merge {:fx/type :fx/diagnose
                    :code code
                    :phase (:phase conn)
                    :generation (:generation conn)
                    :last-error code
                    :dropped dropped'}
                   detail)]]))

(defn transition
  "Pure single-authority generation-tagged lifecycle reducer for bridge swaps (`Rule 4`, `Rule 5`).
   Enforces exact `(= ev-gen cur-gen)` on `:register-swap`, `:swap-callback`, and `:complete-swap`."
  [conn {:keys [type swap-id generation]}]
  (let [cur-gen (long (:generation conn))]
    (case type
      :bump-generation
      [(update conn :generation inc) []]

      :register-swap
      (cond
        (or (not (integer? generation)) (not= (long generation) cur-gen))
        (bridge-diag conn :stale-generation-ignored {:swap-id swap-id :event-generation generation})

        (not (schema/non-blank-string? swap-id))
        (bridge-diag conn :invalid-swap-id {:swap-id swap-id})

        :else
        [(assoc-in conn [:bridge :in-flight swap-id] {:swap-id swap-id :generation cur-gen :status :active})
         []])

      :swap-callback
      (if (or (not (integer? generation)) (not= (long generation) cur-gen))
        (bridge-diag conn :stale-generation-ignored {:swap-id swap-id :event-generation generation})
        (if (contains? (get-in conn [:bridge :in-flight]) swap-id)
          [conn []]
          (bridge-diag conn :unknown-bridge-swap {:swap-id swap-id})))

      :complete-swap
      (if (or (not (integer? generation)) (not= (long generation) cur-gen))
        (bridge-diag conn :stale-generation-ignored {:swap-id swap-id :event-generation generation})
        (if (contains? (get-in conn [:bridge :in-flight]) swap-id)
          [(update-in conn [:bridge :in-flight] dissoc swap-id) []]
          (bridge-diag conn :unknown-bridge-swap {:swap-id swap-id})))

      (bridge-diag conn :unknown-bridge-event {:event-type type}))))
