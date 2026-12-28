(ns bitecho.bridge.htlc
  "BIP-051 Wave 1 + Wave 2: Pure 0-atom Epoch-Timelocked HTLC Library & Single-Reducer
   Generation-Tagged Bridge Coordination Lifecycle (`SC-1`, `SC-3`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Consensus-epoch timelocks only (never wall-clock ms), with exclusive boundary:
     `claim` valid strictly at `current-epoch < timelock-epoch`; `refund` valid
     strictly at `current-epoch >= timelock-epoch` (`Axiom/Prism L1`).
   - Wave 2 closes all Wave 1 review flags (`Vector L2`, `Axiom L2`, `Lumen L1/L2/L3`):
     integer safety-delta guard, non-negative epoch guards, credit overflow guards,
     per-principal active HTLC cap, settled HTLC pruning, duplicate/capped swap
     registration, and authorized `:bump-generation`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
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

(def default-max-active-htlcs-per-principal
  "Default maximum concurrent `:locked` HTLCs per sender principal (`Axiom L2`, `Lumen L3`)."
  32)

(def default-max-in-flight-swaps
  "Default maximum concurrent in-flight swaps in bridge coordination state (`Axiom L2`, `Lumen L3`)."
  64)

(defn- normalize-hex [s]
  (when (string? s) (str/lower-case (str/trim s))))

(defn- safe-add-ok?
  [cur delta]
  (and (integer? cur) (integer? delta)
       (>= cur 0) (>= delta 0)
       (<= cur (- receipt/max-safe-integer delta))))

(defn validate-swap-timelocks
  "Validates asymmetric cross-domain HTLC timelocks (`BIP-051 §3.1`, `Lumen L1`):
   - `safety-delta-epochs` must be nil or a non-negative integer (`Lumen L1`)
   - `timelock-out > current-epoch >= 0` and `timelock-in > current-epoch >= 0`
   - `timelock-in >= (+ timelock-out max(16, safety-delta-epochs))`
   - `timelock-in <= (+ current-epoch max-timelock-horizon-epochs)`."
  [{:keys [current-epoch timelock-in timelock-out safety-delta-epochs]}]
  (if (and (some? safety-delta-epochs)
           (or (not (integer? safety-delta-epochs)) (neg? (long safety-delta-epochs))))
    {:ok? false :error :htlc-invalid-timelock :safety-delta-epochs safety-delta-epochs}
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
        {:ok? true :delta (- timelock-in timelock-out)}))))

(defn- normalize-asset-id
  [asset-id]
  (if (and (vector? asset-id) (= 2 (count asset-id)) (string? (first asset-id)))
    [(str/lower-case (first asset-id)) (second asset-id)]
    asset-id))

(defn- normalize-balance-map
  "Normalizes `[principal asset]` keys to lowercase hex and merge-sums colliding case-variant
   entries (`Axiom seq 2661 L1`) so funds are never silently dropped by last-wins `into {}`."
  [m]
  (reduce-kv
   (fn [acc [p a] v]
     (let [k [(normalize-hex p) (normalize-asset-id a)]
           cur (long (get acc k 0))
           amt (long (or v 0))]
       (assoc acc k (if (safe-add-ok? cur amt) (+ cur amt) receipt/max-safe-integer))))
   {}
   (or m {})))

(defn init-htlc-ledger
  "Initializes a pure HTLC ledger `{:balances {[principal asset] amt} :htlcs {} :used-hashlocks #{}}`
   with lowercase hex-normalized principal keys and merge-summed case collisions (`Axiom L1/L3`)."
  ([] (init-htlc-ledger {}))
  ([initial-balances]
   {:balances (normalize-balance-map initial-balances)
    :htlcs {}
    :used-hashlocks #{}
    :used-hashlock-expiries {}}))

(defn- active-htlc-count
  [ledger sender]
  (let [norm-sender (normalize-hex sender)]
    (reduce-kv (fn [acc _ entry]
                 (if (and (= :locked (:status entry)) (= norm-sender (normalize-hex (:sender entry))))
                   (inc acc)
                   acc))
               0
               (:htlcs ledger))))

(defn lock-htlc
  "Atomically locks `:amount` of `:asset-id` from `:sender` into an epoch-timelocked HTLC.
   Enforces lowercase hex-normalized principals (`Axiom L3`), non-negative epochs (`Lumen L2`),
   per-principal active cap (`Axiom L2`, `Lumen L3`), duplicate `:htlc-id` / `:hashlock` rejection,
   self-swap rejection, and balance checks."
  [ledger {:keys [htlc-id sender receiver asset-id amount hashlock timelock-epoch current-epoch pair-role max-active-per-principal]
           :or {pair-role :initiator max-active-per-principal default-max-active-htlcs-per-principal}}]
  (let [norm-sender (normalize-hex sender)
        norm-receiver (normalize-hex receiver)
        norm-asset (normalize-asset-id asset-id)
        norm-hl (normalize-hex hashlock)
        bal (long (get-in ledger [:balances [norm-sender norm-asset]] 0))
        eff-cap (if (and (integer? max-active-per-principal) (pos? (long max-active-per-principal)))
                  (long max-active-per-principal)
                  default-max-active-htlcs-per-principal)]
    (cond
      (not (schema/non-blank-string? htlc-id))
      {:ok? false :error :htlc-invalid-id}

      (contains? (:htlcs ledger) htlc-id)
      {:ok? false :error :htlc-duplicate-id :htlc-id htlc-id}

      (not (and (schema/valid-principal? norm-sender) (schema/valid-principal? norm-receiver)))
      {:ok? false :error :htlc-invalid-principal}

      (= norm-sender norm-receiver)
      {:ok? false :error :htlc-self-swap-rejected}

      (or (not (schema/valid-asset-id? norm-asset)) (= :none norm-asset))
      {:ok? false :error :htlc-invalid-asset}

      (or (not (integer? amount)) (< amount 1))
      {:ok? false :error :htlc-invalid-amount}

      (> amount receipt/max-safe-integer)
      {:ok? false :error :htlc-amount-exceeds-safe-int}

      (not (schema/valid-cid64? norm-hl))
      {:ok? false :error :htlc-invalid-hashlock}

      (contains? (:used-hashlocks ledger) norm-hl)
      {:ok? false :error :htlc-duplicate-hashlock :hashlock norm-hl}

      (or (not (integer? current-epoch)) (< current-epoch 0)
          (not (integer? timelock-epoch)) (<= timelock-epoch 0))
      {:ok? false :error :htlc-invalid-timelock :current-epoch current-epoch :timelock-epoch timelock-epoch}

      (<= timelock-epoch current-epoch)
      {:ok? false :error :htlc-timelock-expired :current-epoch current-epoch :timelock-epoch timelock-epoch}

      (> timelock-epoch (+ current-epoch max-timelock-horizon-epochs))
      {:ok? false :error :htlc-timelock-horizon-exceeded}

      (>= (active-htlc-count ledger norm-sender) eff-cap)
      {:ok? false :error :htlc-active-cap-exceeded :sender norm-sender :cap eff-cap}

      (< bal amount)
      {:ok? false :error :htlc-insufficient-balance :balance bal :required amount}

      :else
      (let [entry {:entity/type :bridge/htlc
                   :htlc-id htlc-id
                   :sender norm-sender
                   :receiver norm-receiver
                   :asset-id norm-asset
                   :amount amount
                   :hashlock norm-hl
                   :timelock-epoch timelock-epoch
                   :pair-role pair-role
                   :status :locked}
            ledger' (-> ledger
                        (assoc-in [:balances [norm-sender norm-asset]] (- bal amount))
                        (assoc-in [:htlcs htlc-id] entry)
                        (update :used-hashlocks conj norm-hl)
                        (assoc-in [:used-hashlock-expiries norm-hl] timelock-epoch))]
        {:ok? true :htlc entry :ledger ledger'}))))

(defn- settle-htlc
  [ledger htlc-id current-epoch acct-k new-status check-fn]
  (let [entry (get-in ledger [:htlcs htlc-id])]
    (cond
      (nil? entry) {:ok? false :error :htlc-not-found :htlc-id htlc-id}
      (not= :locked (:status entry)) {:ok? false :error :htlc-already-settled :status (:status entry)}
      (or (not (integer? current-epoch)) (< current-epoch 0)) {:ok? false :error :htlc-invalid-timelock :current-epoch current-epoch}
      :else
      (or (check-fn entry)
          (let [k [(normalize-hex (get entry acct-k)) (normalize-asset-id (:asset-id entry))]
                cur-bal (long (get-in ledger [:balances k] 0))
                amt (:amount entry)]
            (if-not (safe-add-ok? cur-bal amt)
              {:ok? false :error :htlc-balance-overflow :balance cur-bal :amount amt}
              {:ok? true :htlc-id htlc-id :amount amt
               :ledger (-> ledger
                           (assoc-in [:htlcs htlc-id :status] new-status)
                           (assoc-in [:htlcs htlc-id :settled-epoch] current-epoch)
                           (assoc-in [:balances k] (+ cur-bal amt)))}))))))

(defn claim-htlc
  "Claims a `:locked` HTLC strictly before `:timelock-epoch` (`0 <= current-epoch < timelock-epoch`)
   by presenting the exact 32-byte `:preimage` whose lowercase `SHA-256` equals `:hashlock`.
   Enforces lowercase hex-normalized caller (`Axiom L3`) and `<= receipt/max-safe-integer` credit sum guard (`Vector L2`, `Lumen L2`)."
  [ledger {:keys [htlc-id caller preimage current-epoch]}]
  (let [norm-caller (normalize-hex caller)]
    (settle-htlc
     ledger htlc-id current-epoch :receiver :claimed
     (fn [entry]
       (cond
         (not= norm-caller (normalize-hex (:receiver entry))) {:ok? false :error :htlc-unauthorized-claim}
         (>= current-epoch (:timelock-epoch entry))
         {:ok? false :error :htlc-timelock-expired :current-epoch current-epoch :timelock-epoch (:timelock-epoch entry)}
         (or (not (schema/byte-buffer-like? preimage))
             (not= preimage-byte-length (fressian/count-bytes preimage))
             (not= (:hashlock entry) (str/lower-case (crypto/sha256-hex preimage))))
         {:ok? false :error :htlc-preimage-mismatch})))))

(defn refund-htlc
  "Permissionlessly refunds a `:locked` HTLC strictly at/after `:timelock-epoch`
   (`current-epoch >= timelock-epoch`) back to `:sender` (exclusive boundary with `claim-htlc`,
   `Axiom/Prism L1`). Permissionless by design because funds strictly return to `:sender` (`Axiom L3`).
   Enforces `<= receipt/max-safe-integer` credit sum guard (`Vector L2`, `Lumen L2`)."
  [ledger {:keys [htlc-id current-epoch]}]
  (settle-htlc
   ledger htlc-id current-epoch :sender :refunded
   (fn [entry]
     (when (< current-epoch (:timelock-epoch entry))
       {:ok? false :error :htlc-timelock-active :current-epoch current-epoch :timelock-epoch (:timelock-epoch entry)}))))

(defn prune-settled-htlcs
  "Purely prunes settled (`:claimed` / `:refunded`) HTLC records older than `retain-epochs`
   while preserving all `:locked` entries (`Axiom L2`, `Lumen L3`). When `:prune-expired-hashlocks?`
   is true, also prunes `:used-hashlocks` whose `:timelock-epoch <= (- current-epoch (max min-safety-delta-epochs retain-epochs))`
   and have no active `:locked` HTLC, ensuring revealed preimages are never freed within the
   cross-domain safety delta (`Axiom seq 2661 L3`)."
  [ledger {:keys [current-epoch retain-epochs prune-expired-hashlocks?]
           :or {retain-epochs 0 prune-expired-hashlocks? false}}]
  (if (or (not (integer? current-epoch)) (< current-epoch 0)
          (not (integer? retain-epochs)) (< retain-epochs 0))
    ledger
    (let [pruned-htlcs (into {} (remove (fn [[_ e]] (and (not= :locked (:status e)) (integer? (:settled-epoch e)) (>= (- current-epoch (:settled-epoch e)) retain-epochs)))) (:htlcs ledger))
          ledger' (assoc ledger :htlcs pruned-htlcs)]
      (if-not prune-expired-hashlocks?
        ledger'
        (let [eff-hl-retain (max min-safety-delta-epochs (long retain-epochs))
              active-hls (into #{} (keep #(when (= :locked (:status (val %))) (:hashlock (val %)))) pruned-htlcs)
              expired-hls (into #{} (keep (fn [[hl tl]] (when (and (integer? tl) (not (contains? active-hls hl)) (>= (- current-epoch tl) eff-hl-retain)) hl))) (:used-hashlock-expiries ledger'))]
          (if (empty? expired-hls)
            ledger'
            (-> ledger'
                (update :used-hashlocks #(apply disj (or % #{}) expired-hls))
                (update :used-hashlock-expiries #(apply dissoc (or % {}) expired-hls)))))))))

;; =============================================================================
;; Single-Reducer Generation-Tagged Bridge Lifecycle (`Rule 4`, `Rule 5`)
;; =============================================================================

(defn init-bridge-conn
  "Initializes ephemeral generation-tagged bridge coordination state (`<= 1` atom invariant)."
  ([] (init-bridge-conn {}))
  ([{:keys [generation max-in-flight] :or {generation 1 max-in-flight default-max-in-flight-swaps}}]
   {:phase :open :generation (long generation)
    :max-in-flight (if (and (integer? max-in-flight) (pos? (long max-in-flight))) (long max-in-flight) default-max-in-flight-swaps)
    :bridge {:in-flight {}} :diagnostics {:dropped 0 :last-error nil :causes {}}}))

(defn- bridge-diag
  [conn code detail]
  (let [dropped' (inc (long (get-in conn [:diagnostics :dropped] 0)))
        conn' (update conn :diagnostics #(-> % (assoc :dropped dropped' :last-error code) (update-in [:causes code] (fnil inc 0))))]
    [conn' [(merge {:fx/type :fx/diagnose :code code :phase (:phase conn) :generation (:generation conn) :last-error code :dropped dropped'} detail)]]))

(defn transition
  "Pure single-authority generation-tagged lifecycle reducer for bridge swaps (`Rule 4`, `Rule 5`).
   Enforces exact `(= ev-gen cur-gen)` on `:register-swap`, `:swap-callback`, and `:complete-swap`,
   rejects duplicate/over-cap swaps, and requires `:authorized? true` on `:bump-generation` (`Axiom L2`, `Lumen L3`)."
  [conn {:keys [type swap-id generation authorized?]}]
  (let [cur-gen (long (:generation conn))
        in-flight (get-in conn [:bridge :in-flight] {})
        max-cap (long (or (:max-in-flight conn) default-max-in-flight-swaps))
        stale? (or (not (integer? generation)) (not= (long generation) cur-gen))
        diag #(bridge-diag conn %1 (or %2 {:swap-id swap-id}))]
    (case type
      :bump-generation
      (if (= true authorized?)
        [(update conn :generation inc) []]
        (diag :unauthorized-generation-bump {:generation cur-gen}))

      :register-swap
      (cond
        stale? (diag :stale-generation-ignored {:swap-id swap-id :event-generation generation})
        (not (schema/non-blank-string? swap-id)) (diag :invalid-swap-id nil)
        (contains? in-flight swap-id) (diag :duplicate-bridge-swap nil)
        (>= (count in-flight) max-cap) (diag :bridge-in-flight-cap-exceeded {:swap-id swap-id :cap max-cap})
        :else [(assoc-in conn [:bridge :in-flight swap-id] {:swap-id swap-id :generation cur-gen :status :active}) []])

      (:swap-callback :complete-swap)
      (cond
        stale? (diag :stale-generation-ignored {:swap-id swap-id :event-generation generation})
        (not (contains? in-flight swap-id)) (diag :unknown-bridge-swap nil)
        (= :complete-swap type) [(update-in conn [:bridge :in-flight] dissoc swap-id) []]
        :else [conn []])

      (diag :unknown-bridge-event {:event-type type}))))

;; =============================================================================
;; L-C1B-2: Thin Consensus Ledger Bridge (`[:durable :bridge/htlc]` + `:ledger`)
;; =============================================================================

(defn- coerce-preimage-bytes
  [pre]
  (cond
    (schema/byte-buffer-like? pre) pre
    (and (string? pre) (re-matches #"[0-9a-fA-F]{64}" (str/trim pre)))
    (fressian/hex->bytes (str/lower-case (str/trim pre)))
    :else nil))

(defn- run-consensus-htlc
  [state acct-id asset-id op-fn params post-ledger-fn cell-mut-fn]
  (let [cutover? (cell-shadow/active-cutover? state)
        dur (or (get-in state [:durable :bridge/htlc]) {})
        asset (normalize-asset-id (or asset-id :ECHO))
        nid (normalize-hex acct-id)
        echo? (= :ECHO asset)
        bals (if (and echo? nid)
               {[nid :ECHO] (long (or (get-in state [:ledger nid :balance]) 0))}
               (or (:balances dur) {}))
        htlcs-view (cell-shadow/all-htlcs state)
        res (op-fn {:balances bals :htlcs htlcs-view
                    :used-hashlocks (or (:used-hashlocks dur) #{})
                    :used-hashlock-expiries (or (:used-hashlock-expiries dur) {})}
                   params)]
    (if-not (:ok? res)
      res
      (let [l' (if post-ledger-fn (post-ledger-fn (:ledger res)) (:ledger res))
            dur' (cond-> (if cutover?
                           (-> (dissoc dur :htlcs)
                               (merge (select-keys l' [:used-hashlocks :used-hashlock-expiries])))
                           (merge dur (select-keys l' [:htlcs :used-hashlocks :used-hashlock-expiries])))
                   (not echo?) (assoc :balances (:balances l')))
            st0 (if echo?
                  (let [acct (or (get-in state [:ledger nid])
                                 (account/map->AccountState {:balance 0 :seq 0 :deps []}))]
                    (-> state
                        (assoc-in [:ledger nid] (assoc acct :balance (long (get-in l' [:balances [nid :ECHO]] 0))))
                        (assoc-in [:durable :bridge/htlc] dur')))
                  (assoc-in state [:durable :bridge/htlc] dur'))]
        (if (and cutover? cell-mut-fn)
          (let [cm (cell-mut-fn st0 res)]
            (if (:ok? cm)
              (cond-> (assoc res :state (:state cm))
                (seq (:effects cm)) (assoc :effects (:effects cm)))
              (let [diag-code (or (:diag-code cm) :cell-op-failed)
                    err (or (:error cm) diag-code)
                    fx (conj (vec (or (:effects cm) []))
                             {:fx/type :fx/diagnose :type :diagnose :effect :diagnose
                              :code diag-code :reason diag-code :error err :severity :error
                              :htlc-id (:htlc-id params)})]
                {:ok? false :error err :diag-code diag-code :state state :effects fx})))
          (assoc res :state st0))))))

(defn apply-consensus-htlc-lock
  "Pure consensus adapter delegating `:htlc-lock` to `lock-htlc` into `:cells` (in `:active-cutover`)
   or `[:durable :bridge/htlc]` + `:ledger`. Atomic: Cell failure preserves pre-debit state."
  [state {:keys [htlc-id sender asset-id current-epoch] :as params}]
  (let [eff-asset (or asset-id :ECHO)]
    (run-consensus-htlc
     state sender eff-asset lock-htlc
     (assoc params :asset-id eff-asset)
     #(assoc-in % [:htlcs htlc-id :created-epoch] (long current-epoch))
     (fn [st res]
       (let [h (:htlc res)
             lr (cell-shadow/direct-lock-cell
                 st {:origin-kind :htlc :origin-id (:htlc-id h) :owner (:sender h)
                     :amount (long (:amount h)) :asset-id (:asset-id h)
                     :epoch (long (or current-epoch 0)) :expires-epoch (:timelock-epoch h)
                     :meta {:receiver (:receiver h) :hashlock (:hashlock h) :pair-role (:pair-role h)}})]
         (if (:ok? lr) lr (assoc lr :diag-code :cell-lock-failed)))))))

(defn- run-htlc-consume
  [state acct-k op-fn spend-kind {:keys [htlc-id current-epoch] :as params}]
  (let [e (cell-shadow/get-htlc state htlc-id)]
    (run-consensus-htlc
     state (get e acct-k) (:asset-id e) op-fn params nil
     (fn [st _]
       (let [cr (cell-shadow/direct-consume-cell
                 st {:origin-kind :htlc :origin-id htlc-id :spend-kind spend-kind :epoch (long (or current-epoch (:epoch st) 0))})]
         (if (:ok? cr) cr (assoc cr :diag-code :cell-consume-failed)))))))

(defn apply-consensus-htlc-claim
  "Pure consensus adapter delegating `:htlc-claim` to `claim-htlc` (32-byte or 64-hex preimage).
   Atomic: Cell failure preserves pre-credit state."
  [state {:keys [preimage] :as params}]
  (run-htlc-consume state :receiver claim-htlc :claim (assoc params :preimage (coerce-preimage-bytes preimage))))

(defn apply-consensus-htlc-refund
  "Pure consensus adapter delegating `:htlc-refund` to `refund-htlc`.
   Atomic: Cell failure preserves pre-credit state."
  [state params]
  (run-htlc-consume state :sender refund-htlc :refund params))

;; =============================================================================
;; Kernel Verb Registration (Inverted from `bitecho.kernel` in BIP-060 Wave 1B)
;; =============================================================================

(defn- apply-kernel-htlc
  [state event auth-k op-fn ok-ev-type ok-ev-fn]
  (if (and auth-k (not (kernel/bridge-principal-authorized? state event (get event auth-k))))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :op (:op event)}]]
    (let [cfg (get-in state [:durable :bridge/config])
          eff-epoch (if (integer? (:current-epoch cfg)) (:current-epoch cfg) (:current-epoch event))
          htlc-ledger (or (get-in state [:durable :bridge/htlc]) (init-htlc-ledger))
          res (op-fn htlc-ledger (assoc event :current-epoch eff-epoch))]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/htlc] (:ledger res))
         [{:fx/type :fx/telemetry
           :op :emit-event
           :event (assoc (ok-ev-fn event res) :type ok-ev-type)}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error res)
                 :detail (dissoc res :ok? :error)}]]))))

(defmethod kernel/apply-verb :bridge/htlc-lock
  [state event]
  (apply-kernel-htlc state event :sender lock-htlc :bridge/htlc-locked
                     (fn [ev _] {:htlc-id (:htlc-id ev) :amount (:amount ev)})))

(defmethod kernel/apply-verb :bridge/htlc-claim
  [state event]
  (apply-kernel-htlc state event :caller claim-htlc :bridge/htlc-claimed
                     (fn [_ res] {:htlc-id (:htlc-id res) :amount (:amount res)})))

(defmethod kernel/apply-verb :bridge/htlc-refund
  [state event]
  (apply-kernel-htlc state event nil refund-htlc :bridge/htlc-refunded
                     (fn [_ res] {:htlc-id (:htlc-id res) :amount (:amount res)})))
