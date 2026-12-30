(ns bitecho.murmur.core
  "Core logic for Murmur probabilistic broadcast protocol."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.contagion.core :as contagion]
            [bitecho.core.circle :as circle]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.attestation :as attestation]
            [bitecho.economy.bundle :as bundle]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.economy.rollup :as rollup]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.sieve.core :as sieve]
            [bitecho.streamlet.core :as streamlet]
            [clojure.set :as set]
            [clojure.string :as string]))

(defn initiate-broadcast
  "Initiates a broadcast by generating a deterministic message ID from the payload,
   and selecting up to k random peers from the provided view.
   Returns a map with :message-id, :payload, and :targets."
  [payload rng view k]
  (let [message-id (basalt/bytes->hex (crypto/sha256 payload))
        targets (basalt/select-peers rng view k)]
    {:message-id message-id
     :payload payload
     :targets (distinct targets)}))

(defn- update-cache
  "Adds a message-id to the cache and evicts the oldest if max-size is exceeded.
   Returns the updated cache map."
  [cache message-id max-size]
  (let [current-set (:set cache)
        current-queue (:queue cache)
        new-queue (conj current-queue message-id)
        new-set (conj current-set message-id)]
    (if (> (count new-queue) max-size)
      (let [oldest (peek new-queue)]
        {:set (disj new-set oldest)
         :queue (pop new-queue)})
      {:set new-set
       :queue new-queue})))

(defn receive-gossip
  "Processes an incoming gossip message.
   If the message ID is in the cache, drops it and returns the unmodified cache.
   If unseen, updates the cache, returns the message, and selects k random forward targets.
   Returns a map with :cache, :forward-targets, and :message."
  [seen-cache message rng view k max-cache-size]
  (let [message-id (:message-id message)]
    (if (contains? (:set seen-cache) message-id)
      {:cache seen-cache
       :forward-targets ()
       :message nil}
      (let [new-cache (update-cache seen-cache message-id max-cache-size)
            targets (basalt/select-peers rng view k)]
        {:cache new-cache
         :forward-targets (distinct targets)
         :message message}))))

;; =============================================================================
;; Extracted from `bitecho.state-machine` (BIP-069 Wave 2)
;; =============================================================================

(defn apply-principal-rotation
  "Pure transition applying a §2.4 rotation-continuity record into `(:rotation-registry state)`
   and atomically migrating any ledger balance from `prev-id` into `new-id` (INV-C1 Δ=0).
   Once bound, the retired v0/prior ID is rejected on writes by `account/validate-transfer`.
   On failure, increments `[:diagnostics :principal-rotation-rejected]` and guarantees a
   non-nil counted `:diagnose` command map (Axiom Wave 1D L3)."
  ([state record]
   (apply-principal-rotation state record (pqc/default-mldsa65-provider)))
  ([state record dsa-provider]
   (let [reg (or (:rotation-registry state) (principal/init-rotation-registry))
         res (principal/apply-rotation-binding reg record dsa-provider)]
     (if-not (:ok? res)
       (let [reason (or (:error res) :principal-rotation-rejected)
             diag (merge {:fx/type :fx/diagnose :reason reason}
                         (when (map? (:diagnose res)) (:diagnose res)))]
         (assoc res
                :diagnose diag
                :state (fx/record-diag state :principal-rotation-rejected)))
       (let [next-state (-> state
                            (assoc :rotation-registry (:registry res))
                            (contagion/migrate-rotated-ledger-accounts))]
         {:ok? true
          :prev-principal-id (:prev-principal-id res)
          :new-principal-id (:new-principal-id res)
          :epoch (:epoch res)
          :state next-state})))))

(defn spendable-balance
  "Computes spendable balance for pubkey in consensus mode by subtracting unfinalized pending debits."
  [state pubkey]
  (let [raw-pk (if (string? pubkey) pubkey (when pubkey (basalt/bytes->hex pubkey)))
        pk (contagion/resolve-ledger-id state raw-pk)
        auth-bal (long (or (get-in state [:ledger pk :balance])
                           (when (not= pk raw-pk) (get-in state [:ledger raw-pk :balance]))
                           0))
        pending (or (:pending-receipts state) [])
        burn-debit (reduce (fn [acc r]
                             (if (and (= (:type r) :burn) (= (contagion/resolve-ledger-id state (:sender r)) pk))
                               (+ acc (long (or (:amount r) 0)))
                               acc))
                           0 pending)
        transfer-debit (reduce (fn [acc r]
                                 (if (and (= (:type r) :transfer) (= (contagion/resolve-ledger-id state (:sender r)) pk))
                                   (+ acc (long (or (:amount r) 0)))
                                   acc))
                               0 pending)
        intent-debit (reduce (fn [acc r]
                               (if (and (= (:type r) :settle-intent) (= (contagion/resolve-ledger-id state (:payer r)) pk))
                                 (+ acc (long (or (:amount r) 0)))
                                 acc))
                             0 pending)
        lock-debit (reduce (fn [acc r]
                             (if (and (contains? #{:lock-intent :htlc-lock} (:type r))
                                      (= (contagion/resolve-ledger-id state (or (:payer r) (:sender r))) pk))
                               (+ acc (long (or (:amount r) 0)) (long (or (:burn-amount r) 0)))
                               acc))
                           0 pending)
        voucher-tuples (reduce (fn [acc v]
                                 (let [c (contagion/resolve-ledger-id state (let [c' (:callee v)] (if (string? c') c' (when c' (basalt/bytes->hex c')))))]
                                   (if (= c pk)
                                     (let [caller (or (:caller v) (when-let [hn (:home-node v)] (rendezvous/normalize-home-node hn)) (:sender v))
                                           s-id (or (:session-id v) (:session_id v) (:offer-hash v) (:epoch v))
                                           k [caller s-id]
                                           prev (get acc k 0)
                                           curr (long (or (:cumulative-debit v) (:amount v) (:debit v) 0))]
                                       (assoc acc k (max prev curr)))
                                     acc)))
                               {}
                               (concat (or (:pending-vouchers state) [])
                                       pending))
        voucher-debit (reduce + 0 (vals voucher-tuples))
        total-debit (+ burn-debit transfer-debit intent-debit lock-debit voucher-debit)]
    (- auth-bal total-debit)))

(defn- settle-single-voucher
  "Settles a single compacted DeliveryAck voucher against state, updating ledger and settled tuples.
   Fails closed: requires callee balance >= debit; records failure in :failed-vouchers and queues valid
   underfunded vouchers in :retry-vouchers for retry in subsequent epochs."
  [acc ack closing-epoch min-epoch]
  (let [callee (:callee ack)
        home-node (rendezvous/normalize-home-node (:home-node ack))
        ack (if (contains? ack :home-node) (assoc ack :home-node home-node) ack)
        ack-epoch (:epoch ack)
        tuple [callee home-node ack-epoch]
        reg-set (get-in acc [:home-sets [callee ack-epoch]])
        reg-price (:price reg-set)]
    (cond
      (if (some? min-epoch)
        (or (nil? ack-epoch)
            (< ack-epoch min-epoch)
            (and (some? closing-epoch) (> ack-epoch closing-epoch)))
        (and (some? closing-epoch) (not= ack-epoch closing-epoch)))
      (update acc :failed-vouchers (fnil conj [])
              {:voucher ack
               :epoch ack-epoch
               :reason :expired-epoch})

      (or (nil? reg-set)
          (= :rejected (:status reg-set))
          (not (contagion/node-in-home-set? home-node reg-set))
          (nil? reg-price)
          (not (integer? reg-price))
          (neg? (long reg-price)))
      (update acc :failed-vouchers (fnil conj [])
              {:voucher ack
               :epoch ack-epoch
               :reason :unregistered-home-set})

      :else
      (let [v-res (rendezvous/verify-ack-for-settlement
                   ack
                   {:settlement-epoch closing-epoch
                    :min-settlement-epoch min-epoch
                    :registered-price reg-price
                    :settled-tuples (:settled-voucher-tuples acc)})]
        (if (:valid? v-res)
          (let [debit (:debit v-res)
                ledger (:ledger acc)
                callee-st (get ledger callee (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                callee-bal (or (:balance callee-st) 0)]
            (if (>= callee-bal debit)
              (let [home-st (get ledger home-node (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                    new-callee (assoc callee-st :balance (- callee-bal debit))
                    new-home (assoc home-st :balance (+ (or (:balance home-st) 0) debit))
                    new-ledger (assoc ledger callee new-callee home-node new-home)]
                (-> acc
                    (assoc :ledger new-ledger)
                    (update :settled-voucher-tuples conj tuple)))
              (-> acc
                  (update :failed-vouchers (fnil conj [])
                          {:voucher ack
                           :epoch ack-epoch
                           :debit debit
                           :callee-balance callee-bal
                           :reason :insufficient-callee-balance})
                  (update :retry-vouchers (fnil conj []) ack))))
          (update acc :failed-vouchers (fnil conj [])
                  {:voucher ack
                   :epoch ack-epoch
                   :reason (or (:reason v-res) (:error v-res) :invalid-voucher)}))))))

(defn apply-epoch-voucher-settlement
  "Compacts pending vouchers from epoch 0 through closing-epoch and settles valid vouchers within [min-epoch, closing-epoch], recording and evicting expired vouchers."
  [state closing-epoch]
  (let [pending (or (:pending-vouchers state) [])
        retention (or (get-in state [:config :frozen-log-retention-epochs]) 168)
        min-epoch (max 0 (- closing-epoch retention))
        compacted (bundle/compact-vouchers pending closing-epoch 0)
        settled-tuples (or (:settled-voucher-tuples state) #{})
        ledger (or (:ledger state) {})
        init-acc (assoc state
                        :settled-voucher-tuples settled-tuples
                        :ledger ledger
                        :failed-vouchers []
                        :retry-vouchers [])
        final-acc (reduce (fn [acc ack] (settle-single-voucher acc ack closing-epoch min-epoch))
                          init-acc
                          compacted)
        future-pending (filterv #(and (integer? (:epoch %)) (> (:epoch %) closing-epoch)) pending)
        retained-pending (into (or (:retry-vouchers final-acc) []) future-pending)]
    (-> final-acc
        (assoc :pending-vouchers retained-pending)
        (dissoc :retry-vouchers))))

(defn apply-epoch-treasury-boundary
  "Executes treasury epoch boundary calculations, applying demand-gated mint
   and custody drawdowns or sunset burns to the state.
   Executes `vault/apply-bootstrap-sunset` deterministically BEFORE the `:minted-epochs`
   early-return (BIP-026 §1.1 P1.2, B3).
   Rejects minting for epochs already in :minted-epochs or <= :last-pruned-mint-epoch (B-CARB-5)."
  [state new-epoch]
  (let [sunset-res (vault/apply-bootstrap-sunset state new-epoch)
        state (or (:state sunset-res) state)
        minted-epochs (or (:minted-epochs state) #{})
        last-pruned (long (or (:last-pruned-mint-epoch state) -1))]
    (if (or (contains? minted-epochs new-epoch)
            (<= (long new-epoch) last-pruned))
      state
      (let [cfg (:config state)
            treasury-ctx (contagion/build-tick-treasury-ctx state new-epoch cfg)
            res (treasury/process-treasury-epoch treasury-ctx)
            actual-minted (or (:actual-minted res) 0)
            epoch-mint (or (:epoch-mint res) 0)
            mint-dust (or (:mint-dust res) 0)
            unclaimed-mint (or (:unclaimed-mint res) 0)
            all-mint-shares (or (:all-mint-shares res) {})
            last-fc-ep (long (or (get-in state [:treasury :last-fee-controller-epoch]) -1))
            step-fc? (and (:fee-controller res) (> (long new-epoch) last-fc-ep))
            state-with-custody (cond-> (-> (if-let [l (:ledger res)]
                                             (assoc state :ledger l)
                                             state)
                                           (assoc :skipped-custody-allocations
                                                  (or (:skipped-allocations res) []))
                                           (assoc :sunset-custody-burned
                                                  (max (long (or (:sunset-custody-burned res) 0))
                                                       (long (or (:sunset-custody-burned state) 0)))))
                                 step-fc?
                                 (-> (assoc :fee-scale-bps (:fee-scale-bps res))
                                     (update :treasury merge {:fee-scale-bps (:fee-scale-bps res)
                                                              :fee-controller (:fee-controller res)
                                                              :last-fee-controller-epoch (long new-epoch)}))
                                 (and (:effective-k-bps res) (> (long new-epoch) last-fc-ep))
                                 (assoc-in [:treasury :last-k-bps] (:effective-k-bps res)))
            t-priv (or (:treasury-privkey state) (get-in state [:config :treasury-privkey]))
            t-pub (or (:treasury-pubkey state) (get-in state [:config :treasury-pubkey]))]
        (cond
          (and (seq all-mint-shares) (pos? actual-minted) t-priv t-pub)
          (let [sig (treasury/sign-epoch-mint t-priv new-epoch all-mint-shares mint-dust)]
            (treasury/apply-epoch-mint state-with-custody
                                       {:epoch new-epoch
                                        :epoch-gate epoch-mint
                                        :mint-dust mint-dust
                                        :unclaimed-mint unclaimed-mint
                                        :allocations all-mint-shares
                                        :treasury-pubkey t-pub
                                        :signature sig}))

          (and (seq all-mint-shares) (pos? actual-minted) t-pub)
          ;; JEP-04: Deterministic SMR follower or consensus epoch boundary without local treasury private key
          (let [total-minted (or (:total-minted state-with-custody) 0)
                cap-ok? (if (= :burn-and-recycle (or (:emission-mode cfg) (:emission-mode state-with-custody)))
                          (<= (+ (treasury/total-supply-ech state-with-custody) actual-minted)
                              (treasury/effective-hard-cap state-with-custody))
                          (<= (+ total-minted actual-minted) treasury/max-conditional-mint-supply))]
            (if cap-ok?
              (let [new-ledger (account/apply-mint (or (:ledger state-with-custody) {}) all-mint-shares)]
                (-> state-with-custody
                    (assoc :ledger new-ledger)
                    (assoc :total-minted (+ total-minted actual-minted))
                    (update :minted-epochs (fnil conj #{}) new-epoch)
                    (assoc :mint-dust mint-dust)
                    (assoc-in [:epoch-mint-dust new-epoch] mint-dust)
                    (update :unclaimed-mint (fnil + 0) unclaimed-mint)
                    (assoc-in [:epoch-unclaimed-mint new-epoch] unclaimed-mint)))
              state-with-custody))

          (and (pos? epoch-mint) t-pub)
          (-> state-with-custody
              (assoc :mint-dust mint-dust)
              (assoc-in [:epoch-mint-dust new-epoch] mint-dust)
              (update :unclaimed-mint (fnil + 0) unclaimed-mint)
              (assoc-in [:epoch-unclaimed-mint new-epoch] unclaimed-mint))

          :else
          state-with-custody)))))

(defn prune-receipt-tracking
  "Prunes :known-receipt-order, :executed-receipt-order, :known-receipt-ids,
   :executed-receipt-ids, and :receipt-epochs against `finalized_epoch - SAFETY`
   with `max-tracked-receipts` as secondary cap (BIP-027 S1.1).
   Preserves bare-string vector element shape for rollback compatibility."
  ([state]
   (prune-receipt-tracking state (:config state)))
  ([state cfg]
   (let [has-tracking? (or (seq (:known-receipt-order state))
                           (seq (:executed-receipt-order state))
                           (seq (:known-receipt-ids state))
                           (seq (:executed-receipt-ids state))
                           (seq (:receipt-epochs state)))]
     (if-not has-tracking?
       state
       (let [cfg (or cfg (:config state) {})
             safety (long (or (:receipt-replay-safety-epochs cfg)
                              (get-in state [:config :receipt-replay-safety-epochs])
                              contagion/default-receipt-replay-safety-epochs))
             max-tracked (long (or (:max-tracked-receipts cfg)
                                   (get-in state [:config :max-tracked-receipts])
                                   10000))
             fin-ep (contagion/effective-finalized-epoch state)
             cutoff (- fin-ep safety)
             ;; Stamp any un-stamped entries with fin-ep when fin-ep > 0 (never epoch 0)
             st-stamped (if (pos? fin-ep)
                          (contagion/stamp-legacy-receipt-epochs state)
                          state)
             ep-map (or (:receipt-epochs st-stamped) {})
             [next-known next-known-ord]
             (contagion/prune-receipt-vector-by-horizon (:known-receipt-ids st-stamped)
                                                        (:known-receipt-order st-stamped)
                                                        ep-map
                                                        cutoff
                                                        max-tracked)
             [next-exec next-exec-ord]
             (contagion/prune-receipt-vector-by-horizon (:executed-receipt-ids st-stamped)
                                                        (:executed-receipt-order st-stamped)
                                                        ep-map
                                                        cutoff
                                                        max-tracked)
             live-ids (set/union next-known next-exec (set next-known-ord) (set next-exec-ord))
             pruned-ep-map (select-keys ep-map live-ids)]
         (assoc st-stamped
                :known-receipt-ids next-known
                :known-receipt-order next-known-ord
                :executed-receipt-ids next-exec
                :executed-receipt-order next-exec-ord
                :receipt-epochs pruned-ep-map))))))

(defn handle-receive-sieve-echo
  "Handles an incoming Sieve Echo message.
   Validates control frame signature before recording vote.
   Uses integer vote counters instead of set intersection for threshold checks.
   If E-hat is reached, transitions to Sieve-Delivered and broadcasts Contagion Ready."
  [state event]
  (let [cfg (:config state)
        require-signed? (get cfg :require-signed-control-frames true)
        valid-frame? (sieve/validate-control-frame event :sieve-echo require-signed?)]
    (if-not valid-frame?
      {:state state :commands []}
      (let [echo-sample (:global-echo-sample state)
            E-hat (contagion/effective-sample-threshold (:echo-sample-size cfg 10)
                                                        (:echo-threshold cfg 7)
                                                        (count echo-sample))
            sender (:sender event)
            message-id (:message-id event)
            received-echoes (get (:received-echoes state) message-id #{})
            sieve-delivered-set (:sieve-delivered-set state)]
        (if (and (contains? echo-sample sender)
                 (not (contains? received-echoes sender)))
          (let [current-epoch (or (:epoch state) 0)
                new-received-echoes (conj received-echoes sender)
                old-count (get-in state [:echo-vote-counts message-id] 0)
                new-count (inc old-count)
                state-with-echo (-> state
                                    (assoc-in [:received-echoes message-id] new-received-echoes)
                                    (assoc-in [:echo-vote-counts message-id] new-count)
                                    (assoc-in [:epoch-to-message-roles current-epoch message-id] :echo))]
            (if (and (>= new-count E-hat)
                     (not (contains? sieve-delivered-set message-id)))
              (let [state-sieve-delivered (update state-with-echo :sieve-delivered-set (fnil conj #{}) message-id)]
                (contagion/transition-to-ready state-sieve-delivered message-id))
              {:state state-with-echo :commands []}))
          {:state state :commands []})))))

(defn apply-transfer-payload-to-ledger
  "Deserializes a transfer from payload-bytes and applies it to ledger if valid.
   Supports canonical Fressian payload bytes as well as legacy EDN UTF-8 strings.
   Optional `opts` map (`:network-uri`, `:strict-network-uri?`) enforces cross-network replay protection.
   Returns the updated ledger map, or nil if invalid/failed."
  ([ledger payload-bytes]
   (apply-transfer-payload-to-ledger ledger payload-bytes nil))
  ([ledger payload-bytes opts]
   (try
     (let [pb (fressian/to-byte-array payload-bytes)
           payload-data (contagion/thaw-payload-data pb)
           transfer-map (cond
                          (and (map? payload-data) (:transfer payload-data)) (:transfer payload-data)
                          (record? payload-data) payload-data
                          :else nil)]
       (if transfer-map
         (let [transfer-map (if (tagged-literal? transfer-map)
                              (:form transfer-map)
                              (into {} transfer-map))
               sig (cond
                     (fressian/bytes? (:signature transfer-map)) (:signature transfer-map)
                     (vector? (:signature transfer-map)) (fressian/to-byte-array (:signature transfer-map))
                     (string? (:signature transfer-map)) (if (re-matches #"^[0-9a-fA-F]+$" (:signature transfer-map))
                                                           (fressian/hex->bytes (:signature transfer-map))
                                                           (fressian/utf8->bytes (:signature transfer-map)))
                     (and (seqable? (:signature transfer-map)) (every? number? (:signature transfer-map))) (fressian/to-byte-array (:signature transfer-map))
                     :else contagion/empty-bytes)
               transfer-map (assoc transfer-map :signature sig)
               transfer (account/map->Transfer transfer-map)
               sender (:sender transfer)
               sender-state (get ledger sender)
               rot-reg (when (map? opts) (:rotation-registry opts))
               prev->new (:prev->new rot-reg)
               raw-receiver (:receiver transfer)
               receiver (if (and (seq prev->new) (string? raw-receiver))
                          (let [norm (principal/normalize-id raw-receiver {:allow-v0? true})
                                start-id (if (:ok? norm) (:principal-id norm) raw-receiver)]
                            (if (contains? prev->new start-id)
                              (principal/resolve-authoritative-id rot-reg start-id)
                              raw-receiver))
                          raw-receiver)]
           (if (and sender-state (account/validate-transfer sender-state transfer opts))
             (let [ledger-with-receiver (if (and receiver (not (contains? ledger receiver)))
                                          (assoc ledger receiver (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                          ledger)]
               (account/apply-transfer ledger-with-receiver transfer opts))
             nil))
         nil))
     (catch #?(:clj Exception :cljs :default) _
       nil))))

(defn apply-payload-to-ledger
  "Attempts to parse a payload and apply any transfer to the ledger.
   Returns the updated state if successful, or the original state on failure."
  [state payload-bytes]
  (if-let [new-ledger (apply-transfer-payload-to-ledger (:ledger state) payload-bytes (contagion/transfer-validation-opts state))]
    (assoc state :ledger new-ledger)
    state))

(defn canonical-unexecuted-finalized-chain
  "Walks the canonical ancestor chain from :latest-finalized-block-hash backwards via :parent-hash,
   stopping at genesis or an executed finalized block.
   Returns unexecuted canonical blocks in oldest-first order."
  ([state]
   (let [latest-hash (:latest-finalized-block-hash state)
         finalized-set (or (:finalized-blocks state) #{})
         executed-hashes (or (:executed-finalized-blocks state) #{})
         blocks (or (:blocks state) {})
         genesis-equiv? (fn [h]
                          (or (nil? h)
                              (= h "genesis")
                              (= h "0000000000000000000000000000000000000000000000000000000000000000")))
         valid-root? (fn [h]
                       (or (genesis-equiv? h)
                           (contains? executed-hashes h)))
         max-sync-depth (long (or (get-in state [:config :max-ancestor-sync-depth]) 16))
         last-exec (long (or (:last-executed-finalized-epoch state) 0))
         walk-rooted-chain (fn [start-hash]
                             (loop [curr start-hash
                                    visited #{}
                                    acc ()]
                               (cond
                                 (valid-root? curr)
                                 (vec acc)

                                 (contains? visited curr)
                                 []

                                 :else
                                 (if-let [b (get blocks curr)]
                                   (recur (:parent-hash b)
                                          (conj visited curr)
                                          (cons (assoc b :hash curr) acc))
                                   (let [oldest-epoch (long (or (:epoch (first acc)) 0))
                                         newest-epoch (long (or (:epoch (last acc)) oldest-epoch))
                                         gap-depth (- newest-epoch last-exec)]
                                     (if (and (seq acc)
                                              (contains? finalized-set latest-hash)
                                              (> gap-depth max-sync-depth))
                                      ;; JEP-03: Healed after partition exceeding max-ancestor-sync-depth
                                       (assoc-in (vec acc) [0 :gap-jumped?] true)
                                       []))))))
         walk-res (when (and latest-hash (get blocks latest-hash))
                    (walk-rooted-chain latest-hash))
         rooted-fallback (fn []
                           (let [pending-hashes (set/difference finalized-set executed-hashes)]
                             (->> pending-hashes
                                  (keep (fn [h]
                                          (let [chain (walk-rooted-chain h)]
                                            (when (and (seq chain) (not (:gap-jumped? (first chain))))
                                              (when-let [b (get blocks h)]
                                                (assoc b :hash h))))))
                                  (sort-by (juxt (comp long :epoch) :hash))
                                  vec)))]
     (cond
       (and (seq walk-res) (not (:gap-jumped? (first walk-res))))
       walk-res

       (seq (rooted-fallback))
       (rooted-fallback)

       (seq walk-res)
       walk-res

        ;; Fallback if :latest-finalized-block-hash not set or not in :blocks
       :else
       (let [pending-hashes (set/difference finalized-set executed-hashes)]
         (->> pending-hashes
              (keep (fn [h]
                      (when (seq (walk-rooted-chain h))
                        (when-let [b (get blocks h)]
                          (assoc b :hash h)))))
              (sort-by (juxt (comp long :epoch) :hash))
              vec)))))
  ([blocks finalized-set executed latest-hash]
   (canonical-unexecuted-finalized-chain {:blocks blocks
                                          :finalized-blocks finalized-set
                                          :executed-finalized-blocks executed
                                          :latest-finalized-block-hash latest-hash})))

(defn verify-reconfigure-membership?
  "Verifies a :reconfigure-membership receipt.
   BIP-024 §2.5 (F5): When `:root-owner-multisig` is configured in state/config (or
   `:require-root-quorum-reconfigure? true`), single-key `:treasury-pubkey` authorization
   is rejected and `>= threshold` distinct Root Association signatures (`:root-signatures`
   or `0x04` `:multisig-mldsa65` `:principal-proof` with `:context :tx`) are required
   (excluding `:advisory-twin-pubkeys`). When `:require-pqc-identity?` is true, classical
   Ed25519 signatures are rejected fail-closed."
  [state receipt]
  (let [root-ms (or (:root-owner-multisig state) (get-in state [:config :root-owner-multisig]))
        root-pid-raw (or (:root-principal-id state) (get-in state [:config :root-principal-id]))
        root-pid (when (and (string? root-pid-raw)
                            (string/starts-with? (string/lower-case (string/trim root-pid-raw)) "echp1"))
                   (let [r (principal/normalize-id root-pid-raw {:allow-v0? false})]
                     (when (:ok? r) (:principal-id r))))
        require-pqc? (boolean (or (:require-pqc-identity? state)
                                  (get-in state [:config :require-pqc-identity?])))
        allow-v0? (not require-pqc?)
        require-root? (or (map? root-ms)
                          (boolean root-pid)
                          (boolean (:require-root-quorum-reconfigure? state))
                          (boolean (get-in state [:config :require-root-quorum-reconfigure?])))
        t-pub (or (:treasury-pubkey state) (get-in state [:config :treasury-pubkey]))
        rid (:receipt-id receipt)
        eff-ep (:effective-epoch receipt)
        vals-coll (:validators receipt)
        mesh-coll (:mesh-nodes receipt)
        sig (:signature receipt)
        pproof (or (:principal-proof receipt) (get receipt "principal_proof"))
        base-ok? (and (string? rid)
                      (not (string/blank? rid))
                      (integer? eff-ep)
                      (>= (long eff-ep) 0)
                      (coll? vals-coll)
                      (seq vals-coll)
                      (some? mesh-coll)
                      (seq (deploy/canonical-membership-mesh mesh-coll)))]
    (boolean
     (when base-ok?
       (let [msg-bytes (contagion/reconfigure-membership-signing-bytes rid eff-ep vals-coll mesh-coll)
             twins (or (:advisory-twin-pubkeys state) #{})]
         (if require-root?
           (let [root-sigs (:root-signatures receipt)
                 min-root-th (max 2 (long (or (:threshold root-ms) 2)))
                 pproof-ok? (and (map? pproof)
                                 (string? root-pid)
                                 (not (circle/advisory-twin? twins root-pid))
                                 (let [ver (principal/verify-principal-proof
                                            root-pid msg-bytes pproof
                                            (pqc/default-mldsa65-provider)
                                            {:context :tx :allow-v0? allow-v0?})
                                       ms-thresh (long (or (get-in pproof [:multisig-descriptor :threshold]) 0))]
                                   (and (true? (:ok? ver))
                                        (= :multisig-mldsa65 (:signer-alg ver))
                                        (>= ms-thresh min-root-th))))
                 sigs-ok? (when (map? root-sigs)
                            (let [th (long (or (:threshold root-ms) 2))]
                              (:ok? (principal/verify-threshold
                                     (:pubkeys root-ms)
                                     msg-bytes
                                     root-sigs
                                     th
                                     {:context :tx
                                      :allow-v0? allow-v0?
                                      :pqc-only? (not allow-v0?)
                                      :advisory-twins twins
                                      :dsa-provider (pqc/default-mldsa65-provider)
                                      :skip-context-wrap? true}))))]
             (or pproof-ok? (boolean sigs-ok?)))
           (let [t-pid (when (and (string? t-pub)
                                  (string/starts-with? (string/lower-case (string/trim t-pub)) "echp1"))
                         (let [r (principal/normalize-id t-pub {:allow-v0? false})]
                           (when (:ok? r) (:principal-id r))))]
             (cond
               (and (map? pproof) (string? t-pub) (not (string/blank? t-pub)))
               (let [signer-id (or t-pid (circle/normalize-spki-pubkey t-pub))
                     ver (when signer-id
                           (principal/verify-principal-proof
                            signer-id msg-bytes pproof
                            (pqc/default-mldsa65-provider)
                            {:context :tx :allow-v0? allow-v0?}))]
                 (and (true? (:ok? ver))
                      (or allow-v0? (principal/pqc-signer-alg? (:signer-alg ver)))))

               (and allow-v0?
                    (nil? t-pid)
                    (string? t-pub)
                    (not (string/blank? t-pub))
                    (some? sig))
               (try
                 (let [pub-bytes (if (string? t-pub) (fressian/hex->bytes t-pub) (fressian/to-byte-array t-pub))
                       sig-bytes (cond
                                   (fressian/bytes? sig) sig
                                   (string? sig) (fressian/hex->bytes sig)
                                   :else (fressian/to-byte-array sig))]
                   (crypto/verify pub-bytes msg-bytes sig-bytes))
                 (catch #?(:clj Exception :cljs :default) _
                   false))

               :else false))))))))

(defn apply-bounty-create-state
  "Internal helper."
  [s r default-ep]
  (let [bounty-id (:bounty-id r)
        m-pub (or (:maintainer-pubkey r) (:payer r))
        m-pub-hex (contagion/canonical-bounty-party-id s m-pub)
        gross (long (or (:gross-amount r) (:amount r) 0))
        m-acct (when m-pub-hex (get-in s [:ledger m-pub-hex]))
        m-bal (long (or (:balance m-acct) 0))
        take-bps (long (or (:take-bps r) 50))
        builder-bps (long (or (:builder-bps r) 8450))
        bps-valid? (and (>= take-bps 0) (>= builder-bps 0) (<= (+ take-bps builder-bps) 10000))
        existing (cell-shadow/get-bounty s bounty-id)
        created-ep (long (or (:epoch r) default-ep 0))
        subnet-id (or (:subnet-id r) "global")
        target-bip (or (:target-bip-cid r) (:bip-cid r))]
    (if (and (string? bounty-id) (not (string/blank? bounty-id))
             m-pub-hex (pos? gross) bps-valid? m-acct (>= m-bal gross) (nil? existing))
      (let [s-deb (assoc-in s [:ledger m-pub-hex] (assoc m-acct :balance (- m-bal gross)))
            lr (cell-shadow/direct-lock-cell
                s-deb {:origin-kind :bounty-escrow :origin-id bounty-id :owner m-pub-hex
                       :amount gross :asset-id :ECHO :epoch created-ep
                       :meta {:gross-amount gross :subnet-id subnet-id :target-bip-cid target-bip
                              :take-bps take-bps :builder-bps builder-bps}})]
        (if (:ok? lr) {:ok? true :state (:state lr)} {:ok? false}))
      {:ok? false})))

(defn apply-bounty-settle-state
  "Internal helper."
  [s r settle-ep allow-same-ba?]
  (let [bounty-id (:bounty-id r)
        b-escrow (cell-shadow/get-bounty s bounty-id)
        m-id (contagion/canonical-bounty-party-id s (:maintainer-pubkey r))
        builder-hex (contagion/canonical-bounty-party-id s (:builder-pubkey r))
        auditor-hex (contagion/canonical-bounty-party-id s (:auditor-pubkey r))
        escrow-m-id (when b-escrow (contagion/canonical-bounty-party-id s (:maintainer-pubkey b-escrow)))
        claim (:claim r)
        m-als (when m-id (contagion/bounty-role-aliases s (:maintainer-pubkey r) (:maintainer-pubkey b-escrow) (get-in claim [:maintainer :pubkey])))
        b-als (when builder-hex (contagion/bounty-role-aliases s (:builder-pubkey r) (get-in claim [:builder :pubkey])))
        a-als (when auditor-hex (contagion/bounty-role-aliases s (:auditor-pubkey r) (get-in claim [:auditor :pubkey])))]
    (if (and b-escrow (= :locked (:status b-escrow))
             m-id builder-hex auditor-hex escrow-m-id (= m-id escrow-m-id)
             (principal/identity-aliases-disjoint? m-als b-als)
             (principal/identity-aliases-disjoint? m-als a-als)
             (or (and allow-same-ba? (= builder-hex auditor-hex))
                 (principal/identity-aliases-disjoint? b-als a-als)))
      (let [b-net (long (or (:builder-net b-escrow) 0))
            a-net (long (or (:auditor-net b-escrow) 0))
            proto-take (long (or (:protocol-take b-escrow) 0))
            created-ep (or (:created-epoch b-escrow) settle-ep)
            ledger-0 (:ledger s)
            b-acct (get ledger-0 builder-hex (account/map->AccountState {:balance 0 :seq 0 :deps []}))
            ledger-1 (assoc ledger-0 builder-hex (assoc b-acct :balance (+ (or (:balance b-acct) 0) b-net)))
            a-acct (get ledger-1 auditor-hex (account/map->AccountState {:balance 0 :seq 0 :deps []}))
            ledger-2 (assoc ledger-1 auditor-hex (assoc a-acct :balance (+ (or (:balance a-acct) 0) a-net)))
            s-paid (-> s
                       (assoc :ledger ledger-2)
                       (update :total-burned (fnil + 0) proto-take)
                       (update-in [:epoch-settlement-takes created-ep] (fnil + 0) proto-take))
            cr (cell-shadow/direct-consume-cell
                s-paid {:origin-kind :bounty-escrow :origin-id bounty-id :spend-kind :release :epoch settle-ep})]
        (if (:ok? cr) {:ok? true :state (:state cr)} {:ok? false}))
      {:ok? false})))

(defn eval-escrow-release-auth
  "Internal helper."
  [s escrow escrow-id ev cur-ep mode v1-auth-fn]
  (let [payer (:payer escrow)
        receiver (:receiver escrow)
        d-hash (:deliverable-hash escrow)
        p-hash (:puzzle-hash escrow)
        expires-ep (long (or (:expires-epoch escrow) 0))
        amount (if (integer? (:amount escrow)) (long (:amount escrow)) 0)
        cfg-bps (or (:settlement-take-bps s) (get-in s [:config :settlement-take-bps]) burn/default-settlement-take-bps)
        tb-res (contagion/resolve-escrow-release-take-bps s escrow cfg-bps)
        raw-sol (:solution ev)
        sol (contagion/normalize-release-solution raw-sol)
        replay-ok? (contagion/release-bounty-replay-safe? escrow ev raw-sol)
        preimage (:preimage ev)
        payer-sig (:payer-signature ev)
        sender (:sender ev)
        sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))
        htlc-cid (puzzle/standard-htlc-cid)
        custom-p? (and (some? p-hash) (not= p-hash htlc-cid))
        eff-psrc (or (:puzzle-source ev) (when (= p-hash htlc-cid) puzzle/standard-htlc-puzzle-source))
        eff-bps (if (:ok? tb-res) (:take-bps tb-res) cfg-bps)
        env-ctx (contagion/build-release-puzzle-env escrow escrow-id amount payer receiver d-hash p-hash cur-ep eff-bps)
        p-res (when (and (:ok? tb-res) replay-ok? (pos? amount) p-hash eff-psrc (some? sol) (<= cur-ep expires-ep))
                (puzzle/eval-puzzle eff-psrc sol env-ctx))
        puzzle-auth? (boolean (and p-res (:valid? p-res)
                                   (or (not= :gossip mode) (contagion/escrow-conditions-valid? (:conditions p-res)))))
        payer-id (contagion/resolve-ledger-id s payer)
        receiver-id (contagion/resolve-ledger-id s receiver)
        sender-id (contagion/resolve-ledger-id s sender-hex)
        payer-v1? (and (string? payer-id) (string/starts-with? payer-id "echp1"))
        payer-sig-ok? (and (not custom-p?)
                           (if (and v1-auth-fn payer-v1?)
                             (and (= sender-id payer-id) (boolean (v1-auth-fn payer-id sender-hex)))
                             (or (= (if (= :block mode) sender-id sender-hex) (if (= :block mode) payer-id payer))
                                 (and (string? payer-sig) (escrow/verify-escrow-release-sig payer escrow-id d-hash payer-sig)))))
        preimage-sig-ok? (and (not custom-p?) (string? preimage) (<= cur-ep expires-ep)
                              (or (= :gossip mode) (nil? sender-hex) (= sender-id receiver-id) (= sender-id payer-id)))
        base-ok? (and (:ok? tb-res) replay-ok? (pos? amount) (not puzzle-auth?))
        payer-auth? (and base-ok? payer-sig-ok?
                         (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :payer-authorized} env-ctx)))
        preimage-auth? (and base-ok? (not payer-auth?) preimage-sig-ok?
                            (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :preimage :preimage preimage} env-ctx)))]
    {:amount amount :tb-res tb-res :replay-ok? replay-ok? :eff-take-bps eff-bps
     :puzzle-res p-res :puzzle-auth? puzzle-auth? :payer-auth? payer-auth? :preimage-auth? preimage-auth?
     :solution sol :sender-hex sender-hex}))

(defn apply-escrow-release-state
  "Internal helper."
  [s escrow escrow-id amount eff-take-bps cur-ep max-tracked puzzle-auth? puzzle-res]
  (let [commit (fn [ledger take-amt]
                 (let [[ns-ids ns-ord] (contagion/fifo-track (:settled-escrow-ids s) (:settled-escrow-order s) escrow-id max-tracked)
                       s-paid (-> s
                                  (assoc :ledger ledger :settled-escrow-ids ns-ids :settled-escrow-order ns-ord)
                                  (update :total-burned (fnil + 0) take-amt)
                                  (update-in [:epoch-settlement-takes cur-ep] (fnil + 0) take-amt))
                       cr (cell-shadow/direct-consume-cell s-paid {:origin-kind :escrow :origin-id escrow-id :spend-kind :release :epoch cur-ep})]
                   (if (:ok? cr) {:ok? true :state (:state cr)} {:ok? false :error (:error cr)})))]
    (if puzzle-auth?
      (let [conditions (:conditions puzzle-res)
            settled-res (contagion/apply-escrow-puzzle-conditions (:ledger s) conditions eff-take-bps)]
        (if-not (:ok? settled-res)
          {:ok? false :error (or (:error settled-res) :escrow-vault-condition-forbidden)}
          (commit (:ledger settled-res) (:total-take settled-res))))
      (let [take-amt (escrow/calculate-escrow-settlement-take amount eff-take-bps)
            net-amt (- amount take-amt)
            receiver-id (contagion/resolve-ledger-id s (:receiver escrow))
            r-acct (get-in s [:ledger receiver-id] (account/map->AccountState {:balance 0 :seq 0 :deps []}))]
        (commit (assoc (:ledger s) receiver-id (assoc r-acct :balance (+ (or (:balance r-acct) 0) net-amt)))
                take-amt)))))

(defn handle-submit-transcript
  "Handles bilateral transcript submission and dispute resolution.
   Evaluates the transcript against the frozen epoch message set,
   stages consensus receipt or updates standalone state and mesh weights."
  [state event]
  (let [raw (or (:transcript event) (:payload event) event)
        transcript (if (record? raw)
                     raw
                     (try (attestation/map->EpochTranscript raw) (catch #?(:clj Exception :cljs :default) _ nil)))
        event-sender (:sender event)
        sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
        pa (when transcript (:peer-a transcript))
        pb (when transcript (:peer-b transcript))]
    (if-not (and transcript
                 (string? pa)
                 (string? pb)
                 (not= pa pb)
                 (seq (:message-roles transcript))
                 (or (nil? sender-hex) (contains? #{pa pb} sender-hex)))
      {:state state :commands []}
      (let [resolved-cp (contagion/resolve-counterparty-frozen-ids event transcript state)]
        (if-not (:ok? resolved-cp)
          {:state state :commands []}
          (let [epoch (:epoch transcript)
                local-frozen-ids (or (get-in state [:frozen-epoch-messages epoch])
                                     (get-in state [:epoch-to-messages epoch])
                                     #{})
                node-pub (:node-pubkey state)
                local-is-party? (contains? #{pa pb} node-pub)
                dispute-res (if (and (attestation/mutually-signed? transcript)
                                     (or (empty? local-frozen-ids) (not local-is-party?)))
                              {:status :settled :credit #{pa pb} :strike nil}
                              (let [counterparty-frozen-ids (:ids resolved-cp)
                                    local-frozen-roles-map (or (get-in state [:frozen-epoch-message-roles epoch])
                                                               (get-in state [:epoch-to-message-roles epoch])
                                                               {})
                                    auth-roles (contagion/derive-authoritative-roles local-frozen-ids local-frozen-roles-map)
                                    frozen-log-roles (attestation/reconcile-message-roles
                                                      local-frozen-ids
                                                      counterparty-frozen-ids
                                                      auth-roles)]
                                (attestation/evaluate-transcript-dispute transcript frozen-log-roles)))
                p1 (first (sort [pa pb]))
                p2 (second (sort [pa pb]))
                pair-tuple [epoch p1 p2]]
            (if (contains? (or (:settled-transcript-pairs state) #{}) pair-tuple)
              {:state state :commands []}
              (case (:status dispute-res)
                (:settled :half-signed-fault)
                (if (contagion/consensus-mode? state)
                  (let [rid (str "transcript:" epoch ":" p1 ":" p2 ":" (:digest transcript))
                        expected-cp (if (= node-pub pb) pa pb)
                        cp-log (or (:counterparty-frozen-log event)
                                   (:peer-frozen-log event)
                                   (get-in state [:peer-frozen-logs [epoch expected-cp]]))
                        prover-log (or (:prover-frozen-log event)
                                       (when-let [priv (or (:node-private-key state) (get-in state [:keypair :private]))]
                                         (when (and (= node-pub pa) (seq local-frozen-ids))
                                           (attestation/sign-frozen-log epoch node-pub local-frozen-ids priv))))
                        rcpt {:receipt-id rid
                              :type :transcript
                              :epoch epoch
                              :peer-a pa
                              :peer-b pb
                              :transcript (into {} transcript)
                              :counterparty-frozen-log cp-log
                              :prover-frozen-log prover-log}
                        staged (contagion/stage-receipt state rcpt)]
                    (if (:ok? staged)
                      {:state (:state staged) :commands []}
                      {:state state :commands []}))
                  (let [strike-peer (:strike dispute-res)
                        s1 (if strike-peer
                             (update-in state [:fault-strikes strike-peer] (fnil inc 0))
                             state)
                        s2 (update s1 :settled-transcript-pairs (fnil conj #{}) pair-tuple)
                        credited (:credit dispute-res)
                        role-cnt (count (:message-roles transcript))
                        s3 (contagion/update-attested-mesh-weights s2 epoch credited role-cnt)]
                    {:state s3 :commands []}))
                {:state state :commands []}))))))))

(defn handle-register-home-set
  "Registers a home set of nodes for Callee B for an epoch.
   Enforces fixed price p_B per (callee, epoch): mid-epoch re-registration
   at a different price is rejected unless targeting a new epoch."
  [state event]
  (let [callee (:callee event)
        event-sender (:sender event)
        sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
        callee-hex (when callee (if (string? callee) callee (basalt/bytes->hex callee)))]
    (if-not (or (nil? sender-hex)
                (= callee-hex sender-hex)
                (principal/principal-equal? callee-hex sender-hex (:rotation-registry state)))
      {:state state :commands []}
      (let [current-epoch (or (:epoch event) (:epoch state) 0)
            raw-candidates (or (:candidates event) [])
            candidates (mapv (fn [c] (if (contains? c :node-id) (assoc c :node-id (rendezvous/normalize-home-node (:node-id c))) c)) raw-candidates)
            p-b (or (:price event) (:p-b event) 0)
            p-b-max (or (:price-max event) (:p-b-max event) p-b)
            tuple [callee current-epoch]
            existing (get-in state [:home-sets tuple])]
        (if (and existing (some? (:price existing)) (not= (:price existing) p-b))
          {:state state :commands []}
          (let [reg-result (rendezvous/register-home-set candidates p-b p-b-max)]
            (if (contagion/consensus-mode? state)
              (let [rid (str "home-set:" callee ":" current-epoch)
                    staged (contagion/stage-receipt state
                                                    {:receipt-id rid
                                                     :type :register-home-set
                                                     :callee callee
                                                     :epoch current-epoch
                                                     :candidates candidates
                                                     :price p-b
                                                     :price-max p-b-max})]
                (if (:ok? staged)
                  {:state (assoc-in (:state staged) [:home-sets tuple] reg-result)
                   :commands (contagion/receipt-gossip-commands state staged)}
                  {:state state
                   :commands []}))
              {:state (assoc-in state [:home-sets tuple] reg-result)
               :commands []})))))))

(defn handle-refund-intent
  "Handles request to refund escrowed funds on timeout or receiver voluntary refund."
  [state event]
  (if-not (or (nil? (:epoch event)) (integer? (:epoch event)))
    {:state state :commands []}
    (let [escrow-id (:escrow-id event)
          escrow (cell-shadow/get-escrow state escrow-id)
          event-sender (:sender event)
          sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
          current-epoch (long (if (and (contagion/consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                                (:epoch state)
                                (or (:epoch event) (:epoch state) 0)))]
      (if-not (and escrow (= :locked (:status escrow)))
        {:state state :commands []}
        (let [payer (:payer escrow)
              receiver (:receiver escrow)
              payer-id (contagion/resolve-ledger-id state payer)
              receiver-id (contagion/resolve-ledger-id state receiver)
              sender-id (contagion/resolve-ledger-id state sender-hex)
              expires-epoch (long (or (:expires-epoch escrow) 0))
              amount (long (:amount escrow))
              sender-v1? (and (string? sender-id) (string/starts-with? sender-id "echp1"))
              sender-auth-ok? (if (and sender-v1? (some? sender-hex))
                                (contagion/payer-write-authorized? state event sender-id sender-hex)
                                true)
              timeout? (and (integer? (:expires-epoch escrow))
                            (or (> current-epoch expires-epoch)
                                (and (zero? expires-epoch) (>= current-epoch 0)))
                            (or (nil? sender-hex)
                                (and (contains? #{payer-id receiver-id} sender-id) sender-auth-ok?)))
              receiver-voluntary? (and (some? sender-hex) (= sender-id receiver-id) sender-auth-ok?)]
          (if-not (or timeout? receiver-voluntary?)
            {:state state :commands []}
            (if (contagion/consensus-mode? state)
              (let [pending-receipts (or (:pending-receipts state) [])
                    conflicting? (or (contains? (or (:known-receipt-ids state) #{}) (str "release:" escrow-id))
                                     (some (fn [r] (and (= (:type r) :release-intent) (= (:escrow-id r) escrow-id))) pending-receipts))]
                (if conflicting?
                  {:state (fx/record-diag state :conflicting-escrow-intent)
                   :commands []}
                  (let [rid (or (:receipt-id event) (str "refund:" escrow-id))
                        pproof (or (:principal-proof event) (get event "principal_proof"))
                        rcpt (cond-> {:receipt-id rid
                                      :type :refund-intent
                                      :escrow-id escrow-id
                                      :sender (if (map? pproof) sender-id sender-hex)}
                               (some? (:epoch event)) (assoc :epoch (:epoch event))
                               (map? pproof) (assoc :principal-proof pproof))]
                    (if (and (map? pproof)
                             (not (contagion/receipt-sig-valid-or-exempt? state rcpt (:sender rcpt))))
                      (contagion/reject-non-proof-pqc state :refund-intent :sender (:sender rcpt))
                      (contagion/stage-and-gossip state rcpt)))))
              (let [rr (contagion/apply-escrow-refund-state state escrow-id payer amount current-epoch
                                                            (long (or (get-in state [:config :max-tracked-receipts]) 10000)))]
                (if (:ok? rr)
                  {:state (:state rr) :commands []}
                  (contagion/diag-reject state (or (:diag-code rr) :cell-consume-failed) {:escrow-id escrow-id :error (:error rr)}))))))))))

(defn build-checkpoint-snapshot
  "Constructs a checkpoint payload from the current node state, attaching a local validator attestation if keypair is present."
  [state]
  (let [fin-epoch (long (or (:last-executed-finalized-epoch state) 0))
        b-hash (:latest-finalized-block-hash state)
        raw-block (when b-hash (get-in state [:blocks b-hash]))
        block (when raw-block (if (record? raw-block) raw-block (streamlet/map->Block raw-block)))
        active-res (streamlet/resolve-active-validators state fin-epoch)
        vals-vec (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state))
        mesh-map (deploy/canonical-membership-mesh (or (:mesh-nodes state) (get-in state [:config :mesh-nodes]) vals-vec))
        schema-ver (long (or (get-in state [:config :snapshot-schema-version])
                             (:snapshot-schema-version state)
                             1))
        base-snap {:finalized-epoch fin-epoch
                   :latest-finalized-block-hash b-hash
                   :latest-finalized-block (when block (into {} block))
                   :depth (long (or (get-in state [:block-depths b-hash]) fin-epoch 1))
                   :ledger (into {} (map (fn [[k v]] [k (into {} v)]) (or (:ledger state) {})))
                   :last-pruned-mint-epoch (long (or (:last-pruned-mint-epoch state) -1))
                   :validators vals-vec
                   :mesh-nodes mesh-map}
        snap (case schema-ver
               3 (merge (contagion/extract-v3-checkpoint-fields state) base-snap {:snapshot-schema-version 3})
               2 (merge (contagion/extract-v1-checkpoint-fields state) base-snap (contagion/extract-v2-checkpoint-fields state)
                        {:snapshot-schema-version 2
                         :durable {:bridge/htlc (or (get-in state [:durable :bridge/htlc]) {})}})
               (merge (contagion/extract-v1-checkpoint-fields state) base-snap))
        digest (deploy/compute-checkpoint-state-digest snap)
        my-pub (:node-pubkey state)
        my-priv (or (:node-private-key state) (get-in state [:keypair :private]))
        notarization-proofs (when b-hash
                              (vec (for [[voter vote] (get-in state [:block-vote-proofs b-hash] {})]
                                     (into {:voter voter} vote))))
        my-att (when (and my-priv my-pub b-hash (contains? (set vals-vec) my-pub))
                 (if (:mldsa65-keypair state)
                   (contagion/sign-checkpoint-attestation-principal
                    my-priv my-pub (:mldsa65-keypair state) fin-epoch b-hash digest)
                   (contagion/sign-checkpoint-attestation my-priv my-pub fin-epoch b-hash digest)))
        existing-qc (or (get-in state [:checkpoint-qcs [fin-epoch b-hash]]) [])
        qc (vec (vals (into {}
                            (map (fn [a] [(:validator a) a])
                                 (cond-> existing-qc my-att (conj my-att))))))]
    (assoc snap
           :state-digest digest
           :notarization-proofs (or notarization-proofs [])
           :checkpoint-qc qc)))

(defn build-signed-ledger-sync-response
  "Pure helper. Builds and signs a `:peer-ledger-sync-response` carrying this validator's
   authoritative finalized ledger snapshot for peer catch-up reconciliation."
  ([st nonce]
   (build-signed-ledger-sync-response st nil nonce))
  ([st validator-identity nonce]
   (let [val-pub (or (:node-pubkey st)
                     (:pubkey-hex validator-identity)
                     (when-let [pk (get-in st [:keypair :public])]
                       (if (string? pk) pk (basalt/bytes->hex pk))))
         val-priv (or (:node-private-key st)
                      (get-in st [:keypair :private])
                      (get-in validator-identity [:keypair :private])
                      (:privkey-bytes validator-identity)
                      (when-let [pk-hex (:privkey-hex validator-identity)]
                        (basalt/hex->bytes pk-hex)))
         fin-epoch (long (or (:last-executed-finalized-epoch st) 0))
         latest-hash (str (or (:latest-finalized-block-hash st) ""))
         active-vals (:validators st)
         norm-ledger (contagion/canonical-ledger-map (:ledger st) active-vals)
         l-hash (contagion/canonical-ledger-hash norm-ledger)
         epoch-burns (into (sorted-map)
                           (keep (fn [[ep amt]]
                                   (when (and (integer? ep) (number? amt))
                                     [(long ep) (long amt)])))
                           (or (:epoch-burns st) {}))]
     (when (and (string? val-pub) (not (string/blank? val-pub)) val-priv)
       (let [norm-pub (string/lower-case (string/trim val-pub))
             payload (contagion/ledger-sync-signing-payload nonce norm-pub fin-epoch latest-hash l-hash)
             sig (crypto/sign-canonical val-priv payload)
             sig-hex (string/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))]
         {:type :peer-ledger-sync-response
          :nonce (str (or nonce ""))
          :validator-pubkey norm-pub
          :finalized-epoch fin-epoch
          :latest-finalized-block-hash latest-hash
          :ledger-hash l-hash
          :ledger norm-ledger
          :epoch-burns epoch-burns
          :signature sig-hex})))))

(defn verify-ledger-sync-response
  "Fail-closed verification of a `:peer-ledger-sync-response` against the active committee
   and expected single-use `nonce`."
  [resp active-validators expected-nonce]
  (let [val-set (into #{} (map #(string/lower-case (string/trim (str %)))) (or active-validators []))
        vpk (when (and (map? resp) (string? (:validator-pubkey resp)))
              (string/lower-case (string/trim (:validator-pubkey resp))))
        sig (:signature resp)
        r-nonce (str (or (:nonce resp) ""))
        exp-nonce (str (or expected-nonce ""))]
    (cond
      (not (map? resp))
      {:ok? false :error :malformed-ledger-sync-response}

      (or (nil? vpk) (not (contains? val-set vpk)))
      {:ok? false :error :untrusted-validator}

      (not= r-nonce exp-nonce)
      {:ok? false :error :nonce-mismatch}

      (not (map? (:ledger resp)))
      {:ok? false :error :missing-ledger}

      (not= (string/lower-case (str (or (:ledger-hash resp) "")))
            (contagion/canonical-ledger-hash (:ledger resp)))
      {:ok? false :error :ledger-hash-mismatch}

      (not (and (string? sig) (not (string/blank? sig))))
      {:ok? false :error :missing-signature}

      :else
      (let [payload (contagion/ledger-sync-signing-payload
                     r-nonce vpk (:finalized-epoch resp)
                     (:latest-finalized-block-hash resp) (:ledger-hash resp))
            sig-ok? (try
                      (boolean (crypto/verify-canonical vpk payload sig))
                      (catch #?(:clj Exception :cljs :default) _ false))]
        (if sig-ok?
          {:ok? true :response (assoc resp :validator-pubkey vpk)}
          {:ok? false :error :invalid-signature})))))

(defn handle-receive-ledger-sync-request
  "Internal helper."
  [state event]
  (let [sender (:sender event)
        norm-sender (when (string? sender) (string/lower-case (string/trim sender)))
        val-set (into #{} (map #(string/lower-case (string/trim (str %)))) (or (:validators state) []))
        authorized? (and norm-sender (contains? val-set norm-sender))
        nonce (str (or (:nonce event) ""))
        resp (when authorized?
               (build-signed-ledger-sync-response state nonce))]
    (if (and resp sender)
      {:state state :commands [{:type :send-ledger-sync-response :target sender :response resp}]}
      (contagion/diag-reject state :unauthorized-ledger-sync-request))))

(defn apply-lock-rollup-escrow
  "Internal helper."
  [state event]
  (let [dac-id (:dac-id event)
        res (rollup/lock-dac-escrow (contagion/rollup-ledger-view state dac-id) event)]
    (if-not (:ok? res)
      (contagion/diag-reject state (:error res) {:dac-id dac-id})
      (let [cap (long (:cap event))
            commit-fn (fn [st]
                        (let [esc (get-in (:ledger res) [:escrows dac-id])
                              lr (cell-shadow/direct-lock-cell
                                  (assoc st :rollup-ledger (dissoc (:ledger res) :escrows))
                                  {:origin-kind :voucher-channel :origin-id dac-id :owner (:payer esc)
                                   :amount cap :asset-id (:asset-id esc) :epoch (long (or (:epoch state) 0))
                                   :expires-epoch (:expiry-epoch esc)
                                   :meta (assoc (select-keys esc [:operator :subnet-id :genesis-cid :settlement-grace-epochs]) :cap cap)})]
                          (if (:ok? lr)
                            {:state (:state lr) :commands []}
                            (contagion/diag-reject state :cell-lock-failed {:dac-id dac-id :error (:error lr)}))))]
        (if (= :ECHO (:asset-id event))
          (let [pid (contagion/resolve-ledger-id state (:payer event))
                acct (get-in state [:ledger pid])
                bal (long (or (:balance acct) 0))]
            (if (< bal cap)
              (contagion/diag-reject state :insufficient-balance-for-rollup-escrow {:dac-id dac-id :balance bal :required cap})
              (commit-fn (assoc-in state [:ledger pid] (assoc acct :balance (- bal cap))))))
          (commit-fn state))))))

(defn apply-rollup-subnet-charges
  "Internal helper."
  [state event]
  (let [vouchers (vec (or (:vouchers event) (when-let [v (:voucher event)] [v]) []))
        split-policy (or (get-in state [:config :default-split-policy]) receipt/default-split-policy)
        min-amt (or (get-in state [:config :min-rollup-amt]) 1)
        closeout? (boolean (:closeout? event))
        cur-ep (long (or (:epoch state) 0))]
    (reduce
     (fn [{:keys [state commands]} v]
       (let [dac-id (:dac-id v)
             view-l (contagion/rollup-ledger-view state dac-id)
             res (rollup/settle-rollup-voucher view-l v {:split-policy split-policy :min-rollup-amt min-amt
                                                         :closeout? closeout? :current-epoch cur-ep})]
         (if-not (:ok? res)
           (let [rej (contagion/diag-reject state (:error res) {:dac-id dac-id})]
             {:state (:state rej) :commands (into commands (:commands rej))})
           (let [{:keys [ledger asset-id operator-credit subnet-credit echo-burn-for-mint delta-amt]} res
                 esc (get-in view-l [:escrows dac-id])
                 rem-after (max 0 (- (long (:cap esc)) (+ (long (:spent esc)) (long delta-amt))))
                 st-rl (assoc state :rollup-ledger (dissoc ledger :escrows))
                 cell-res (cell-shadow/direct-relock-cell
                           st-rl {:origin-kind :voucher-channel :origin-id dac-id
                                  :spend-kind :voucher-settle :new-amount rem-after :epoch cur-ep})]
             (if-not (:ok? cell-res)
               (let [rej (contagion/diag-reject state :cell-consume-failed {:dac-id dac-id :error (:error cell-res)})]
                 {:state (:state rej) :commands (into commands (:commands rej))})
               (let [st1 (:state cell-res)
                     st2 (if (= :ECHO asset-id)
                           (-> st1
                               (contagion/credit-echo-ledger (:operator v) operator-credit)
                               (contagion/credit-echo-ledger (:treasury-principal split-policy) subnet-credit)
                               (update :total-burned (fnil + 0) echo-burn-for-mint)
                               (update-in [:epoch-burns cur-ep] (fnil + 0) echo-burn-for-mint))
                           st1)]
                 {:state st2 :commands commands}))))))
     {:state state :commands []}
     vouchers)))

(defn attach-cell-shadow-mirror
  "Gate G-C2b-2 / Safety Gate 0A (N3) / Gap3 H1: Re-verifies Cell mode on `:receive-checkpoint`
   catch-up, rehydrates `:cell-shadow` working index in `:active-cutover`, runs continuous
   9-bucket conservation audit, and drains `:_cell-cutover-receipt-fx` into `:commands`."
  [prev-state event res]
  (let [res0 (contagion/drain-cell-cutover-receipt-fx res)]
    (if-not (and (map? res0) (map? (:state res0))
                 (= :receive-checkpoint (:type event)))
      res0
      (let [next-st (:state res0)
            applied? (> (long (or (get-in next-st [:diagnostics :checkpoints-applied]) 0))
                        (long (or (get-in prev-state [:diagnostics :checkpoints-applied]) 0)))
            explicit-mode (:explicit-cell-shadow-mode prev-state)]
        (cond
          (not applied?) res0

          (and (some? explicit-mode) (not= :active-cutover explicit-mode))
          (let [rej (contagion/diag-reject prev-state :cell-mode-consensus-mismatch
                                           {:requested-mode explicit-mode :required-mode :active-cutover})]
            (update rej :commands #(into (vec (:commands res0)) %)))

          :else
          (let [next-st' (-> next-st
                             (assoc :cell-shadow-mode :active-cutover)
                             (assoc-in [:config :cell-shadow-mode] :active-cutover))
                [sh' fx] (cell-shadow/rehydrate-shadow-from-consensus-cells
                          next-st' {:mode :active-cutover
                                    :network-uri (or (:network-uri next-st') (get-in next-st' [:config :network-uri])
                                                     (:network-uri prev-state) "devnet.bitecho.org")
                                    :network-genesis-cid (or (:network-genesis-cid next-st')
                                                             (get-in next-st' [:config :network-genesis-cid])
                                                             (:network-genesis-cid prev-state)
                                                             (get-in prev-state [:config :network-genesis-cid]) "")})
                err? (or (not (true? (:healthy? sh')))
                         (boolean (some #(= :error (:severity %)) fx)))]
            (if err?
              {:state (fx/record-diag prev-state :invalid-checkpoint-rejected)
               :commands (into (vec (:commands res0)) (mapv #(assoc % :fx/type :fx/diagnose) fx))}
              (let [chk (contagion/check-cell-conservation (assoc next-st' :cell-shadow sh'))]
                (cond-> (assoc res0 :state (:state chk))
                  (seq fx) (update :commands into (mapv #(assoc % :fx/type :fx/diagnose) fx))
                  (seq (:commands chk)) (update :commands into (:commands chk)))))))))))

(defn handle-vault-checked-op
  "Internal helper."
  [state rcpt ev-type rid chk]
  (if-not (:ok? chk)
    {:state (:state chk) :commands (vec (or (:effects chk) []))}
    (if (contagion/consensus-mode? state)
      (contagion/stage-and-gossip state (assoc rcpt :receipt-id rid :type ev-type))
      {:state (:state chk) :commands []})))
