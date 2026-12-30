(ns bitecho.state-machine
  "The pure root reducer that integrates Basalt, Murmur, Sieve, and Contagion.
   Accepts `state` and `event` inputs and emits a map of `{:state new-state :commands [...]}`.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.contagion.core :as contagion]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.attestation :as attestation]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.rollup :as rollup]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.kernel :as kernel]
            [bitecho.murmur.core :as murmur]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.sieve.core :as sieve]
            [bitecho.streamlet.core :as streamlet]
            [clojure.set :as set]
            [clojure.string :as string]))

(declare  execute-finalized-blocks)

(defn init-state
  "Initializes the pure Bitecho state map.
   node-pubkey should be the hex-encoded public key of this node.
   config is an optional protocol-parameter map (defaults to `config/default-config`)."
  ([initial-peers node-pubkey]
   (init-state initial-peers node-pubkey config/default-config))
  ([initial-peers node-pubkey cfg]
   (let [genesis-ledger (when-let [gl (:genesis-ledger cfg)]
                          (into {} (map (fn [[k v]] [k (if (record? v)
                                                         v
                                                         (account/map->AccountState v))]))
                                gl))
         epoch-entropy (or (:epoch-entropy cfg) "genesis")
         view-size (:basalt-max-view-size cfg)]
     {:node-pubkey node-pubkey
      :config cfg
      :validator-keys (contagion/normalize-validator-keys (:validator-keys cfg))
      :require-pqc-validator-qc? (boolean (:require-pqc-validator-qc? cfg))
      :epoch 0
      :epoch-entropy epoch-entropy
      :epoch-burns {}
      :epoch-settlement-takes {}
      :basalt-index 0
      :basalt-view (basalt/init-view initial-peers view-size epoch-entropy node-pubkey)
      :murmur-cache {:set #{} :queue contagion/empty-queue}
      :contagion-known-ids #{}
      :expired-gossip-ids #{}
      :expired-gossip-order []
      :messages {} :message-epochs {}
      :epoch-to-messages {} :epoch-to-message-roles {}
      :global-echo-sample #{} :global-ready-sample #{} :global-delivery-sample #{}
      :echo-subscribers #{} :ready-subscribers #{} :delivery-subscribers #{}
      :received-echoes {} :received-readies {}
      :echo-vote-counts {} :ready-vote-counts {} :delivery-vote-counts {}
      :sieve-delivered-set #{} :local-ready-set #{} :delivered-set #{}
      :total-minted 0 :minted-epochs #{} :mint-dust 0 :epoch-mint-dust {}
      :total-burned 0 :sunset-custody-burned 0
      :unclaimed-mint 0 :epoch-unclaimed-mint {}
      :frozen-epoch-messages {} :frozen-epoch-message-roles {}
      :settled-transcript-pairs #{} :epoch-participation {}
      :attested-participation {} :peer-frozen-logs {}
      :fault-strikes {} :home-sets {} :voucher-seqs {}
      :pending-vouchers [] :settled-voucher-tuples #{} :failed-vouchers []
      :skipped-custody-allocations []
      :ledger (or genesis-ledger {})
      ;; Streamlet BFT state
      :blocks {} :notarized-blocks #{} :finalized-blocks #{}
      :block-votes {} :voted-epochs #{} :head-hash "genesis" :mempool []
      :peers-map (or (:peers-map cfg) {})
      :keypair (or (:keypair cfg) nil)
      :pending-receipts []
      :known-receipt-ids #{}
      :known-receipt-order []
      :executed-receipt-ids #{}
      :executed-receipt-order []
      :receipt-epochs {}
      :executed-receipts-by-epoch {}
      :executed-finalized-blocks #{}
      :executed-finalized-blocks-order []
      :executed-root-depths {}
      :last-executed-finalized-epoch 0
      :receipt-seq 0
      :failed-receipts-count 0
      :escrows {}
      :bounty-escrows {}
      :settled-escrow-ids #{}
      :settled-escrow-order []
      ;; BIP-049 Wave 2A: Physics receipt policy & O(1) HWM rollup ledger
      :physics-receipt-policy (receipt/init-physics-receipt-policy (or (:physics-receipt-policy cfg) {}))
      :rollup-ledger (rollup/init-rollup-ledger)
      ;; Subnet & Economy configuration (Milestone 12 / D23)
      :subnet-id (str (or (:subnet-id cfg) "global"))
      :network-uri (or (config/resolve-network-uri cfg)
                       (when (contains? (set (vals config/network-uris)) (str (:subnet-id cfg)))
                         (str (:subnet-id cfg)))
                       "devnet.bitecho.org")
      :economy-enabled? (boolean (get cfg :economy-enabled? true))
      :burn-floor (long (or (:burn-floor cfg) (if (get cfg :economy-enabled? true) 100 0)))
      :diagnostics (merge {:subnet-mismatch-dropped 0
                           :network-replay-rejected 0}
                          (:diagnostics cfg))})))

(defn- prune-expired-tick-state
  "Prunes state message and role entries for epochs older than the TTL cutoff,
   and bounds frozen epoch message and role snapshots to frozen-log-retention-epochs."
  [state new-epoch cfg]
  (let [gossip-ttl-epochs (or (:gossip-ttl-epochs cfg) 10)
        cutoff-epoch (- new-epoch gossip-ttl-epochs)
        frozen-retention (or (:frozen-log-retention-epochs cfg) 168)
        frozen-cutoff (- new-epoch frozen-retention)
        epoch-to-messages (or (:epoch-to-messages state) {})
        expired-epochs (filterv #(< % cutoff-epoch) (keys epoch-to-messages))
        expired-from-epoch-map (reduce (fn [acc ep] (set/union acc (contagion/ensure-set (get epoch-to-messages ep))))
                                       #{} expired-epochs)
        expired-from-msg-epochs (reduce-kv (fn [acc mid ep]
                                             (if (and (integer? ep) (< (long ep) cutoff-epoch))
                                               (conj acc mid)
                                               acc))
                                           #{}
                                           (or (:message-epochs state) {}))
        expired-ids (set/union expired-from-epoch-map expired-from-msg-epochs)
        pruned-epoch-to-messages (reduce dissoc epoch-to-messages expired-epochs)
        raw-epoch-to-roles (or (:epoch-to-message-roles state) {})
        expired-role-epochs (filterv #(< (long %) cutoff-epoch) (keys raw-epoch-to-roles))
        role-cap (+ (long gossip-ttl-epochs) 4)
        pruned-epoch-to-roles-ttl (reduce dissoc raw-epoch-to-roles expired-role-epochs)
        pruned-epoch-to-roles (if (> (count pruned-epoch-to-roles-ttl) role-cap)
                                (let [keep-eps (set (take role-cap (sort > (keys pruned-epoch-to-roles-ttl))))]
                                  (select-keys pruned-epoch-to-roles-ttl keep-eps))
                                pruned-epoch-to-roles-ttl)
        pruned-epochs (reduce dissoc (or (:message-epochs state) {}) expired-ids)
        pruned-messages (reduce dissoc (:messages state) expired-ids)
        pruned-known-ids (set/difference (contagion/ensure-set (:contagion-known-ids state)) expired-ids)
        pruned-received-echoes (reduce dissoc (or (:received-echoes state) {}) expired-ids)
        pruned-received-readies (reduce dissoc (or (:received-readies state) {}) expired-ids)
        pruned-echo-vote-counts (reduce dissoc (or (:echo-vote-counts state) {}) expired-ids)
        pruned-ready-vote-counts (reduce dissoc (or (:ready-vote-counts state) {}) expired-ids)
        pruned-delivery-vote-counts (reduce dissoc (or (:delivery-vote-counts state) {}) expired-ids)
        pruned-sieve-delivered-set (set/difference (contagion/ensure-set (:sieve-delivered-set state)) expired-ids)
        pruned-local-ready-set (set/difference (contagion/ensure-set (:local-ready-set state)) expired-ids)
        pruned-delivered-set (set/difference (contagion/ensure-set (:delivered-set state)) expired-ids)
        expired-frozen-epochs (filterv #(< % frozen-cutoff) (keys (or (:frozen-epoch-messages state) {})))
        pruned-frozen-messages (reduce dissoc (or (:frozen-epoch-messages state) {}) expired-frozen-epochs)
        pruned-frozen-roles (reduce dissoc (or (:frozen-epoch-message-roles state) {}) expired-frozen-epochs)
        rdv-cutoff (- (dec new-epoch) frozen-retention)
        pruned-settled-transcripts (into #{}
                                         (filter (fn [t]
                                                   (let [ep (first t)]
                                                     (and (integer? ep) (>= ep frozen-cutoff))))
                                                 (or (:settled-transcript-pairs state) #{})))
        pruned-epoch-part (reduce-kv (fn [m ep v]
                                       (if (and (integer? ep) (< ep frozen-cutoff))
                                         m
                                         (assoc m ep v)))
                                     {}
                                     (or (:epoch-participation state) {}))
        recomputed-attested-part (reduce (fn [acc [_ peer-counts]]
                                           (reduce-kv (fn [a p cnt]
                                                        (update a p (fnil + 0) cnt))
                                                      acc
                                                      peer-counts))
                                         {}
                                         pruned-epoch-part)
        pruned-peer-frozen-logs (reduce-kv (fn [m k v]
                                             (let [ep (first k)]
                                               (if (and (integer? ep) (< ep frozen-cutoff))
                                                 m
                                                 (assoc m k v))))
                                           {}
                                           (or (:peer-frozen-logs state) {}))
        max-tracked (long (or (:max-tracked-receipts cfg) 10000))
        st-receipts-pruned (murmur/prune-receipt-tracking state cfg)
        pruned-tracked-known (:known-receipt-ids st-receipts-pruned)
        pruned-known-ord (:known-receipt-order st-receipts-pruned)
        pruned-tracked-exec (:executed-receipt-ids st-receipts-pruned)
        pruned-exec-ord (:executed-receipt-order st-receipts-pruned)
        pruned-receipt-epochs (:receipt-epochs st-receipts-pruned)
        [pruned-exec-blocks pruned-exec-blocks-ord]
        (let [cutoff (- new-epoch frozen-retention)
              blocks (or (:blocks state) {})
              eb (or (:executed-finalized-blocks state) #{})
              ord (or (:executed-finalized-blocks-order state) [])
              referenced-parents (into #{} (keep :parent-hash) (vals blocks))
              latest-exec-anchor (or (last ord)
                                     (when (contains? eb (:latest-finalized-block-hash state))
                                       (:latest-finalized-block-hash state))
                                     (first eb))
              protected-anchors (cond-> (into #{} (filter referenced-parents) eb)
                                  (and latest-exec-anchor (contains? eb latest-exec-anchor))
                                  (conj latest-exec-anchor)
                                  (and (:latest-finalized-block-hash state)
                                       (contains? eb (:latest-finalized-block-hash state)))
                                  (conj (:latest-finalized-block-hash state)))
              filtered-set (into protected-anchors
                                 (filter (fn [h]
                                           (or (contains? protected-anchors h)
                                               (if-let [b (get blocks h)]
                                                 (>= (long (or (:epoch b) 0)) cutoff)
                                                 false)))
                                         eb))
              filtered-ord (filterv #(contains? filtered-set %) ord)]
          (if (> (count filtered-ord) max-tracked)
            (let [overflow (- (count filtered-ord) max-tracked)
                  evicted (into #{} (remove protected-anchors) (subvec filtered-ord 0 overflow))
                  kept-set (reduce disj filtered-set evicted)
                  kept-ord (filterv #(contains? kept-set %) filtered-ord)]
              [kept-set kept-ord])
            [filtered-set filtered-ord]))
        [pruned-tracked-settled-escrows pruned-settled-escrows-ord]
        (let [s (or (:settled-escrow-ids state) #{})
              ord (or (:settled-escrow-order state) [])]
          (if (> (count ord) max-tracked)
            (let [overflow (- (count ord) max-tracked)
                  evicted (subvec ord 0 overflow)
                  kept (subvec ord overflow)]
              [(reduce disj s evicted) kept])
            [s ord]))
        max-expired-gossip (long (or (:max-expired-gossip-ids cfg) 1024))
        [pruned-expired-gossip pruned-expired-gossip-ord]
        (let [[s0 ord0] (reduce (fn [[s ord] mid]
                                  (contagion/fifo-track s ord mid max-expired-gossip))
                                [(contagion/ensure-set (:expired-gossip-ids state))
                                 (vec (or (:expired-gossip-order state) []))]
                                (sort expired-ids))]
          (if (> (count ord0) max-expired-gossip)
            (let [overflow (- (count ord0) max-expired-gossip)
                  evicted (subvec ord0 0 overflow)
                  kept (subvec ord0 overflow)]
              [(reduce disj s0 evicted) kept])
            [s0 ord0]))
        max-exec-root-depths (long (or (:max-executed-root-depths cfg)
                                       streamlet/default-max-executed-root-depths))
        protected-depth-hashes (let [blks (or (:blocks state) {})]
                                 (cond-> (into #{} (concat (keys blks)
                                                           (keep :parent-hash (vals blks))
                                                           pruned-exec-blocks))
                                   (:latest-finalized-block-hash state)
                                   (conj (:latest-finalized-block-hash state))))
        pruned-pending-receipts (if (seq (:pending-receipts state))
                                  (filterv #(not (contains? pruned-tracked-exec (:receipt-id %)))
                                           (:pending-receipts state))
                                  (or (:pending-receipts state) []))
        pruned-murmur-cache (if (and (:murmur-cache state) (seq expired-ids))
                              {:set (set/difference (contagion/ensure-set (get-in state [:murmur-cache :set])) expired-ids)
                               :queue (into contagion/empty-queue
                                            (remove #(contains? expired-ids %)
                                                    (or (get-in state [:murmur-cache :queue]) [])))}
                              (:murmur-cache state))]
    (-> (assoc state
               :epoch-to-messages pruned-epoch-to-messages
               :epoch-to-message-roles pruned-epoch-to-roles
               :message-epochs pruned-epochs
               :messages pruned-messages
               :contagion-known-ids pruned-known-ids
               :expired-gossip-ids pruned-expired-gossip
               :expired-gossip-order pruned-expired-gossip-ord
               :pending-receipts pruned-pending-receipts
               :received-echoes pruned-received-echoes
               :received-readies pruned-received-readies
               :echo-vote-counts pruned-echo-vote-counts
               :ready-vote-counts pruned-ready-vote-counts
               :delivery-vote-counts pruned-delivery-vote-counts
               :sieve-delivered-set pruned-sieve-delivered-set
               :local-ready-set pruned-local-ready-set
               :delivered-set pruned-delivered-set
               :frozen-epoch-messages pruned-frozen-messages
               :frozen-epoch-message-roles pruned-frozen-roles
               :settled-transcript-pairs pruned-settled-transcripts
               :epoch-participation pruned-epoch-part
               :attested-participation recomputed-attested-part
               :peer-frozen-logs pruned-peer-frozen-logs
               :known-receipt-ids pruned-tracked-known
               :known-receipt-order pruned-known-ord
               :executed-receipt-ids pruned-tracked-exec
               :executed-receipt-order pruned-exec-ord
               :receipt-epochs (or pruned-receipt-epochs {})
               :executed-finalized-blocks pruned-exec-blocks
               :executed-finalized-blocks-order pruned-exec-blocks-ord
               :settled-escrow-ids pruned-tracked-settled-escrows
               :settled-escrow-order pruned-settled-escrows-ord
               :murmur-cache pruned-murmur-cache)
        (cell-shadow/prune-cell-nullifiers new-epoch)
        (streamlet/prune-executed-root-depths protected-depth-hashes max-exec-root-depths)
        (contagion/prune-rendezvous-retention-state rdv-cutoff)
        (contagion/prune-treasury-epoch-state new-epoch cfg))))

(defn prune-epoch-state
  "Public entry point for pruning expired tick, rendezvous, and treasury epoch state."
  ([state new-epoch]
   (prune-expired-tick-state state new-epoch (:config state)))
  ([state new-epoch cfg]
   (prune-expired-tick-state state new-epoch cfg)))

(defn- apply-streamlet-tick
  "Steps Streamlet BFT tick if peers-map is configured, advancing consensus state and commands."
  ([state commands closing-epoch]
   (apply-streamlet-tick state commands closing-epoch nil))
  ([state commands closing-epoch now-ms]
   (if (contagion/consensus-mode? state)
     (let [next-ep (inc (long (or closing-epoch 0)))
           pre-prom (contagion/promote-active-validators state next-ep)
           state (:state pre-prom)
           commands (into (or commands []) (:effects pre-prom))
           ancestor-rids (contagion/collect-ancestor-receipt-ids state)
           exec-rids (or (:executed-receipt-ids state) #{})
           max-rcpts (long (or (get-in state [:config :max-receipts-per-block])
                               (:max-receipts-per-block state)
                               32))
           filtered-receipts (->> (or (:pending-receipts state) [])
                                  (remove (fn [r]
                                            (let [rid (:receipt-id r)]
                                              (or (contains? exec-rids rid)
                                                  (contains? ancestor-rids rid)))))
                                  (sort-by (fn [r]
                                             [(contagion/receipt-block-priority r (:config state))
                                              (long (or (:seq r) 0))
                                              (str (:receipt-id r))]))
                                  (take max-rcpts)
                                  vec)
           should-set-mempool? (or (seq filtered-receipts)
                                   (empty? (:mempool state))
                                   (boolean (seq (filter #(and (map? %) (:receipt-id %)) (:mempool state)))))
           tick-state (cond-> (assoc state :epoch closing-epoch)
                        should-set-mempool? (assoc :mempool filtered-receipts))
           tick-ev (cond-> {:type :tick}
                     (integer? now-ms) (assoc :now-ms (long now-ms)))
           streamlet-res (streamlet/handle-streamlet-event tick-state tick-ev)
           post-exec-state (execute-finalized-blocks (:state streamlet-res))
           post-prom (contagion/promote-active-validators post-exec-state (long (or (:epoch post-exec-state) next-ep)))]
       {:state (:state post-prom)
        :commands (into (into (or commands []) (:commands streamlet-res)) (:effects post-prom))})
     {:state state
      :commands commands})))

(defn- handle-tick
  "Handles a periodic tick event to drive Basalt reseeding and Contagion anti-entropy."
  [state event]
  (if (and (contagion/consensus-mode? state) (streamlet/tick-suppressed? state event))
    (let [streamlet-res (streamlet/handle-streamlet-event state event)
          post-exec-state (execute-finalized-blocks (:state streamlet-res))]
      {:state post-exec-state
       :commands (:commands streamlet-res)})
    (let [cfg (:config state)
          new-epoch (inc (or (:epoch state) 0))
          epoch-entropy (contagion/derive-epoch-entropy state cfg)
          view (contagion/sanitize-basalt-view state (:basalt-view state))
          rng (:rng event)
          reset-result (basalt/reset-slots-deterministic view epoch-entropy (:node-pubkey state) (:basalt-index state) 1)
          new-view (contagion/sanitize-basalt-view state (:view reset-result))
          new-index (:next-r reset-result)
          extracted-peers (contagion/exclude-self-peers state (basalt/extract-peers new-view))
          push-targets (basalt/select-peers-deterministic (str epoch-entropy ":push:" new-epoch) (:node-pubkey state) new-view 1)
          push-command (when (seq push-targets)
                         {:type :send-push-view
                          :targets push-targets
                          :view extracted-peers})
          summary-window (long (or (:contagion-summary-window-epochs cfg)
                                   (:gossip-ttl-epochs cfg)
                                   16))
          summary-cutoff (- new-epoch summary-window)
          msg-epochs (:message-epochs state)
          trailing-known-ids (if (seq msg-epochs)
                               (into #{}
                                     (filter (fn [mid]
                                               (let [ep (get msg-epochs mid)]
                                                 (or (nil? ep)
                                                     (>= (long ep) summary-cutoff))))
                                             (:contagion-known-ids state)))
                               (:contagion-known-ids state))
          summary (contagion/generate-summary rng extracted-peers trailing-known-ids)
          summary-command (when summary
                            {:type :send-summary
                             :target (:target summary)
                             :summary (:summary summary)})
          sampling-res (contagion/sample-peer-roles state cfg epoch-entropy new-epoch extracted-peers)
          echo-subs (:echo-subscribers state)
          pending-echo-ids (set/difference (contagion/ensure-set (:contagion-known-ids state))
                                           (contagion/ensure-set (:sieve-delivered-set state)))
          echo-ae-commands (when (seq echo-subs)
                             (mapv (fn [mid]
                                     (contagion/attach-control-frame-signature
                                      state
                                      {:type :send-sieve-echo
                                       :targets echo-subs
                                       :message-id mid}
                                      :sieve-echo
                                      mid))
                                   (sort pending-echo-ids)))
          commands (into (filterv some? (concat [push-command summary-command] (:subscribe-commands sampling-res)))
                         echo-ae-commands)
          closing-epoch (or (:epoch state) 0)
          closing-messages (get (:epoch-to-messages state) closing-epoch #{})
          closing-roles (get (:epoch-to-message-roles state) closing-epoch {})
          frozen-epoch-messages (assoc (or (:frozen-epoch-messages state) {}) closing-epoch closing-messages)
          frozen-epoch-roles (assoc (or (:frozen-epoch-message-roles state) {}) closing-epoch closing-roles)
          base-state (assoc state
                            :epoch new-epoch
                            :epoch-entropy epoch-entropy
                            :basalt-view new-view
                            :basalt-index new-index
                            :frozen-epoch-messages frozen-epoch-messages
                            :frozen-epoch-message-roles frozen-epoch-roles
                            :fault-strikes (or (:fault-strikes state) {})
                            :global-echo-sample (:echo-sample sampling-res)
                            :global-ready-sample (:ready-sample sampling-res)
                            :global-delivery-sample (:delivery-sample sampling-res))
          cfg-act-res (deploy/apply-epoch-boundary-configs base-state new-epoch)
          base-state' (:state cfg-act-res)
          pruned-state (prune-expired-tick-state base-state' new-epoch (:config base-state'))
          transcript-commands (when (and (contagion/consensus-mode? pruned-state)
                                         (seq closing-messages)
                                         (or (:node-private-key pruned-state)
                                             (get-in pruned-state [:keypair :private])))
                                (let [my-pub (:node-pubkey pruned-state)
                                      my-priv (or (:node-private-key pruned-state)
                                                  (get-in pruned-state [:keypair :private]))
                                      auth-roles (attestation/canonicalize-message-roles
                                                  (contagion/derive-authoritative-roles closing-messages closing-roles))
                                      my-frozen-log (attestation/sign-frozen-log closing-epoch my-pub closing-messages my-priv)
                                      peer-pubs (sort (disj (set (keys (:peers-map pruned-state))) my-pub))]
                                  (mapv (fn [peer-pub]
                                          (let [half-tx (attestation/create-transcript closing-epoch my-pub peer-pub auth-roles my-priv)]
                                            {:type :send-transcript-sig
                                             :target peer-pub
                                             :epoch closing-epoch
                                             :transcript (into {} half-tx)
                                             :frozen-log my-frozen-log}))
                                        peer-pubs)))
          all-commands (into (into commands transcript-commands) (:effects cfg-act-res))
          tick-res (if (contagion/consensus-mode? pruned-state)
                     (apply-streamlet-tick pruned-state all-commands closing-epoch (:now-ms event))
                     (let [tick-state-settled (murmur/apply-epoch-voucher-settlement pruned-state closing-epoch)
                           treasury-state (murmur/apply-epoch-treasury-boundary tick-state-settled new-epoch)]
                       (apply-streamlet-tick treasury-state all-commands closing-epoch (:now-ms event))))]
      (contagion/maybe-emit-ledger-sync-request (:state tick-res) (:commands tick-res) true))))

(defn- handle-broadcast
  "Handles an internal request to broadcast a payload.
   Deducts mandatory signaling burn; drops broadcast if burn deduction fails."
  [state event]
  (let [current-epoch (or (:epoch state) 0)
        econ-enabled? (get-in state [:config :economy-enabled?] (get state :economy-enabled? true))
        floor (burn/effective-signaling-burn-floor state)
        burn-spec (if (contains? event :burn) (:burn event) (:signaling-burn event))
        burn-amt (cond
                   (number? burn-spec) (when (>= burn-spec floor) burn-spec)
                   (false? burn-spec) nil
                   :else floor)
        sender (or (:sender event)
                   (when-let [pk (:public-key event)]
                     (if (string? pk) pk (basalt/bytes->hex pk)))
                   (:node-pubkey state))
        sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))]
    (if (contagion/consensus-mode? state)
      (if (or (and (not econ-enabled?) (zero? (or burn-amt 0)))
              (and burn-amt
                   sender-hex
                   (get-in state [:ledger sender-hex])
                   (>= (murmur/spendable-balance state sender-hex) burn-amt)))
        (let [cfg (:config state)
              murmur-k (:murmur-k cfg)
              murmur-max-cache-size (:murmur-max-cache-size cfg)
              payload (:payload event)
              rng (:rng event)
              extracted-peers (contagion/exclude-self-peers state (basalt/extract-peers (:basalt-view state)))
              sieve-message (if (and (:private-key event) (:public-key event))
                              (sieve/wrap-message payload (:private-key event) (:public-key event) burn-amt)
                              {:payload payload :sender "local" :signature contagion/empty-bytes :burn-amount burn-amt})
              broadcast-result (murmur/initiate-broadcast payload rng extracted-peers murmur-k)
              message-id (:message-id broadcast-result)
              message (assoc sieve-message :message-id message-id :burn-amount burn-amt)
              staged (if (and econ-enabled? (pos? (or burn-amt 0)))
                       (contagion/stage-receipt state {:receipt-id (str "gossip-burn:" message-id)
                                                       :type :burn
                                                       :sender sender-hex
                                                       :amount burn-amt})
                       {:ok? true :state state})]
          (if (:ok? staged)
            (let [staged-state (:state staged)
                  commands (if (seq (:targets broadcast-result))
                             [{:type :send-gossip
                               :targets (:targets broadcast-result)
                               :message message}]
                             [])
                  new-cache-set (conj (:set (:murmur-cache staged-state)) message-id)
                  new-cache-queue (conj (:queue (:murmur-cache staged-state)) message-id)
                  new-cache-queue-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                            (pop new-cache-queue)
                                            new-cache-queue)
                  new-cache-set-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                          (disj new-cache-set (peek new-cache-queue))
                                          new-cache-set)
                  new-cache {:set new-cache-set-evicted :queue new-cache-queue-evicted}
                  new-known-ids (conj (:contagion-known-ids staged-state) message-id)
                  new-messages (assoc (:messages staged-state) message-id message)
                  new-epochs (assoc (or (:message-epochs staged-state) {}) message-id current-epoch)
                  new-epoch-to-messages (update (or (:epoch-to-messages staged-state) {})
                                                current-epoch (fnil conj #{}) message-id)
                  new-epoch-to-roles (assoc-in (or (:epoch-to-message-roles staged-state) {})
                                               [current-epoch message-id] :gossip)]
              {:state (assoc staged-state
                             :murmur-cache new-cache
                             :contagion-known-ids new-known-ids
                             :messages new-messages
                             :message-epochs new-epochs
                             :epoch-to-messages new-epoch-to-messages
                             :epoch-to-message-roles new-epoch-to-roles)
               :commands commands})
            {:state state :commands []}))
        {:state state :commands []})
      ;; Non-consensus standalone mode
      (if-let [burn-res (contagion/apply-broadcast-burn state event current-epoch)]
        (let [state (:state burn-res)
              burn-amt (:burn-amount burn-res)
              cfg (:config state)
              murmur-k (:murmur-k cfg)
              murmur-max-cache-size (:murmur-max-cache-size cfg)
              payload (:payload event)
              rng (:rng event)
              extracted-peers (contagion/exclude-self-peers state (basalt/extract-peers (:basalt-view state)))
              sieve-message (if (and (:private-key event) (:public-key event))
                              (sieve/wrap-message payload (:private-key event) (:public-key event) burn-amt)
                              {:payload payload :sender "local" :signature contagion/empty-bytes :burn-amount burn-amt})
              broadcast-result (murmur/initiate-broadcast payload rng extracted-peers murmur-k)
              message-id (:message-id broadcast-result)
              message (assoc sieve-message :message-id message-id :burn-amount burn-amt)
              commands (if (seq (:targets broadcast-result))
                         [{:type :send-gossip
                           :targets (:targets broadcast-result)
                           :message message}]
                         [])
              new-cache-set (conj (:set (:murmur-cache state)) message-id)
              new-cache-queue (conj (:queue (:murmur-cache state)) message-id)
              new-cache-queue-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                        (pop new-cache-queue)
                                        new-cache-queue)
              new-cache-set-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                      (disj new-cache-set (peek new-cache-queue))
                                      new-cache-set)
              new-cache {:set new-cache-set-evicted :queue new-cache-queue-evicted}
              new-known-ids (conj (:contagion-known-ids state) message-id)
              new-messages (assoc (:messages state) message-id message)
              new-epochs (assoc (or (:message-epochs state) {}) message-id current-epoch)
              new-epoch-to-messages (update (or (:epoch-to-messages state) {})
                                            current-epoch (fnil conj #{}) message-id)
              new-epoch-to-roles (assoc-in (or (:epoch-to-message-roles state) {})
                                           [current-epoch message-id] :gossip)]
          {:state (assoc state
                         :murmur-cache new-cache
                         :contagion-known-ids new-known-ids
                         :messages new-messages
                         :message-epochs new-epochs
                         :epoch-to-messages new-epoch-to-messages
                         :epoch-to-message-roles new-epoch-to-roles)
           :commands commands})
        {:state state :commands []}))))

(declare handle-event)

(defn- handle-contagion-broadcast
  "Handles an internal request to broadcast a payload, specifically emitting :on-deliver for simulator E2E."
  [state event]
  (let [{new-state :state commands :commands} (handle-broadcast state (assoc event :type :broadcast))
        ;; Find the message-id just created (last added to known-ids)
        message-id (first (set/difference (:contagion-known-ids new-state)
                                          (:contagion-known-ids state)))]
    (if message-id
      (let [delivery-result (handle-event new-state {:type :on-deliver
                                                     :payload (:payload event)
                                                     :message-id message-id})]
        {:state (:state delivery-result)
         :commands (into commands (:commands delivery-result))})
      {:state state :commands []})))

(declare  projected-ledger)

(defn- handle-receive-gossip
  "Handles an incoming Murmur gossip message.
   Validates Sieve signature and burn-amount before accepting into the cache.
   If new, initializes Sieve and Contagion sampling and deducts burn from funded sender."
  [state event]
  (let [cfg (:config state)
        murmur-k (:murmur-k cfg)
        murmur-max-cache-size (:murmur-max-cache-size cfg)
        raw-message (:message event)
        payload (when (map? raw-message) (:payload raw-message))
        payload-data (when (fressian/bytes? payload) (contagion/thaw-payload-data payload))
        inner-transfer (when (map? payload-data) (:transfer payload-data))
        replay? (or (contagion/foreign-network-replay? state raw-message)
                    (contagion/foreign-network-replay? state payload-data)
                    (contagion/foreign-network-replay? state inner-transfer))
        msg-id (when (fressian/bytes? payload)
                 (basalt/bytes->hex (crypto/sha256 payload)))
        message (when msg-id (assoc raw-message :message-id msg-id))
        rng (:rng event)
        burn-amt (:burn-amount message)
        econ-enabled? (get-in state [:config :economy-enabled?] (get state :economy-enabled? true))
        floor (burn/effective-signaling-burn-floor state)
        valid-burn? (and (number? burn-amt) (>= burn-amt floor))
        expired-gossip? (and (some? msg-id)
                             (contains? (or (:expired-gossip-ids state) #{}) msg-id))
        valid-signature? (when (and (not replay?) (not expired-gossip?) valid-burn? message)
                           (sieve/validate-message message))
        invalid-transfer-gossip? (boolean
                                  (and (some? inner-transfer)
                                       valid-signature?
                                       (nil? (murmur/apply-transfer-payload-to-ledger
                                              (projected-ledger state)
                                              payload
                                              (contagion/transfer-validation-opts state)))))]
    (if replay?
      {:state (fx/record-diag state :network-replay-rejected)
       :commands [{:fx/type :fx/diagnose
                   :reason :network-replay-rejected
                   :expected-network-uri (contagion/state-network-uri state)}]}
      (if expired-gossip?
        {:state (fx/record-diag state :expired-gossip-dropped)
         :commands []}
        (if invalid-transfer-gossip?
          {:state (fx/record-diag state :invalid-transfer-gossip-rejected)
           :commands [{:fx/type :fx/diagnose
                       :reason :invalid-transfer-gossip-rejected
                       :message-id msg-id}]}
          (if (and (some? msg-id) valid-burn? valid-signature?)
            (let [non-self-peers (contagion/exclude-self-peers state (basalt/extract-peers (:basalt-view state)))
                  hop-sender-hex (contagion/peer-pubkey-hex (:sender event))
                  non-sender-peers (if hop-sender-hex
                                     (filterv #(not= (contagion/peer-pubkey-hex %) hop-sender-hex) non-self-peers)
                                     non-self-peers)
                  extracted-peers non-sender-peers
                  gossip-result (murmur/receive-gossip (:murmur-cache state) message rng extracted-peers murmur-k murmur-max-cache-size)
                  new-message? (some? (:message gossip-result))
                  raw-sender (when-let [s (:sender message)] (if (string? s) s (basalt/bytes->hex s)))
                  sender (contagion/resolve-ledger-id state raw-sender)
                  node-pk (when-let [np (:node-pubkey state)] (if (string? np) np (basalt/bytes->hex np)))
                  node-auth-pk (contagion/resolve-ledger-id state node-pk)
                  current-epoch (or (:epoch state) 0)]
              (if (or (not econ-enabled?) (zero? (long (or burn-amt 0))))
                (contagion/record-accepted-gossip state message gossip-result new-message? current-epoch)
                (if (contagion/consensus-mode? state)
                  (if new-message?
                    (let [burn-rid (str "gossip-burn:" msg-id)
                          already-burned? (or (contains? (or (:known-receipt-ids state) #{}) burn-rid)
                                              (contains? (or (:executed-receipt-ids state) #{}) burn-rid))]
                      (if already-burned?
                        (contagion/record-accepted-gossip state message gossip-result new-message? current-epoch)
                        (if (and (not= sender node-auth-pk) sender)
                          (if (and (get-in state [:ledger sender])
                                   (>= (murmur/spendable-balance state sender) burn-amt))
                            (let [staged (contagion/stage-receipt state {:receipt-id burn-rid
                                                                         :type :burn
                                                                         :sender sender
                                                                         :amount burn-amt})]
                              (if (:ok? staged)
                                (contagion/record-accepted-gossip (:state staged) message gossip-result new-message? current-epoch)
                                {:state state :commands []}))
                            {:state state :commands []})
                          (let [staged (contagion/stage-receipt state {:receipt-id burn-rid
                                                                       :type :burn
                                                                       :sender sender
                                                                       :amount burn-amt})]
                            (if (:ok? staged)
                              (contagion/record-accepted-gossip (:state staged) message gossip-result new-message? current-epoch)
                              {:state state :commands []})))))
                    (contagion/record-accepted-gossip state message gossip-result new-message? current-epoch))
                ;; Standalone non-consensus mode
                  (let [burn-rid (str "gossip-burn:" msg-id)
                        already-burned? (or (contains? (or (:known-receipt-ids state) #{}) burn-rid)
                                            (contains? (or (:executed-receipt-ids state) #{}) burn-rid))
                        burn-deduction (when (and new-message? (not already-burned?) (not= sender node-auth-pk) sender)
                                         (burn/deduct-signaling-burn (:ledger state) sender burn-amt))]
                    (if (and new-message? (not already-burned?) (not= sender node-auth-pk) (nil? burn-deduction))
                      {:state state :commands []}
                      (let [state-with-burn (if (and burn-deduction (not already-burned?))
                                              (let [[next-known next-known-ord] (contagion/fifo-track (:known-receipt-ids state)
                                                                                                      (:known-receipt-order state)
                                                                                                      burn-rid
                                                                                                      (long (or (get-in state [:config :max-tracked-receipts]) 10000)))]
                                                (-> state
                                                    (assoc :ledger (:ledger burn-deduction))
                                                    (assoc :known-receipt-ids next-known
                                                           :known-receipt-order next-known-ord)
                                                    (assoc-in [:receipt-epochs burn-rid] (long (or current-epoch 0)))
                                                    (update-in [:epoch-burns current-epoch] (fnil + 0) burn-amt)))
                                              state)]
                        (contagion/record-accepted-gossip state-with-burn message gossip-result new-message? current-epoch)))))))
            {:state state :commands []}))))))

(defn- projected-ledger
  "Projects pending receipts (:burn, :settle-intent, :transfer) onto (:ledger state)
   so sequential pipelined transactions validate against uncommitted sender state."
  [state]
  (let [base-ledger (or (:ledger state) {})
        pending (or (:pending-receipts state) [])]
    (reduce
     (fn [ledger r]
       (case (:type r)
         :burn
         (let [sender (:sender r)
               amt (:amount r)
               sender-hex (contagion/resolve-ledger-id state (when sender (if (string? sender) sender (basalt/bytes->hex sender))))]
           (if-let [res (when (and sender-hex amt) (burn/deduct-signaling-burn ledger sender-hex amt))]
             (:ledger res)
             ledger))

         :settle-intent
         (let [payer (:payer r)
               receiver (:receiver r)
               amount (:amount r)
               payer-hex (contagion/resolve-ledger-id state (when payer (if (string? payer) payer (basalt/bytes->hex payer))))
               receiver-hex (contagion/resolve-ledger-id state (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver))))
               payer-acct (when payer-hex (get ledger payer-hex))
               payer-bal (or (:balance payer-acct) 0)]
           (if (and payer-hex receiver-hex (not= payer-hex receiver-hex) (integer? amount) (pos? amount) payer-acct (>= payer-bal amount))
             (let [configured-bps (or (:settlement-take-bps state)
                                      (get-in state [:config :settlement-take-bps])
                                      burn/default-settlement-take-bps)
                   take-bps (max 1 configured-bps)
                   take-amt (burn/calculate-settlement-take amount take-bps)
                   net-amt (- amount take-amt)
                   ledger-after-debit (assoc ledger payer-hex (assoc payer-acct :balance (- payer-bal amount)))
                   receiver-acct (get ledger-after-debit receiver-hex (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                   new-receiver (assoc receiver-acct :balance (+ (or (:balance receiver-acct) 0) net-amt))]
               (assoc ledger-after-debit receiver-hex new-receiver))
             ledger))

         :transfer
         (if-let [pb (:payload-bytes r)]
           (if-let [new-ledger (murmur/apply-transfer-payload-to-ledger ledger (fressian/to-byte-array pb) (contagion/transfer-validation-opts state))]
             new-ledger
             ledger)
           ledger)

         :lock-intent
         (let [payer (:payer r)
               amount (long (or (:amount r) 0))
               burn-amt (long (or (:burn-amount r) 0))
               total-deduct (+ amount burn-amt)
               payer-hex (contagion/resolve-ledger-id state (when payer (if (string? payer) payer (basalt/bytes->hex payer))))
               payer-acct (when payer-hex (get ledger payer-hex))
               payer-bal (or (:balance payer-acct) 0)]
           (if (and payer-hex (pos? total-deduct) payer-acct (>= payer-bal total-deduct))
             (assoc ledger payer-hex (assoc payer-acct :balance (- payer-bal total-deduct)))
             ledger))

         ledger))
     base-ledger
     pending)))

(defn execute-finalized-blocks
  "Executes finalized Streamlet blocks along the canonical chain in ascending order.
   Applies receipts, advances epoch vouchers, activates finalized-boundary config pointers
   (Wave 16A), and executes treasury boundaries."
  [state & [explicit-blocks]]
  (let [unexecuted-blocks (or explicit-blocks (murmur/canonical-unexecuted-finalized-chain state))
        max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))]
    (reduce
     (fn [st b]
       (let [st (if (:gap-jumped? b)
                  (-> st
                      (fx/record-diag :finalized-ancestor-gap-recovered)
                      (assoc :needs-ledger-reconcile? true))
                  st)
             b-hash (:hash b)
             b-epoch (long (:epoch b))
             last-exec (long (or (:last-executed-finalized-epoch st) 0))
             closing-ep (max 0 (dec b-epoch))
             st-skipped (if (> b-epoch last-exec)
                          (reduce (fn [s ep]
                                    (let [s-v (murmur/apply-epoch-voucher-settlement s (dec ep))
                                          cfg-res (deploy/apply-finalized-epoch-configs s-v ep)
                                          s-cfg (cond-> (:state cfg-res)
                                                  (seq (:effects cfg-res))
                                                  (update :_cell-cutover-receipt-fx (fnil into []) (:effects cfg-res)))]
                                      (murmur/apply-epoch-treasury-boundary s-cfg ep)))
                                  st
                                  (range (inc last-exec) b-epoch))
                          st)
             payload (or (:payload b) (:receipts b))
             receipts (filter #(and (map? %) (:receipt-id %)) (when (sequential? payload) payload))
             st-applied (reduce
                         (fn [s r]
                           (let [rid (:receipt-id r)
                                 r-ep (:epoch r)
                                 stale? (and (integer? r-ep)
                                             (> (- (long closing-ep) (long r-ep)) contagion/max-receipt-age-epochs))]
                             (cond
                               stale?
                               (-> s
                                   (update :failed-receipts-count (fnil inc 0))
                                   (fx/record-diag :stale-receipt-epoch-rejected))

                               (or (contains? (or (:executed-receipt-ids s) #{}) rid)
                                   (some (fn [[_ rids]] (contains? rids rid)) (:executed-receipts-by-epoch s)))
                               s

                               :else
                               (let [s-effect
                                     (case (:type r)
                                       :burn
                                       (let [sender (:sender r)
                                             amt (:amount r)
                                             sender-hex (contagion/resolve-ledger-id s (when sender (if (string? sender) sender (basalt/bytes->hex sender))))]
                                         (if-let [res (when (and sender-hex amt) (burn/deduct-signaling-burn (:ledger s) sender-hex amt))]
                                           (-> s
                                               (assoc :ledger (:ledger res))
                                               (update :total-burned (fnil + 0) (:burn-amount res))
                                               (update-in [:epoch-burns closing-ep] (fnil + 0) (:burn-amount res)))
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       :transfer
                                       (if-let [pb (:payload-bytes r)]
                                         (if-let [new-ledger (murmur/apply-transfer-payload-to-ledger (:ledger s) (fressian/to-byte-array pb) (contagion/transfer-validation-opts s))]
                                           (assoc s :ledger new-ledger)
                                           (update s :failed-receipts-count (fnil inc 0)))
                                         (update s :failed-receipts-count (fnil inc 0)))

                                       :bounty-create
                                       (let [br (murmur/apply-bounty-create-state s r closing-ep)]
                                         (if (:ok? br) (:state br) (contagion/fail-rcpt s :invalid-bounty-create)))

                                       :bounty-settle
                                       (let [br (murmur/apply-bounty-settle-state s r closing-ep true)]
                                         (if (:ok? br) (:state br) (contagion/fail-rcpt s)))

                                       :settle-intent
                                       (let [payer (:payer r)
                                             receiver (:receiver r)
                                             amount (:amount r)
                                             payer-hex (contagion/resolve-ledger-id s (when payer (if (string? payer) payer (basalt/bytes->hex payer))))
                                             receiver-hex (contagion/resolve-ledger-id s (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver))))
                                             payer-acct (when payer-hex (get-in s [:ledger payer-hex]))
                                             payer-bal (or (:balance payer-acct) 0)]
                                         (if (and payer-hex receiver-hex (not= payer-hex receiver-hex) (integer? amount) (pos? amount) payer-acct (>= payer-bal amount))
                                           (contagion/apply-settle-intent-state s payer-hex receiver-hex amount closing-ep true)
                                           (contagion/fail-rcpt s)))

                                       :lock-intent
                                       (let [escrow-id (:escrow-id r)
                                             payer (:payer r)
                                             receiver (:receiver r)
                                             amount (if (integer? (:amount r)) (long (:amount r)) 0)
                                             deliverable-hash (:deliverable-hash r)
                                             puzzle-hash (:puzzle-hash r)
                                             effective-d-hash (or deliverable-hash puzzle-hash)
                                             created-epoch (if (integer? (:created-epoch r)) (long (:created-epoch r)) closing-ep)
                                             expires-epoch (if (integer? (:expires-epoch r)) (long (:expires-epoch r)) 0)
                                             payer-hex (when payer (if (string? payer) payer (basalt/bytes->hex payer)))
                                             receiver-hex (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver)))
                                             payer-acct (when payer-hex (get-in s [:ledger payer-hex]))
                                             payer-bal (or (:balance payer-acct) 0)
                                             already-exists? (or (cell-shadow/get-escrow s escrow-id)
                                                                 (contains? (or (:settled-escrow-ids s) #{}) escrow-id))
                                             bounty-opts (contagion/lock-intent-bounty-opts s r)]
                                         (if (and (string? escrow-id)
                                                  (not (string/blank? escrow-id))
                                                  (not already-exists?)
                                                  (:ok? bounty-opts)
                                                  payer-hex receiver-hex (not= payer-hex receiver-hex)
                                                  (pos? amount)
                                                  effective-d-hash
                                                  (escrow/valid-deliverable-hash? effective-d-hash)
                                                  (integer? (:expires-epoch r))
                                                  (> expires-epoch created-epoch)
                                                  (>= created-epoch (- closing-ep 168))
                                                  (<= (- expires-epoch created-epoch) 168)
                                                  payer-acct (>= payer-bal amount))
                                           (let [lr (contagion/apply-escrow-lock-state s escrow-id payer-hex receiver-hex amount effective-d-hash puzzle-hash created-epoch expires-epoch bounty-opts)]
                                             (if (:ok? lr)
                                               (:state lr)
                                               (-> s
                                                   (update :failed-receipts-count (fnil inc 0))
                                                   (fx/record-diag :cell-cutover-receipt-rejected)
                                                   (update :_cell-cutover-receipt-fx (fnil into []) (:effects lr)))))
                                           (contagion/fail-rcpt s)))

                                       :release-intent
                                       (let [escrow-id (:escrow-id r)
                                             escrow (cell-shadow/get-escrow s escrow-id)]
                                         (if (and escrow (= :locked (:status escrow)))
                                           (let [{:keys [amount eff-take-bps puzzle-res puzzle-auth? payer-auth? preimage-auth?]}
                                                 (murmur/eval-escrow-release-auth s escrow escrow-id r closing-ep :block nil)]
                                             (if (or payer-auth? preimage-auth? puzzle-auth?)
                                               (let [rel (murmur/apply-escrow-release-state s escrow escrow-id amount eff-take-bps closing-ep max-tracked puzzle-auth? puzzle-res)]
                                                 (if (:ok? rel) (:state rel) (contagion/fail-rcpt s (:error rel))))
                                               (cond-> (contagion/fail-rcpt s)
                                                 (and puzzle-res (not (:valid? puzzle-res)))
                                                 (update-in [:diagnostics (or (:error puzzle-res) :invalid-puzzle-conditions)] (fnil inc 0)))))
                                           (contagion/fail-rcpt s)))

                                       :refund-intent
                                       (let [escrow-id (:escrow-id r)
                                             vault-id (or (:vault-id r) escrow-id)
                                             escrow (cell-shadow/get-escrow s escrow-id)
                                             sender (:sender r)
                                             sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))
                                             is-vault? (some? (cell-shadow/get-vault s vault-id))]
                                         (if is-vault?
                                           ;; BIP-024 §2.8.2 (MUT-10): :refund-intent is unconditionally forbidden on persistent vaults
                                           (contagion/fail-rcpt s :vault-refund-forbidden)
                                           (if (and escrow (= :locked (:status escrow)))
                                             (let [payer (:payer escrow)
                                                   receiver (:receiver escrow)
                                                   payer-id (contagion/resolve-ledger-id s payer)
                                                   receiver-id (contagion/resolve-ledger-id s receiver)
                                                   sender-id (contagion/resolve-ledger-id s sender-hex)
                                                   expires-epoch (long (or (:expires-epoch escrow) 0))
                                                   amount (long (:amount escrow))
                                                   timeout? (and (integer? (:expires-epoch escrow))
                                                                 (or (> closing-ep expires-epoch)
                                                                     (and (zero? expires-epoch) (>= closing-ep 0)))
                                                                 (or (nil? sender-hex) (contains? #{payer-id receiver-id} sender-id)))
                                                   receiver-voluntary? (and (some? sender-hex) (= sender-id receiver-id))]
                                               (if (or timeout? receiver-voluntary?)
                                                 (let [rr (contagion/apply-escrow-refund-state s escrow-id payer amount closing-ep max-tracked)]
                                                   (if (:ok? rr) (:state rr) (contagion/fail-rcpt s (or (:diag-code rr) :cell-consume-failed))))
                                                 (contagion/fail-rcpt s)))
                                             (contagion/fail-rcpt s))))

                                       :register-home-set
                                       (let [tuple [(:callee r) (or (:epoch r) closing-ep)]
                                             cands (mapv (fn [c] (if (contains? c :node-id) (assoc c :node-id (rendezvous/normalize-home-node (:node-id c))) c)) (:candidates r))
                                             reg-res (rendezvous/register-home-set cands (:price r) (or (:price-max r) (:price r)))]
                                         (assoc-in s [:home-sets tuple] reg-res))

                                       :voucher
                                       (let [home-node (rendezvous/normalize-home-node (:home-node r))
                                             tuple [(:callee r) home-node (:epoch r)]
                                             raw-ack (contagion/try-delivery-ack (:ack r))
                                             ack (when raw-ack
                                                   (if (contains? raw-ack :home-node)
                                                     (assoc raw-ack :home-node (rendezvous/normalize-home-node (:home-node raw-ack)))
                                                     raw-ack))
                                             seq-val (long (or (:seq ack) (:seq r) 0))
                                             debit (long (or (:cumulative-debit ack) (:cumulative-debit r) 0))]
                                         (if (and ack (rendezvous/verify-delivery-ack ack)
                                                  (contagion/valid-voucher-home-set? (get-in s [:home-sets [(:callee r) (:epoch r)]]) home-node seq-val debit)
                                                  (> seq-val (long (get-in s [:voucher-seqs tuple] 0))))
                                           (-> s (assoc-in [:voucher-seqs tuple] seq-val) (update :pending-vouchers (fnil conj []) ack))
                                           (contagion/fail-rcpt s)))

                                       :transcript
                                       (let [raw-tx (:transcript r)
                                             tx (if (record? raw-tx)
                                                  raw-tx
                                                  (try (attestation/map->EpochTranscript raw-tx) (catch #?(:clj Exception :cljs :default) _ nil)))
                                             ep (long (or (when tx (:epoch tx)) (:epoch r) 0))
                                             pa (when tx (:peer-a tx))
                                             pb (when tx (:peer-b tx))
                                             valid-shape? (and (string? pa)
                                                               (string? pb)
                                                               (not= pa pb)
                                                               (seq (:message-roles tx)))
                                             p1 (when (and pa pb) (first (sort [pa pb])))
                                             p2 (when (and pa pb) (second (sort [pa pb])))
                                             pair-tuple (when (and p1 p2) [ep p1 p2])]
                                         (cond
                                           (or (nil? tx) (not valid-shape?))
                                           (update s :failed-receipts-count (fnil inc 0))

                                           (contains? (or (:settled-transcript-pairs s) #{}) pair-tuple)
                                           s

                                           (attestation/mutually-signed? tx)
                                           (let [credited #{pa pb}
                                                 role-cnt (count (:message-roles tx))]
                                             (-> s
                                                 (update :settled-transcript-pairs (fnil conj #{}) pair-tuple)
                                                 (contagion/update-attested-mesh-weights ep credited role-cnt)))

                                           (attestation/half-signed? tx)
                                           (let [prover-log (:prover-frozen-log r)
                                                 cp-log (:counterparty-frozen-log r)
                                                 prover-ok? (boolean
                                                             (and prover-log
                                                                  (attestation/verify-frozen-log prover-log)
                                                                  (= ep (:epoch prover-log))
                                                                  (= pa (:peer prover-log))))
                                                 cp-ok? (if cp-log
                                                          (boolean
                                                           (and (attestation/verify-frozen-log cp-log)
                                                                (= ep (:epoch cp-log))
                                                                (= pb (:peer cp-log))))
                                                          true)
                                                 valid-proofs? (and prover-ok? cp-ok?)]
                                             (if-not valid-proofs?
                                               (update s :failed-receipts-count (fnil inc 0))
                                               (let [ids-a (set (:frozen-ids prover-log))
                                                     ids-b (if cp-log (set (:frozen-ids cp-log)) ids-a)
                                                     reconciled (attestation/reconcile-message-roles ids-a ids-b (:message-roles tx))
                                                     tx-valid? (attestation/verify-transcript-against-log tx reconciled)]
                                                 (if tx-valid?
                                                   (let [credited #{pa}
                                                         strike-peer pb
                                                         role-cnt (count (:message-roles tx))]
                                                     (-> s
                                                         (update :settled-transcript-pairs (fnil conj #{}) pair-tuple)
                                                         (update-in [:fault-strikes strike-peer] (fnil inc 0))
                                                         (contagion/update-attested-mesh-weights ep credited role-cnt)))
                                                   (update s :failed-receipts-count (fnil inc 0))))))

                                           :else
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       (:htlc-lock :htlc-claim :htlc-refund)
                                       (let [res (contagion/htlc-apply-tx s r closing-ep)]
                                         (if (:ok? res) (:state res) (contagion/fail-rcpt s (or (:diag-code res) :htlc-tx-failed))))

                                       :vault-create
                                       (let [signed-ep (long (or (:created-epoch r) closing-ep))]
                                         (if (> (abs (- closing-ep signed-ep)) 5)
                                           (contagion/fail-rcpt s :vault-create-epoch-skew-rejected)
                                           (let [res (vault/create-vault (contagion/with-state-network-uri s) (assoc r :created-epoch signed-ep))]
                                             (if (:ok? res) (:state res) (contagion/fail-rcpt (:state res))))))

                                       :vault-spend
                                       (let [res (vault/spend-vault (contagion/with-state-network-uri s) (assoc r :epoch closing-ep))]
                                         (if (:ok? res) (:state res) (contagion/fail-rcpt (:state res))))

                                       :vault-spend-dac-issue
                                       (let [signed-ep (long (or (:issued-epoch r) closing-ep))]
                                         (if (> (abs (- closing-ep signed-ep)) 5)
                                           (contagion/fail-rcpt s :vault-dac-epoch-skew-rejected)
                                           (let [res (vault/issue-vault-spend-dac (contagion/with-state-network-uri s) (assoc r :issued-epoch signed-ep))]
                                             (if (:ok? res) (:state res) (contagion/fail-rcpt (:state res))))))

                                       :vault-spend-dac-spend
                                       (let [signed-ep (long (or (:epoch r) closing-ep))
                                             dac (get-in s [:vault-spend-dacs (:dac-id r)])
                                             expired-at-closing? (and dac (>= closing-ep (long (or (:expires-epoch dac) 0))))]
                                         (if (or (> (abs (- closing-ep signed-ep)) 5) expired-at-closing?)
                                           (contagion/fail-rcpt s (if expired-at-closing? :vault-dac-expired-at-closing :vault-dac-epoch-skew-rejected))
                                           (let [res (vault/spend-via-vault-dac (contagion/with-state-network-uri s) (assoc r :epoch signed-ep))]
                                             (if (:ok? res) (:state res) (contagion/fail-rcpt (:state res))))))

                                       :vault-spend-dac-revoke
                                       (let [res (vault/revoke-vault-spend-dac (contagion/with-state-network-uri s) r)]
                                         (if (:ok? res) (:state res) (contagion/fail-rcpt (:state res))))

                                       :register-entity-descriptor
                                       (let [desc (:descriptor r)
                                             c-ctx (contagion/block-circle-ctx s state)]
                                         (if (= :directory/encrypted-entity-envelope (:bitecho/type desc))
                                           (let [b-path (:blinded-path desc)
                                                 v-res (circle/verify-encrypted-entity-envelope
                                                        desc (assoc c-ctx :prev-descriptor (when b-path (get-in s [:entity-descriptors b-path]))))]
                                             (if (:ok? v-res)
                                               (assoc-in s [:entity-descriptors b-path] (assoc desc :cid (:cid v-res)))
                                               (contagion/fail-rcpt s (or (:error v-res) :invalid-encrypted-entity-envelope))))
                                           (let [path (:path desc)
                                                 v-res (circle/verify-entity-descriptor
                                                        desc (assoc c-ctx :prev-descriptor (when path (get-in s [:entity-descriptors path]))))]
                                             (if (:ok? v-res)
                                               (assoc-in s [:entity-descriptors path] (assoc desc :cid (:cid v-res)))
                                               (contagion/fail-rcpt s (or (:error v-res) :invalid-entity-descriptor))))))

                                       :dissolve-circle
                                       (let [d-res (circle/dissolve-circle s r (select-keys (contagion/block-circle-ctx s state) [:advisory-twin-pubkeys :require-pqc-identity?]))]
                                         (if (:ok? d-res) (:state d-res) (contagion/fail-rcpt s (or (:error d-res) :dissolve-circle-rejected))))

                                       :initiate-recovery
                                       (let [path (:path r)
                                             desc (get-in s [:entity-descriptors path])
                                             i-res (when desc
                                                     (circle/initiate-recovery desc (assoc r :current-epoch b-epoch
                                                                                           :require-pqc-identity? (:require-pqc-identity? (contagion/block-circle-ctx s state)))))]
                                         (if (and i-res (:ok? i-res))
                                           (assoc-in s [:pending-recoveries path] (:pending-recovery i-res))
                                           (contagion/fail-rcpt s (or (:error i-res) :initiate-recovery-rejected))))

                                       :cancel-recovery
                                       (let [path (:path r)
                                             desc (get-in s [:entity-descriptors path])
                                             pending (get-in s [:pending-recoveries path])
                                             c-res (when (and desc pending)
                                                     (circle/cancel-recovery
                                                      desc pending
                                                      (assoc (select-keys (contagion/block-circle-ctx s state) [:advisory-twin-pubkeys :require-pqc-identity?])
                                                             :owner-signatures (:owner-signatures r))))]
                                         (if (and c-res (:ok? c-res))
                                           (assoc-in s [:pending-recoveries path] (:pending-recovery c-res))
                                           (contagion/fail-rcpt s (or (:error c-res) :unauthorized-recovery-cancel))))

                                       :register-advisory-twin
                                       (if-let [pk (circle/normalize-spki-pubkey (:pubkey r))]
                                         (update s :advisory-twin-pubkeys #(circle/register-advisory-twin % pk))
                                         (contagion/fail-rcpt s :invalid-advisory-twin-pubkey))

                                       :rotate-validator-set
                                       (let [desc (:descriptor r)
                                             c-ctx (contagion/block-circle-ctx s state)
                                             net-u (or (:network-uri c-ctx) "devnet.bitecho.org")
                                             v-res (principal/verify-validator-set-descriptor
                                                    desc (assoc c-ctx
                                                                :network-uri net-u
                                                                :root-owner-multisig (or (:root-owner-multisig s) (get-in s [:config :root-owner-multisig]) (get-in state [:config :root-owner-multisig]))
                                                                :lead-epochs (long (or (get-in s [:config :validator-activation-lead-epochs]) (get-in state [:config :validator-activation-lead-epochs]) 6))))]
                                         (if (:ok? v-res)
                                           (let [ep-eff (:epoch-effective v-res)
                                                 comm (:committee v-res)
                                                 entry {:committee comm :quorum-threshold (:quorum-threshold v-res) :descriptor-cid (:cid v-res)}
                                                 ;; F11: Mirror finalized rotation to "root/validators" pointer record + epoch-anchored Merkle root
                                                 mirror {:pointer/subnet net-u :pointer/path "root/validators" :pointer/target (:cid v-res)
                                                         :epoch-effective ep-eff :committee comm
                                                         :supply-merkle-root (data/compute-merkle-root s net-u {:anchor-epoch b-epoch})}
                                                 s1 (-> s (assoc-in [:validator-set-history ep-eff] entry) (assoc :validator-set-mirror mirror))]
                                             (if (<= ep-eff b-epoch) (:state (contagion/promote-active-validators s1 b-epoch)) s1))
                                           (contagion/fail-rcpt s (or (:error v-res) :invalid-validator-rotation))))

                                       :cold-root-recovery
                                       (let [rec-res (circle/apply-cold-root-recovery
                                                      s (:bundle r)
                                                      (assoc (contagion/block-circle-ctx s state)
                                                             :root-owner-multisig (or (:root-owner-multisig s) (get-in s [:config :root-owner-multisig]) (get-in state [:config :root-owner-multisig]))))]
                                         (if (:ok? rec-res) (:state rec-res) (contagion/fail-rcpt s (or (:error rec-res) :invalid-cold-root-recovery))))

                                       :reconfigure-membership
                                       (if (and (murmur/verify-reconfigure-membership? s r)
                                                (<= (long (:effective-epoch r)) b-epoch))
                                         (let [new-vals (vec (sort (map #(if (keyword? %) (name %) (str %)) (:validators r))))
                                               new-mesh (deploy/canonical-membership-mesh (:mesh-nodes r))
                                               next-peers (contagion/derive-active-peers-map (:peers-map s) (:new-peers-map r)
                                                                                             (set/union (set new-vals) (set (keys new-mesh))))]
                                           (-> (contagion/apply-membership-maps s new-vals new-mesh next-peers)
                                               (contagion/merge-validator-keys (:validator-keys r))
                                               (fx/record-diag :membership-reconfigured)))
                                         (contagion/fail-rcpt s))

                                       :principal-rotate
                                       (let [rot-res (murmur/apply-principal-rotation s (:record r))]
                                         (if (:ok? rot-res)
                                           (:state rot-res)
                                           (update (:state rot-res) :failed-receipts-count (fnil inc 0))))

                                       :config-pointer-stage
                                       (let [stg-res (deploy/stage-config-pointer s (:pointer r) {:bft? true :block-epoch b-epoch})]
                                         (if (:ok? stg-res)
                                           (:state stg-res)
                                           (update (:state stg-res) :failed-receipts-count (fnil inc 0))))

                                       (-> s
                                           (update :failed-receipts-count (fnil inc 0))
                                           (fx/record-diag :unknown-receipt-type)))
                                     [next-exec next-exec-ord] (contagion/fifo-track (:executed-receipt-ids s-effect)
                                                                                     (:executed-receipt-order s-effect)
                                                                                     rid
                                                                                     max-tracked)
                                     [next-known next-known-ord] (contagion/fifo-track (:known-receipt-ids s-effect)
                                                                                       (:known-receipt-order s-effect)
                                                                                       rid
                                                                                       max-tracked)
                                     rec-ep (long (or (when (integer? (:epoch r)) (:epoch r))
                                                      closing-ep))]
                                 (-> s-effect
                                     (assoc :executed-receipt-ids next-exec
                                            :executed-receipt-order next-exec-ord
                                            :known-receipt-ids next-known
                                            :known-receipt-order next-known-ord)
                                     (assoc-in [:receipt-epochs rid] rec-ep)
                                     (update-in [:executed-receipts-by-epoch closing-ep] (fnil conj #{}) rid))))))
                         st-skipped
                         (let [reconfig-rcpts (filter #(= :reconfigure-membership (:type %)) receipts)
                               lock-rcpts (filter #(= :lock-intent (:type %)) receipts)
                               other-rcpts (remove #(contains? #{:reconfigure-membership :lock-intent} (:type %)) receipts)]
                           (concat reconfig-rcpts lock-rcpts other-rcpts)))
             st-pruned-epochs (update st-applied :executed-receipts-by-epoch
                                      (fn [m]
                                        (into {} (filter (fn [[ep _]] (>= (long ep) (- closing-ep 65))) m))))
             exec-rids (or (:executed-receipt-ids st-pruned-epochs) #{})
             keep-pending-receipt? (fn [r]
                                     (let [rid (:receipt-id r)
                                           r-ep (:epoch r)
                                           stale? (and (integer? r-ep)
                                                       (> (- (long closing-ep) (long r-ep)) contagion/max-receipt-age-epochs))]
                                       (and (not (contains? exec-rids rid))
                                            (not stale?))))
             st-clean (assoc st-pruned-epochs
                             :pending-receipts (filterv keep-pending-receipt?
                                                        (or (:pending-receipts st-pruned-epochs) []))
                             :mempool (filterv #(if (and (map? %) (:receipt-id %))
                                                  (keep-pending-receipt? %)
                                                  true)
                                               (or (:mempool st-pruned-epochs) [])))
             st-advanced (if (> b-epoch last-exec)
                           (let [st-settled (murmur/apply-epoch-voucher-settlement st-clean closing-ep)
                                 cfg-res (deploy/apply-finalized-epoch-configs st-settled b-epoch)
                                 st-cfg (cond-> (:state cfg-res)
                                          (seq (:effects cfg-res))
                                          (update :_cell-cutover-receipt-fx (fnil into []) (:effects cfg-res)))
                                 st-treasury (murmur/apply-epoch-treasury-boundary st-cfg b-epoch)
                                 st-pruned (contagion/prune-treasury-epoch-state st-treasury b-epoch (:config st-treasury))
                                 st-promoted (:state (contagion/promote-active-validators st-pruned b-epoch))
                                 chk-res (contagion/check-cell-conservation st-promoted)
                                 st-checked (cond-> (:state chk-res)
                                              (seq (:commands chk-res))
                                              (update :_cell-cutover-receipt-fx (fnil into []) (:commands chk-res)))]
                             (assoc st-checked :last-executed-finalized-epoch b-epoch))
                           st-clean)
             [next-blocks next-blocks-ord] (contagion/fifo-track (:executed-finalized-blocks st-advanced)
                                                                 (:executed-finalized-blocks-order st-advanced)
                                                                 b-hash
                                                                 max-tracked)]
         (-> st-advanced
             (streamlet/record-block-depth b-hash)
             (streamlet/record-executed-root-depths [b-hash])
             (assoc :executed-finalized-blocks next-blocks
                    :executed-finalized-blocks-order next-blocks-ord))))
     state
     unexecuted-blocks)))

(defn- check-contagion-delivery
  "Checks if D-hat is reached, transitioning to delivered and calling on-deliver."
  [state message-id delivery-votes D-hat]
  (if (and (>= delivery-votes D-hat)
           (not (contains? (:delivered-set state) message-id)))
    (let [state-delivered (update state :delivered-set (fnil conj #{}) message-id)
          message (get (:messages state) message-id)]
      (if message
        (handle-event state-delivered
                      {:type :on-deliver
                       :payload (:payload message)
                       :message-id message-id})
        {:state state-delivered :commands []}))
    {:state state :commands []}))

(defn- handle-receive-contagion-ready
  "Handles an incoming Contagion Ready message.
   Validates control frame signature before recording vote.
   Uses integer vote counters instead of set intersection for threshold checks.
   If R-hat is reached, transitions to Ready and broadcasts Contagion Ready.
   If D-hat is reached, transitions to Delivered and emits :on-deliver."
  [state event]
  (let [cfg (:config state)
        require-signed? (get cfg :require-signed-control-frames true)
        valid-frame? (sieve/validate-control-frame event :contagion-ready require-signed?)]
    (if-not valid-frame?
      {:state state :commands []}
      (let [ready-sample (:global-ready-sample state)
            delivery-sample (:global-delivery-sample state)
            R-hat (contagion/effective-sample-threshold (:ready-sample-size cfg 10)
                                                        (:ready-threshold cfg 3)
                                                        (count ready-sample))
            D-hat (contagion/effective-sample-threshold (:delivery-sample-size cfg 10)
                                                        (:delivery-threshold cfg 8)
                                                        (count delivery-sample))
            sender (:sender event)
            message-id (:message-id event)
            received-readies (get (:received-readies state) message-id #{})
            in-ready? (contains? ready-sample sender)
            in-delivery? (contains? delivery-sample sender)]
        (if (and (not (contains? received-readies sender))
                 (or in-ready? in-delivery?))
          (let [current-epoch (or (:epoch state) 0)
                new-readies (conj received-readies sender)
                new-r-votes (cond-> (get-in state [:ready-vote-counts message-id] 0)
                              in-ready? inc)
                new-d-votes (cond-> (get-in state [:delivery-vote-counts message-id] 0)
                              in-delivery? inc)
                state-with-ready (-> state
                                     (assoc-in [:received-readies message-id] new-readies)
                                     (assoc-in [:ready-vote-counts message-id] new-r-votes)
                                     (assoc-in [:delivery-vote-counts message-id] new-d-votes)
                                     (assoc-in [:epoch-to-message-roles current-epoch message-id] :ready))
                ready-res (if (>= new-r-votes R-hat)
                            (contagion/transition-to-ready state-with-ready message-id)
                            {:state state-with-ready :commands []})
                delivery-res (check-contagion-delivery (:state ready-res) message-id new-d-votes D-hat)]
            {:state (:state delivery-res)
             :commands (into (:commands ready-res) (:commands delivery-res))})
          {:state state :commands []})))))

(defn- handle-on-deliver
  "Handles the internal delivery event, updating the ledger with the payload and emitting an app-event."
  [state event]
  (let [p (or (:payload event) (when (:transfer event) (fressian/encode-canonical {:transfer (into {} (:transfer event))})))
        payload-bytes (fressian/to-byte-array p)
        message-id (:message-id event)
        event-sender (:sender event)
        payload-data (contagion/thaw-payload-data payload-bytes)
        raw-transfer (or (:transfer event)
                         (when (and (map? payload-data) (:transfer payload-data))
                           (:transfer payload-data)))
        transfer-map (when raw-transfer
                       (let [m (if (tagged-literal? raw-transfer)
                                 (:form raw-transfer)
                                 (into {} raw-transfer))
                             sig (cond
                                   (fressian/bytes? (:signature m)) (:signature m)
                                   (vector? (:signature m)) (fressian/to-byte-array (:signature m))
                                   (string? (:signature m)) (if (re-matches #"^[0-9a-fA-F]+$" (:signature m))
                                                              (fressian/hex->bytes (:signature m))
                                                              (fressian/utf8->bytes (:signature m)))
                                   (and (seqable? (:signature m)) (every? number? (:signature m))) (fressian/to-byte-array (:signature m))
                                   :else contagion/empty-bytes)]
                         (assoc m :signature sig)))
        replay? (or (contagion/foreign-network-replay? state payload-data)
                    (contagion/foreign-network-replay? state transfer-map))
        replay-cmd {:fx/type :fx/diagnose
                    :reason :network-replay-rejected
                    :expected-network-uri (contagion/state-network-uri state)
                    :actual-network-uri (or (:network-uri transfer-map) (:network-uri payload-data))}]
    (if (contagion/consensus-mode? state)
      (let [transfer (when (and (not replay?) transfer-map) (account/map->Transfer transfer-map))
            sender (when transfer (:sender transfer))
            sender-authorized? (or (nil? event-sender)
                                   (= sender event-sender)
                                   (= sender (contagion/resolve-ledger-id state event-sender)))
            proj-ledger (projected-ledger state)
            sender-state (when (and sender proj-ledger) (get proj-ledger sender))
            valid-transfer? (and transfer
                                 sender-authorized?
                                 sender-state
                                 (account/validate-transfer sender-state transfer (contagion/transfer-validation-opts state))
                                 (>= (murmur/spendable-balance state sender) (long (or (:amount transfer) 0))))
            staged-transfer (when valid-transfer?
                              (let [rid (str "transfer:" (or (account/transfer-hash transfer)
                                                             message-id
                                                             (basalt/bytes->hex (crypto/sha256 payload-bytes))))]
                                (contagion/stage-receipt state {:receipt-id rid
                                                                :type :transfer
                                                                :sender sender
                                                                :seq (:seq transfer)
                                                                :amount (:amount transfer)
                                                                :payload-bytes (mapv long payload-bytes)})))
            state-staged (cond
                           replay? (fx/record-diag state :network-replay-rejected)
                           (and staged-transfer (:ok? staged-transfer)) (:state staged-transfer)
                           :else state)
            gossip-cmds (if staged-transfer
                          (contagion/receipt-gossip-commands state staged-transfer)
                          [])]
        {:state state-staged
         :commands (cond-> [{:type :app-event :event-name :on-deliver
                             :payload (:payload event) :message-id message-id}]
                     replay? (conj replay-cmd)
                     (seq gossip-cmds) (into gossip-cmds))})
      (let [sender-authorized? (or (nil? event-sender)
                                   (= (:sender transfer-map) event-sender))
            state-with-applied-ledger (cond
                                        replay? (fx/record-diag state :network-replay-rejected)
                                        sender-authorized? (murmur/apply-payload-to-ledger state payload-bytes)
                                        :else state)]
        {:state state-with-applied-ledger
         :commands (cond-> [{:type :app-event :event-name :on-deliver
                             :payload (:payload event) :message-id message-id}]
                     replay? (conj replay-cmd))}))))

(defn- handle-signaling-burn
  "Handles a direct signaling burn event, deducting burn from the sender's account
   and incrementing the epoch's burn accumulator."
  [state event]
  (let [econ-enabled? (get-in state [:config :economy-enabled?] (get state :economy-enabled? true))
        floor (burn/effective-signaling-burn-floor state)
        sender (:sender event)
        sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))
        burn-amt (or (:burn event) (:burn-amount event) floor)]
    (if (and (not econ-enabled?) (zero? (or burn-amt 0)))
      {:state state :commands []}
      (if (contagion/consensus-mode? state)
        (let [sender-acct (when sender-hex (get-in state [:ledger sender-hex]))]
          (if (and sender-hex sender-acct (number? burn-amt) (>= burn-amt floor)
                   (>= (murmur/spendable-balance state sender-hex) burn-amt))
            (contagion/stage-and-gossip state {:receipt-id (or (:receipt-id event) (str "burn:" sender-hex ":" (or (:epoch state) 0) ":" (:receipt-seq state 0)))
                                               :type :burn :sender sender-hex :amount burn-amt})
            {:state state :commands []}))
        (let [ledger (or (:ledger state) {})
              res (when (and sender-hex
                             (number? burn-amt)
                             (>= burn-amt floor))
                    (burn/deduct-signaling-burn ledger sender-hex burn-amt))]
          (if res
            (let [current-epoch (or (:epoch state) 0)]
              {:state (-> state
                          (assoc :ledger (:ledger res))
                          (update-in [:epoch-burns current-epoch] (fnil + 0) (:burn-amount res)))
               :commands []})
            {:state state :commands []}))))))

(defn- handle-receive-transcript-sig
  "Handles incoming peer transcript signature or cosignature requests."
  [state event]
  (let [sender (:sender event)
        raw-tx (:transcript event)
        ep (long (or (:epoch event)
                     (when (map? raw-tx) (:epoch raw-tx))
                     0))
        cp-log (or (:frozen-log event) (:peer-frozen-log event))
        my-pub (:node-pubkey state)
        my-priv (or (:node-private-key state) (get-in state [:keypair :private]))
        known-peers (let [pm (:peers-map state)
                          mn (or (:mesh-nodes state) (get-in state [:config :mesh-nodes]))]
                      (set/union (when (seq pm) (set (keys pm)))
                                 (cond
                                   (map? mn) (set (keys mn))
                                   (coll? mn) (set mn)
                                   :else #{})))
        sender-valid? (or (empty? known-peers)
                          (contains? known-peers sender))
        tx-valid-map? (map? raw-tx)
        cp-log-valid? (if cp-log
                        (boolean
                         (and (attestation/verify-frozen-log cp-log)
                              (= ep (:epoch cp-log))
                              (= sender (:peer cp-log))))
                        true)]
    (if-not (and sender-valid? tx-valid-map? cp-log-valid?)
      {:state state :commands []}
      (let [state-with-log (if cp-log
                             (assoc-in state [:peer-frozen-logs [ep sender]] cp-log)
                             state)
            tx (if (record? raw-tx)
                 raw-tx
                 (try (attestation/map->EpochTranscript raw-tx) (catch #?(:clj Exception :cljs :default) _ nil)))
            pa (when tx (:peer-a tx))
            pb (when tx (:peer-b tx))]
        (if-not (and tx
                     (string? pa)
                     (string? pb)
                     (not= pa pb)
                     (seq (:message-roles tx)))
          {:state state-with-log :commands []}
          (cond
            ;; Case 1: Mutually-signed transcript involving my-pub and sender
            (and (attestation/mutually-signed? tx)
                 (contains? #{(:peer-a tx) (:peer-b tx)} my-pub)
                 (contains? #{(:peer-a tx) (:peer-b tx)} sender))
            (murmur/handle-submit-transcript state-with-log
                                             {:type :submit-transcript
                                              :transcript tx
                                              :counterparty-frozen-log (get-in state-with-log [:peer-frozen-logs [ep sender]])})

            ;; Case 2: Half-signed transcript from sender to my-pub
            (and (attestation/half-signed? tx)
                 (= (:peer-a tx) sender)
                 (= (:peer-b tx) my-pub)
                 (some? my-priv))
            (let [local-frozen-ids (or (get-in state-with-log [:frozen-epoch-messages ep])
                                       (get-in state-with-log [:epoch-to-messages ep])
                                       #{})
                  local-roles-map (or (get-in state-with-log [:frozen-epoch-message-roles ep])
                                      (get-in state-with-log [:epoch-to-message-roles ep])
                                      {})
                  auth-roles (contagion/derive-authoritative-roles local-frozen-ids local-roles-map)
                  cp-ids (if-let [l (get-in state-with-log [:peer-frozen-logs [ep sender]])]
                           (set (:frozen-ids l))
                           local-frozen-ids)
                  reconciled-roles (attestation/reconcile-message-roles local-frozen-ids cp-ids auth-roles)]
              (cond
                (and (seq reconciled-roles)
                     (attestation/verify-transcript-against-log tx reconciled-roles))
                (let [cosigned (attestation/cosign-transcript tx my-priv)
                      sub-res (murmur/handle-submit-transcript state-with-log
                                                               {:type :submit-transcript
                                                                :transcript cosigned
                                                                :counterparty-frozen-log (get-in state-with-log [:peer-frozen-logs [ep sender]])})
                      reply-cmd {:type :send-transcript-sig
                                 :target sender
                                 :epoch ep
                                 :transcript (into {} cosigned)}]
                  {:state (:state sub-res)
                   :commands (conj (vec (:commands sub-res)) reply-cmd)})

                (and (seq reconciled-roles)
                     (not (:reconciled? event))
                     (some? (get-in state-with-log [:peer-frozen-logs [ep sender]])))
                (let [reconciled-half (attestation/create-transcript ep my-pub sender reconciled-roles my-priv)
                      my-log (attestation/sign-frozen-log ep my-pub local-frozen-ids my-priv)
                      reply-cmd {:type :send-transcript-sig
                                 :target sender
                                 :epoch ep
                                 :transcript (into {} reconciled-half)
                                 :frozen-log my-log
                                 :reconciled? true}]
                  {:state state-with-log
                   :commands [reply-cmd]})

                :else
                {:state state-with-log :commands []}))

            :else
            {:state state-with-log :commands []}))))))

(defn- handle-receive-offer-header
  "Processes an incoming offer header, validating home set membership and
   sequence monotonicity, and appending the generated DeliveryAck to pending vouchers.
   Rejects offer header if callee is absent from ledger or underfunded for cumulative debit."
  [state event]
  (let [callee (:callee event)
        home-node (rendezvous/normalize-home-node (:home-node event))
        current-epoch (or (:epoch event) (:epoch state) 0)
        home-set (get-in state [:home-sets [callee current-epoch]])
        tuple [callee home-node current-epoch]
        last-seq (get-in state [:voucher-seqs tuple] 0)
        seq-num (:seq event)
        expected-seq (inc last-seq)]
    (if (or (nil? home-set)
            (= :rejected (:status home-set))
            (not (contagion/node-in-home-set? home-node home-set))
            (not= seq-num expected-seq))
      {:state state :commands []}
      (let [price (:price home-set)
            cum-debit (* seq-num price)
            callee-bal (if (contagion/consensus-mode? state)
                         (+ (murmur/spendable-balance state callee)
                            (contagion/pending-tuple-voucher-max state tuple :cumulative-debit))
                         (or (get-in state [:ledger callee :balance]) 0))]
        (if (< callee-bal cum-debit)
          {:state state :commands []}
          (let [offer-ctx (assoc event
                                 :home-node home-node
                                 :last-seq last-seq
                                 :p-b price
                                 :cumulative-debit cum-debit
                                 :epoch current-epoch)
                res (rendezvous/process-offer-header offer-ctx)]
            (if (= :ok (:status res))
              (let [ack (:delivery-ack res)]
                (if (contagion/consensus-mode? state)
                  (let [rid (str "voucher:" callee ":" home-node ":" current-epoch ":" seq-num)
                        staged (contagion/stage-receipt state
                                                        {:receipt-id rid
                                                         :type :voucher
                                                         :callee callee
                                                         :home-node home-node
                                                         :epoch current-epoch
                                                         :seq seq-num
                                                         :cumulative-debit cum-debit
                                                         :ack ack})]
                    (if (:ok? staged)
                      {:state (assoc-in (:state staged) [:voucher-seqs tuple] seq-num)
                       :commands (contagion/receipt-gossip-commands state staged)}
                      {:state state
                       :commands []}))
                  {:state (-> state
                              (assoc-in [:voucher-seqs tuple] seq-num)
                              (update :pending-vouchers (fnil conj []) ack))
                   :commands []}))
              {:state state :commands []})))))))

(defn- handle-submit-vouchers
  "Processes an incoming :submit-vouchers event from an agent or node.
   Validates signatures, sequence monotonicity, home-set membership, and balances,
   staging valid vouchers into :pending-receipts (consensus mode) or :pending-vouchers (standalone mode)."
  [state event]
  (let [raw-vouchers (or (:vouchers event) [])
        compacted (->> raw-vouchers
                       (keep (fn [raw]
                               (when-let [ack (contagion/try-delivery-ack raw)]
                                 (when (rendezvous/verify-delivery-ack ack)
                                   (assoc ack :home-node (rendezvous/normalize-home-node (:home-node ack)))))))
                       (group-by (fn [ack] [(:callee ack) (rendezvous/normalize-home-node (:home-node ack)) (long (or (:epoch ack) 0))]))
                       vals
                       (mapv (fn [group] (apply max-key (comp long :seq) group)))
                       (sort-by (juxt (comp long :epoch) (comp str :callee) (comp str rendezvous/normalize-home-node :home-node) (comp long :seq))))
        [final-state gossip-cmds]
        (reduce
         (fn [[curr-st cmds] ack]
           (let [callee (:callee ack)
                 home-node (rendezvous/normalize-home-node (:home-node ack))
                 ack-epoch (long (or (:epoch ack) 0))
                 seq-num (long (or (:seq ack) 0))
                 debit (long (or (:cumulative-debit ack) 0))
                 tuple [callee home-node ack-epoch]
                 last-seq (let [b (long (get-in curr-st [:voucher-seqs tuple] 0))]
                            (if (contagion/consensus-mode? curr-st) (max b (contagion/pending-tuple-voucher-max curr-st tuple :seq)) b))
                 settled? (contains? (or (:settled-voucher-tuples curr-st) #{}) tuple)
                 home-set-ok? (contagion/valid-voucher-home-set? (get-in curr-st [:home-sets [callee ack-epoch]]) home-node seq-num debit)
                 balance-ok? (>= (if (contagion/consensus-mode? curr-st)
                                   (+ (murmur/spendable-balance curr-st callee) (contagion/pending-tuple-voucher-max curr-st tuple :cumulative-debit))
                                   (or (get-in curr-st [:ledger callee :balance]) 0))
                                 debit)]
             (if (and (string? callee) (some? home-node) (>= ack-epoch 0) (pos? seq-num) (> seq-num last-seq)
                      (pos? debit) (not settled?) home-set-ok? balance-ok?)
               (if (contagion/consensus-mode? curr-st)
                 (let [staged (contagion/stage-receipt curr-st {:receipt-id (str "voucher:" callee ":" home-node ":" ack-epoch ":" seq-num)
                                                                :type :voucher :callee callee :home-node home-node :epoch ack-epoch
                                                                :seq seq-num :cumulative-debit debit :ack (into {} ack)})]
                   (if (:ok? staged)
                     [(:state staged) (into cmds (contagion/receipt-gossip-commands curr-st staged))]
                     [curr-st cmds]))
                 [(-> curr-st (assoc-in [:voucher-seqs tuple] seq-num) (update :pending-vouchers (fnil conj []) ack)) cmds])
               [curr-st cmds])))
         [state []]
         compacted)]
    {:state final-state :commands gossip-cmds}))

(defn- handle-settle-intent
  "Handles an internal or external request to settle a payment intent with protocol take.
   Accepts {:type :settle-intent :payer payer :receiver receiver :amount amount}.
   Validates payer, receiver, amount (positive integer), and payer balance >= amount.
   Deducts amount from payer, credits (- amount take-amt) to receiver,
   and records take-amt in [:epoch-settlement-takes current-epoch]."
  [state event]
  (let [payer (:payer event)
        receiver (:receiver event)
        amount (:amount event)
        event-sender (:sender event)
        sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
        payer-hex (when payer (if (string? payer) payer (basalt/bytes->hex payer)))
        raw-receiver-hex (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver)))
        receiver-hex (contagion/resolve-ledger-id state raw-receiver-hex)]
    (if-not (contagion/payer-write-authorized? state event payer-hex sender-hex)
      (contagion/reject-retired-or-noop state payer-hex :settle-intent)
      (if (contagion/consensus-mode? state)
        (let [payer-id (contagion/resolve-ledger-id state payer-hex)
              payer-acct (when payer-hex (get-in state [:ledger payer-hex]))]
          (if (and payer-hex
                   receiver-hex
                   (not= payer-hex receiver-hex)
                   (not= payer-id receiver-hex)
                   (integer? amount)
                   (pos? amount)
                   payer-acct
                   (>= (murmur/spendable-balance state payer-hex) amount))
            (let [rid (or (:receipt-id event)
                          (str "intent:" payer-hex ":" receiver-hex ":" amount ":" (or (:epoch state) 0) ":" (:receipt-seq state 0)))
                  pproof (or (:principal-proof event) (get event "principal_proof"))
                  rcpt (cond-> {:receipt-id rid
                                :type :settle-intent
                                :payer payer-hex
                                :receiver (if pproof raw-receiver-hex receiver-hex)
                                :amount amount}
                         (some? (:epoch event)) (assoc :epoch (:epoch event))
                         (map? pproof) (assoc :principal-proof pproof))]
              (if (and (map? pproof) (not (contagion/receipt-sig-valid-or-exempt? state rcpt payer-hex)))
                (contagion/reject-non-proof-pqc state :settle-intent :payer payer-hex)
                (contagion/stage-and-gossip state rcpt)))
            {:state state :commands []}))
        (let [payer-id (contagion/resolve-ledger-id state payer-hex)
              payer-acct (when payer-hex (get-in state [:ledger payer-hex]))
              payer-bal (or (:balance payer-acct) 0)]
          (if (and payer-hex
                   receiver-hex
                   (not= payer-hex receiver-hex)
                   (not= payer-id receiver-hex)
                   (integer? amount)
                   (pos? amount)
                   payer-acct
                   (>= payer-bal amount))
            {:state (contagion/apply-settle-intent-state state payer-hex receiver-hex amount (or (:epoch event) (:epoch state) 0) false)
             :commands []}
            {:state state :commands []}))))))

(defn- handle-lock-intent
  "Handles request to lock funds into deterministic verified-outcome escrow.
   Enforces sender authentication, positive integer amount, valid deliverable-hash or puzzle-hash,
   expires-epoch > created-epoch, optional generalized bounty-id / take-bps bounds, and sufficient payer balance."
  [state event]
  (if-not (and (or (nil? (:epoch event)) (integer? (:epoch event)))
               (or (nil? (:created-epoch event)) (integer? (:created-epoch event)))
               (integer? (:expires-epoch event)))
    {:state state :commands []}
    (let [payer (:payer event)
          receiver (:receiver event)
          amount (:amount event)
          deliverable-hash (:deliverable-hash event)
          puzzle-hash (:puzzle-hash event)
          effective-d-hash (or deliverable-hash puzzle-hash)
          current-epoch (long (if (and (contagion/consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                                (:epoch state)
                                (or (:epoch event) (:epoch state) 0)))
          created-epoch (long (or (:created-epoch event) current-epoch))
          expires-epoch (long (:expires-epoch event))
          nonce (str (or (:nonce event) "0"))
          event-sender (:sender event)
          sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
          payer-hex (when payer (if (string? payer) payer (basalt/bytes->hex payer)))
          raw-receiver-hex (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver)))
          receiver-hex (contagion/resolve-ledger-id state raw-receiver-hex)
          bounty-opts (contagion/lock-intent-bounty-opts state event)
          escrow-id (or (:escrow-id event)
                        (when (and payer-hex receiver-hex (integer? amount) (pos? amount)
                                   effective-d-hash (escrow/valid-deliverable-hash? effective-d-hash)
                                   (> expires-epoch created-epoch))
                          (escrow/compute-escrow-id payer-hex receiver-hex amount effective-d-hash created-epoch expires-epoch nonce)))
          already-exists? (or (cell-shadow/get-escrow state escrow-id)
                              (contains? (or (:settled-escrow-ids state) #{}) escrow-id))]
      (if-not (contagion/payer-write-authorized? state event payer-hex sender-hex)
        (contagion/reject-retired-or-noop state payer-hex :lock-intent)
        (cond
          (not (:ok? bounty-opts))
          {:state (fx/record-diag state :invalid-bounty-escrow-lock)
           :commands [{:fx/type :fx/diagnose :reason :invalid-bounty-escrow-lock :error (:error bounty-opts)}]}

          (or (nil? payer-hex) (nil? receiver-hex) (= payer-hex receiver-hex)
              (not (integer? amount)) (not (pos? amount))
              (not (escrow/valid-deliverable-hash? effective-d-hash))
              (<= expires-epoch created-epoch)
              (< created-epoch (- current-epoch 168))
              (> (- expires-epoch created-epoch) 168)
              (nil? escrow-id)
              already-exists?)
          {:state state :commands []}

          (contagion/consensus-mode? state)
          (let [payer-acct (get-in state [:ledger payer-hex])]
            (if (and payer-acct (>= (murmur/spendable-balance state payer-hex) amount))
              (let [rid (or (:receipt-id event) (str "lock:" escrow-id))
                    pproof (or (:principal-proof event) (get event "principal_proof"))
                    sig (or (:signature event) (get event "signature"))
                    rcpt (cond-> {:receipt-id rid :type :lock-intent :escrow-id escrow-id
                                  :payer payer-hex :receiver (if pproof raw-receiver-hex receiver-hex)
                                  :amount amount :created-epoch created-epoch :expires-epoch expires-epoch}
                           deliverable-hash (assoc :deliverable-hash (escrow/normalize-hex deliverable-hash))
                           puzzle-hash (assoc :puzzle-hash (escrow/normalize-hex puzzle-hash))
                           (contains? bounty-opts :bounty-id) (assoc :bounty-id (:bounty-id bounty-opts))
                           (contains? bounty-opts :take-bps) (assoc :take-bps (:take-bps bounty-opts))
                           (some? (:epoch event)) (assoc :epoch (:epoch event))
                           (some? sig) (assoc :signature sig)
                           (map? pproof) (assoc :principal-proof pproof))]
                (if (and (or (map? pproof) (some? sig))
                         (not (contagion/receipt-sig-valid-or-exempt? state rcpt payer-hex)))
                  (contagion/reject-non-proof-pqc state :lock-intent :payer payer-hex)
                  (contagion/stage-and-gossip state rcpt)))
              {:state state :commands []}))

          :else
          (let [payer-acct (get-in state [:ledger payer-hex])
                payer-bal (or (:balance payer-acct) 0)]
            (if (and payer-acct (>= payer-bal amount))
              (let [lr (contagion/apply-escrow-lock-state state escrow-id payer-hex receiver-hex amount effective-d-hash puzzle-hash created-epoch expires-epoch bounty-opts)]
                (if (:ok? lr)
                  {:state (:state lr) :commands []}
                  {:state (fx/record-diag state :cell-cutover-rejected)
                   :commands (mapv #(assoc % :fx/type :fx/diagnose) (:effects lr))}))
              {:state state :commands []})))))))

(defn handle-release-intent
  "Handles request to release escrowed funds upon verified outcome or payer authorization."
  [state event]
  (if-not (or (nil? (:epoch event)) (integer? (:epoch event)))
    {:state state :commands []}
    (let [escrow-id (:escrow-id event)
          escrow (contagion/find-live-or-pending-escrow state escrow-id)
          preimage (:preimage event)
          payer-sig (:payer-signature event)
          puzzle-src (:puzzle-source event)
          current-epoch (long (if (and (contagion/consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                                (:epoch state)
                                (or (:epoch event) (:epoch state) 0)))]
      (if-not (and escrow (= :locked (:status escrow)))
        {:state (fx/record-diag state :release-intent-escrow-not-found)
         :commands [{:fx/type :fx/diagnose :reason :release-intent-escrow-not-found :escrow-id escrow-id}]}
        (let [{:keys [amount tb-res replay-ok? eff-take-bps puzzle-res puzzle-auth? payer-auth? preimage-auth? solution sender-hex]}
              (murmur/eval-escrow-release-auth state escrow escrow-id event current-epoch :event
                                               #(contagion/payer-write-authorized? state event %1 %2))]
          (cond
            (not replay-ok?)
            {:state (fx/record-diag state :bounty-escrow-replay-rejected)
             :commands [{:fx/type :fx/diagnose :reason :bounty-escrow-replay-rejected :escrow-id escrow-id}]}

            (or (not (:ok? tb-res)) (not (pos? amount)))
            {:state (fx/record-diag state :rejected-release-intents)
             :commands [{:fx/type :fx/diagnose :reason (or (:error tb-res) :invalid-escrow-amount) :escrow-id escrow-id}]}

            (not (or payer-auth? preimage-auth? puzzle-auth?))
            {:state (-> state
                        (fx/record-diag :rejected-release-intents)
                        (cond-> (and puzzle-res (not (:valid? puzzle-res)))
                          (assoc-in [:diagnostics :last-puzzle-error] (:error puzzle-res))))
             :commands []}

            (contagion/consensus-mode? state)
            (let [pending-receipts (or (:pending-receipts state) [])
                  conflicting? (or (contains? (or (:known-receipt-ids state) #{}) (str "refund:" escrow-id))
                                   (some (fn [r] (and (= (:type r) :refund-intent) (= (:escrow-id r) escrow-id))) pending-receipts))]
              (if conflicting?
                {:state (fx/record-diag state :conflicting-escrow-intent)
                 :commands []}
                (let [rid (or (:receipt-id event) (str "release:" escrow-id))
                      pproof (or (:principal-proof event) (get event "principal_proof"))
                      rcpt (cond-> {:receipt-id rid
                                    :type :release-intent
                                    :escrow-id escrow-id
                                    :sender (if (map? pproof) (contagion/resolve-ledger-id state sender-hex) sender-hex)}
                             (contains? event :bounty-id) (assoc :bounty-id (:bounty-id event))
                             (some? preimage) (assoc :preimage preimage)
                             (some? payer-sig) (assoc :payer-signature payer-sig)
                             (some? puzzle-src) (assoc :puzzle-source puzzle-src)
                             (some? solution) (assoc :solution solution)
                             (some? (:epoch event)) (assoc :epoch (:epoch event))
                             (map? pproof) (assoc :principal-proof pproof))]
                  (if (and (map? pproof)
                           (not (contagion/receipt-sig-valid-or-exempt? state rcpt (:sender rcpt))))
                    (contagion/reject-non-proof-pqc state :release-intent :sender (:sender rcpt))
                    (contagion/stage-and-gossip state rcpt)))))

            :else
            (let [max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))
                  rel (murmur/apply-escrow-release-state state escrow escrow-id amount eff-take-bps current-epoch max-tracked puzzle-auth? puzzle-res)]
              (if (:ok? rel)
                {:state (:state rel) :commands []}
                {:state (contagion/fail-rcpt state (:error rel))
                 :commands [{:fx/type :fx/diagnose :reason (:error rel) :escrow-id escrow-id}]}))))))))

(defn handle-reconfigure-membership
  "Handles a treasury-authorized :reconfigure-membership intent.
   Verifies the Ed25519 signature over [:reconfigure-membership receipt-id effective-epoch (vec (sort validators)) (into (sorted-map) mesh-nodes)]
   and stages the receipt (priority -1) in consensus mode or applies immediately in standalone mode."
  [state event]
  (let [raw-rcpt (or (:receipt event) event)
        eff-ep (long (or (:effective-epoch raw-rcpt) (inc (long (or (:epoch state) 0)))))
        vals-coll (vec (sort (map #(if (keyword? %) (name %) (str %)) (or (:validators raw-rcpt) []))))
        mesh-map (deploy/canonical-membership-mesh (or (:mesh-nodes raw-rcpt) vals-coll))
        rid (or (:receipt-id raw-rcpt)
                (str "reconfig:" eff-ep ":" (string/join "," vals-coll)))
        t-priv (or (:treasury-privkey event)
                   (:treasury-privkey state)
                   (get-in state [:config :treasury-privkey]))
        sig (or (:signature raw-rcpt)
                (when (and t-priv (seq vals-coll) (seq mesh-map))
                  (contagion/sign-reconfigure-membership t-priv rid eff-ep vals-coll mesh-map)))
        rcpt (cond-> {:receipt-id rid
                      :type :reconfigure-membership
                      :effective-epoch eff-ep
                      :validators vals-coll
                      :mesh-nodes mesh-map
                      :signature sig}
               (seq (:new-peers-map raw-rcpt))
               (assoc :new-peers-map (:new-peers-map raw-rcpt)))]
    (if-not (murmur/verify-reconfigure-membership? state rcpt)
      (contagion/diag-reject state :invalid-reconfigure-membership-rejected {:receipt-id rid})
      (if (contagion/consensus-mode? state)
        (contagion/stage-and-gossip state rcpt)
        (let [next-peers (select-keys (merge (or (:peers-map state) {}) (or (:new-peers-map rcpt) {}))
                                      (set/union (set vals-coll) (set (keys mesh-map))))]
          {:state (update-in (contagion/apply-membership-maps state vals-coll mesh-map next-peers)
                             [:diagnostics :membership-reconfigured] (fnil inc 0))
           :commands []})))))

(defn validate-gossiped-receipt?
  "Validates cryptographic signatures and state preconditions for a gossiped receipt
   before staging into :pending-receipts (B-CARB-1, A-D15-4, F-D29-10, F-D29-13)."
  [state receipt]
  (let [cur-ep (long (or (:epoch state) 0))
        r-ep (when-let [e (:epoch receipt)] (long e))
        stale? (and r-ep (> (- cur-ep r-ep) contagion/max-receipt-age-epochs))]
    (and (not stale?)
         (map? receipt)
         (string? (:receipt-id receipt))
         (not (string/blank? (:receipt-id receipt)))
         (case (:type receipt)
           :register-home-set
           (let [callee (:callee receipt)
                 ep (:epoch receipt)
                 p-b (:price receipt)
                 p-b-max (or (:price-max receipt) p-b)
                 cands (:candidates receipt)
                 existing (get-in state [:home-sets [callee ep]])]
             (and (string? callee)
                  (not (string/blank? callee))
                  (contagion/receipt-sig-valid-or-exempt? state receipt callee)
                  (integer? ep)
                  (>= (long ep) 0)
                  (integer? p-b)
                  (not (neg? (long p-b)))
                  (integer? p-b-max)
                  (>= (long p-b-max) (long p-b))
                  (coll? cands)
                  (seq cands)
                  (or (nil? existing) (nil? (:price existing)) (= (:price existing) p-b))))

           :burn
           (let [sender (:sender receipt)
                 amt (:amount receipt)
                 floor (burn/effective-signaling-burn-floor state)
                 gossip-burn? (string/starts-with? (str (:receipt-id receipt)) "gossip-burn:")
                 max-gossip-burn (long (or (get-in state [:config :max-gossip-signaling-burn])
                                           (max (* 10 floor) 1000)))
                 ledger-id (contagion/resolve-ledger-id state sender)]
             (and (string? sender)
                  (contagion/receipt-sig-valid-or-exempt? state receipt sender)
                  (integer? amt)
                  (>= (long amt) floor)
                  (or (not gossip-burn?) (<= (long amt) max-gossip-burn))
                  (some? (get-in state [:ledger ledger-id]))
                  (>= (murmur/spendable-balance state ledger-id) (long amt))))

           :transfer
           (if-let [pb (:payload-bytes receipt)]
             (some? (murmur/apply-transfer-payload-to-ledger (projected-ledger state) (fressian/to-byte-array pb) (contagion/transfer-validation-opts state)))
             false)

           :settle-intent
           (let [payer (:payer receipt)
                 receiver (:receiver receipt)
                 payer-id (contagion/resolve-ledger-id state payer)
                 receiver-id (contagion/resolve-ledger-id state receiver)
                 amt (:amount receipt)]
             (and (string? payer)
                  (contagion/receipt-sig-valid-or-exempt? state receipt payer)
                  (string? receiver)
                  (not= payer receiver)
                  (not= payer-id receiver-id)
                  (integer? amt)
                  (pos? (long amt))
                  (some? (get-in state [:ledger payer]))
                  (>= (murmur/spendable-balance state payer) (long amt))))

           :lock-intent
           (let [escrow-id (:escrow-id receipt)
                 payer (:payer receipt)
                 receiver (:receiver receipt)
                 payer-id (contagion/resolve-ledger-id state payer)
                 receiver-id (contagion/resolve-ledger-id state receiver)
                 amt (:amount receipt)
                 d-hash (or (:deliverable-hash receipt) (:puzzle-hash receipt))
                 created-ep (:created-epoch receipt)
                 expires-ep (:expires-epoch receipt)
                 already? (or (cell-shadow/get-escrow state escrow-id)
                              (contains? (or (:settled-escrow-ids state) #{}) escrow-id))
                 bounty-opts (contagion/lock-intent-bounty-opts state receipt)]
             (and (string? escrow-id)
                  (not (string/blank? escrow-id))
                  (not already?)
                  (:ok? bounty-opts)
                  (string? payer)
                  (contagion/receipt-sig-valid-or-exempt? state receipt payer)
                  (string? receiver)
                  (not= payer receiver)
                  (not= payer-id receiver-id)
                  (integer? amt)
                  (pos? (long amt))
                  (escrow/valid-deliverable-hash? d-hash)
                  (integer? created-ep)
                  (integer? expires-ep)
                  (> (long expires-ep) (long created-ep))
                  (<= (- (long expires-ep) (long created-ep)) 168)
                  (some? (get-in state [:ledger payer]))
                  (>= (murmur/spendable-balance state payer) (long amt))))

           :release-intent
           (let [escrow-id (:escrow-id receipt)
                 escrow (contagion/find-live-or-pending-escrow state escrow-id)
                 current-ep (long (or (:epoch state) 0))]
             (if-not (and escrow (= :locked (:status escrow)))
               false
               (let [{:keys [puzzle-auth? payer-auth? preimage-auth?]}
                     (murmur/eval-escrow-release-auth state escrow escrow-id receipt current-ep :gossip
                                                      (fn [pid _] (contagion/receipt-sig-valid-or-exempt? state receipt pid)))]
                 (boolean (or payer-auth? preimage-auth? puzzle-auth?)))))

           :refund-intent
           (let [escrow-id (:escrow-id receipt)
                 escrow (contagion/find-live-or-pending-escrow state escrow-id)
                 current-ep (long (or (:epoch state) 0))
                 sender (:sender receipt)]
             (if-not (and escrow (= :locked (:status escrow)))
               false
               (let [payer-id (contagion/resolve-ledger-id state (:payer escrow))
                     receiver-id (contagion/resolve-ledger-id state (:receiver escrow))
                     sender-id (contagion/resolve-ledger-id state sender)
                     sender-v1? (and (string? sender-id) (string/starts-with? sender-id "echp1"))
                     sender-auth-ok? (if (and sender-v1? (some? sender))
                                       (contagion/receipt-sig-valid-or-exempt? state receipt sender-id)
                                       true)
                     expires-ep (long (or (:expires-epoch escrow) 0))]
                 (boolean (or (and (integer? (:expires-epoch escrow))
                                   (or (> current-ep expires-ep) (and (zero? expires-ep) (>= current-ep 0)))
                                   (or (nil? sender) (and (contains? #{payer-id receiver-id} sender-id) sender-auth-ok?)))
                              (and (some? sender) (= sender-id receiver-id) sender-auth-ok?))))))

           :voucher
           (boolean (when-let [ack (contagion/try-delivery-ack (:ack receipt))] (rendezvous/verify-delivery-ack ack)))

           :bounty-create
           (let [bounty-id (:bounty-id receipt)
                 m-pub (or (:maintainer-pubkey receipt) (:payer receipt))
                 m-id (contagion/canonical-bounty-party-id state m-pub)
                 gross (long (or (:gross-amount receipt) (:amount receipt) 0))
                 take-bps (long (or (:take-bps receipt) 50))
                 builder-bps (long (or (:builder-bps receipt) 8450))]
             (and (string? bounty-id)
                  (not (string/blank? bounty-id))
                  (string? m-pub)
                  (some? m-id)
                  (pos? gross)
                  (>= take-bps 0)
                  (>= builder-bps 0)
                  (<= (+ take-bps builder-bps) 10000)
                  (contagion/receipt-sig-valid-or-exempt? state receipt m-id)
                  (some? (get-in state [:ledger m-id]))
                  (>= (murmur/spendable-balance state m-id) gross)))

           :bounty-settle
           (let [bounty-id (:bounty-id receipt)
                 m-pub (:maintainer-pubkey receipt)
                 builder (:builder-pubkey receipt)
                 auditor (:auditor-pubkey receipt)
                 claim (:claim receipt)
                 m-id (contagion/canonical-bounty-party-id state m-pub)
                 b-id (contagion/canonical-bounty-party-id state builder)
                 a-id (contagion/canonical-bounty-party-id state auditor)
                 b-escrow (when (string? bounty-id) (cell-shadow/get-bounty state bounty-id))
                 escrow-m-id (when b-escrow (contagion/canonical-bounty-party-id state (:maintainer-pubkey b-escrow)))
                 m-als (when m-id (contagion/bounty-role-aliases state m-pub (:maintainer-pubkey b-escrow) (get-in claim [:maintainer :pubkey])))
                 b-als (when b-id (contagion/bounty-role-aliases state builder (get-in claim [:builder :pubkey])))
                 a-als (when a-id (contagion/bounty-role-aliases state auditor (get-in claim [:auditor :pubkey])))]
             (and (string? bounty-id)
                  (not (string/blank? bounty-id))
                  (string? m-pub)
                  (string? builder)
                  (string? auditor)
                  (not (string/blank? builder))
                  (not (string/blank? auditor))
                  (some? m-id)
                  (some? b-id)
                  (some? a-id)
                  (principal/identity-aliases-disjoint? b-als a-als)
                  (principal/identity-aliases-disjoint? m-als b-als)
                  (principal/identity-aliases-disjoint? m-als a-als)
                  (or (nil? b-escrow)
                      (and (= :locked (:status b-escrow))
                           (some? escrow-m-id)
                           (= m-id escrow-m-id)))
                  (map? claim)
                  (contagion/receipt-sig-valid-or-exempt? state receipt m-id)))

           (:htlc-lock :htlc-claim :htlc-refund)
           (let [t (:type receipt)
                 actor (case t :htlc-lock (or (:payer receipt) (:sender receipt))
                             :htlc-claim (or (:caller receipt) (:sender receipt)) nil)]
             (boolean
              (and (or (= :htlc-refund t)
                       (and (string? actor) (contagion/receipt-sig-valid-or-exempt? state receipt actor)))
                   (or (not= :htlc-lock t) (not= :ECHO (or (:asset-id receipt) :ECHO))
                       (>= (murmur/spendable-balance state (contagion/resolve-ledger-id state actor))
                           (long (or (:amount receipt) 0))))
                   (:ok? (contagion/htlc-apply-tx state receipt cur-ep)))))

           :vault-create
           (boolean (:ok? (vault/create-vault (contagion/with-state-network-uri state) receipt)))

           :vault-spend
           (boolean (:ok? (vault/spend-vault (contagion/with-state-network-uri state) (assoc receipt :epoch (or (:epoch receipt) cur-ep)))))

           :vault-spend-dac-issue
           (boolean (:ok? (vault/issue-vault-spend-dac (contagion/with-state-network-uri state) (assoc receipt :issued-epoch (or (:issued-epoch receipt) cur-ep)))))

           :vault-spend-dac-spend
           (boolean (:ok? (vault/spend-via-vault-dac (contagion/with-state-network-uri state) (assoc receipt :epoch (or (:epoch receipt) cur-ep)))))

           :vault-spend-dac-revoke
           (boolean (:ok? (vault/revoke-vault-spend-dac (contagion/with-state-network-uri state) receipt)))

           :register-entity-descriptor
           (let [desc (:descriptor receipt)
                 c-ctx (contagion/block-circle-ctx state state)]
             (if (= :directory/encrypted-entity-envelope (:bitecho/type desc))
               (boolean (:ok? (circle/verify-encrypted-entity-envelope
                               desc (assoc c-ctx :prev-descriptor (when-let [bp (:blinded-path desc)] (get-in state [:entity-descriptors bp]))))))
               (boolean (:ok? (circle/verify-entity-descriptor
                               desc (assoc c-ctx :prev-descriptor (when-let [p (:path desc)] (get-in state [:entity-descriptors p]))))))))

           :dissolve-circle
           (boolean (:ok? (circle/dissolve-circle state receipt (select-keys (contagion/block-circle-ctx state state) [:advisory-twin-pubkeys :require-pqc-identity?]))))

           :initiate-recovery
           (let [desc (get-in state [:entity-descriptors (:path receipt)])]
             (boolean (and desc (:ok? (circle/initiate-recovery desc (assoc receipt :current-epoch cur-ep
                                                                            :require-pqc-identity? (:require-pqc-identity? (contagion/block-circle-ctx state state))))))))

           :cancel-recovery
           (let [desc (get-in state [:entity-descriptors (:path receipt)])
                 pending (get-in state [:pending-recoveries (:path receipt)])]
             (boolean (and desc pending
                           (:ok? (circle/cancel-recovery desc pending
                                                         (assoc (select-keys (contagion/block-circle-ctx state state) [:advisory-twin-pubkeys :require-pqc-identity?])
                                                                :owner-signatures (:owner-signatures receipt)))))))

           :register-advisory-twin
           (let [pk (circle/normalize-spki-pubkey (:pubkey receipt))]
             (boolean (and pk (contagion/receipt-sig-valid-or-exempt? state receipt pk))))

           :rotate-validator-set
           (let [c-ctx (contagion/block-circle-ctx state state)]
             (boolean (:ok? (principal/verify-validator-set-descriptor
                             (:descriptor receipt)
                             (assoc c-ctx
                                    :network-uri (or (:network-uri c-ctx) "devnet.bitecho.org")
                                    :root-owner-multisig (or (:root-owner-multisig state) (get-in state [:config :root-owner-multisig]))
                                    :lead-epochs (long (or (get-in state [:config :validator-activation-lead-epochs]) 6)))))))

           :cold-root-recovery
           (boolean (:ok? (circle/apply-cold-root-recovery
                           state (:bundle receipt)
                           (assoc (contagion/block-circle-ctx state state)
                                  :root-owner-multisig (or (:root-owner-multisig state) (get-in state [:config :root-owner-multisig]))))))

           :reconfigure-membership
           (murmur/verify-reconfigure-membership? state receipt)

           :principal-rotate
           (boolean (:ok? (murmur/apply-principal-rotation state (:record receipt))))

           :config-pointer-stage
           (boolean (:ok? (deploy/stage-config-pointer state (:pointer receipt) {:bft? true})))

           false))))

(defn handle-receive-receipt
  "Handles an inbound single-hop :receive-receipt gossip event from a peer validator.
   Verifies sender membership in :peers-map, deduplicates against :known-receipt-ids and :executed-receipt-ids,
   and validates cryptographic signatures and state preconditions before staging.
   Never re-emits :send-receipt (B-CARB-1, A-D15-4)."
  [state event]
  (let [sender (:sender event)
        sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))
        receipt (:receipt event)
        rid (when (map? receipt) (:receipt-id receipt))
        active-res (streamlet/resolve-active-validators state (or (:epoch state) 0))
        active-vals (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state))
        known-peers (set/union (set (keep streamlet/normalize-validator-hex (keys (:peers-map state))))
                               (set (keep streamlet/normalize-validator-hex active-vals)))
        norm-sender (streamlet/normalize-validator-hex sender-hex)
        gossip-burn? (and (map? receipt)
                          (= (:type receipt) :burn)
                          (string/starts-with? (str rid) "gossip-burn:"))
        sender-ok? (if gossip-burn?
                     (and (some? norm-sender)
                          (seq known-peers)
                          (contains? known-peers norm-sender))
                     (if (some? sender-hex)
                       (and (some? norm-sender)
                            (or (empty? known-peers)
                                (contains? known-peers norm-sender)))
                       true))
        already-known? (and (string? rid)
                            (or (contains? (or (:known-receipt-ids state) #{}) rid)
                                (contains? (or (:executed-receipt-ids state) #{}) rid)))
        max-cap (long (or (get-in state [:config :max-pending-receipts]) 4096))]
    (cond
      already-known?
      {:state state :commands []}

      (or (not sender-ok?)
          (not (map? receipt))
          (not (string? rid))
          (string/blank? rid)
          (>= (count (or (:pending-receipts state) [])) max-cap)
          (not (validate-gossiped-receipt? state receipt)))
      (contagion/diag-reject state :unverified-gossip-receipt-rejected {:sender sender-hex :receipt-id rid})

      :else
      (let [staged (contagion/stage-receipt state receipt)
            next-state (if (and (:ok? staged) (= :register-home-set (:type receipt)))
                         (let [cands (mapv (fn [c]
                                             (if (contains? c :node-id)
                                               (assoc c :node-id (rendezvous/normalize-home-node (:node-id c)))
                                               c))
                                           (:candidates receipt))
                               reg-res (rendezvous/register-home-set cands
                                                                     (:price receipt)
                                                                     (or (:price-max receipt) (:price receipt)))]
                           (assoc-in (:state staged) [:home-sets [(:callee receipt) (:epoch receipt)]] reg-res))
                         (:state staged))]
        {:state next-state :commands []}))))

(defn verify-checkpoint-qc?
  "Verifies a checkpoint payload fail-closed (INV-D15-4, B-CARB-2, BIP-047 Phase 2C):
   1. :latest-finalized-block hashes to :latest-finalized-block-hash and matches :finalized-epoch.
   2. :state-digest matches (deploy/compute-checkpoint-state-digest snapshot).
   3. If any QC attestation or notarization proof is hybrid (`:hybrid-ed25519-mldsa65`), enforces
      `defense/check-hybrid-bft-frame-budget` against SCTP max-message-size (`262,144 B` default).
   4. :checkpoint-qc contains >= quorum-threshold(|:validators|) valid Ed25519 (and optional ML-DSA-65
      hybrid + pinned anti-downgrade) signatures from distinct authoritative :validators over
      [\"bitecho-state-checkpoint-v1\" finalized-epoch latest-finalized-block-hash state-digest].
   5. If :notarization-proofs is non-empty, verifies >= quorum-threshold valid Streamlet vote
      signatures (Ed25519 + optional ML-DSA-65 hybrid + pinned anti-downgrade) over :latest-finalized-block-hash."
  ([state checkpoint]
   (verify-checkpoint-qc? state checkpoint nil))
  ([state checkpoint opts]
   (let [snapshot (or (:snapshot checkpoint) checkpoint)
         fin-epoch (long (or (:finalized-epoch checkpoint) (:finalized-epoch snapshot) -1))
         raw-block (or (:latest-finalized-block checkpoint) (:latest-finalized-block snapshot))
         block (when (map? raw-block) (streamlet/map->Block raw-block))
         b-hash (or (:latest-finalized-block-hash checkpoint) (:latest-finalized-block-hash snapshot))
         digest (or (:state-digest checkpoint) (:state-digest snapshot))
         active-res (streamlet/resolve-active-validators state (max 0 fin-epoch))
         auth-vals (set (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state)))
         q-thresh (streamlet/quorum-threshold (count auth-vals))
         raw-qc (or (when (seq (:qc-signatures checkpoint)) (:qc-signatures checkpoint))
                    (when (seq (:checkpoint-qc checkpoint)) (:checkpoint-qc checkpoint))
                    (when (seq (:qc-signatures snapshot)) (:qc-signatures snapshot))
                    (when (seq (:checkpoint-qc snapshot)) (:checkpoint-qc snapshot))
                    [])
         qc (if (map? raw-qc)
              (mapv (fn [[k v]] {:validator (if (keyword? k) (name k) (str k)) :signature v}) raw-qc)
              raw-qc)
         proofs (or (:notarization-proofs checkpoint) (:notarization-proofs snapshot) [])
         pin-opts (or opts
                      (when-let [tp (:trusted-mldsa65-pubkeys state)]
                        {:trusted-mldsa65-pubkeys tp}))
         hybrid-qc-count (count (filter #(= :hybrid-ed25519-mldsa65 (:sig-alg %)) qc))
         hybrid-proof-count (count (filter #(= :hybrid-ed25519-mldsa65 (:sig-alg %)) proofs))
         total-hybrid-count (+ hybrid-qc-count hybrid-proof-count)
         snap-ver (long (or (:snapshot-schema-version snapshot)
                            (:snapshot-schema-version checkpoint)
                            1))
         min-ver (long (or (get-in state [:config :min-snapshot-schema-version])
                           (:min-snapshot-schema-version state)
                           1))
         schema-ver-ok? (and (>= snap-ver min-ver)
                             (contains? #{1 2 3} snap-ver))
         budget-ok? (if (pos? total-hybrid-count)
                      (boolean
                       (:ok? (defense/check-hybrid-bft-frame-budget
                              (:defense-policy state)
                              {:quorum-sigs total-hybrid-count
                               :include-pubkeys? true
                               :transport-class :authenticated
                               :max-message-size (or (:hybrid-bft-max-message-size state)
                                                     pqc/default-sctp-max-message-size)})))
                      true)]
     (boolean
      (and schema-ver-ok?
           budget-ok?
           (pos? fin-epoch)
           (some? block)
           (string? b-hash)
           (not (string/blank? b-hash))
           (= fin-epoch (long (or (:epoch block) -2)))
           (= b-hash (streamlet/hash-block block))
           (string? digest)
           (= digest (deploy/compute-checkpoint-state-digest snapshot))
           (pos? (count auth-vals))
           (let [msg-bytes (contagion/checkpoint-signing-bytes fin-epoch b-hash digest)
                 strict-pqc-qc? (boolean (or (:require-pqc-validator-qc? state)
                                             (get-in state [:config :require-pqc-validator-qc?])
                                             (:require-pqc-validator-qc? pin-opts)))
                 norm-vks (contagion/normalize-validator-keys
                           (merge (or (get-in state [:config :validator-keys]) {})
                                  (or (:validator-keys state) {})))
                 hex-peer-pub (fn [vh]
                                (or (get-in state [:peers-map vh])
                                    (when (and (string? vh) (or (= 64 (count vh)) (= 88 (count vh)))
                                               (re-matches #"^[0-9a-fA-F]+$" vh))
                                      (fressian/hex->bytes vh))))
                 as-bytes (fn [x] (cond (fressian/bytes? x) x (string? x) (fressian/hex->bytes x) :else (fressian/to-byte-array x)))
                 valid-signers
                 (reduce
                  (fn [acc att]
                    (let [v-hex (:validator att)
                          sig (:signature att)
                          kdesc (let [low (when (string? v-hex) (string/lower-case (string/trim v-hex)))
                                      spki-prefix principal/ed25519-spki-prefix-hex
                                      alt (cond
                                            (and (string? low) (= 88 (count low)) (string/starts-with? low spki-prefix)) (subs low 24)
                                            (and (string? low) (= 64 (count low))) (str spki-prefix low))]
                                  (or (get norm-vks v-hex) (when low (get norm-vks low)) (when alt (get norm-vks alt))))
                          pub-raw (hex-peer-pub v-hex)]
                      (if (and (string? v-hex) (contains? auth-vals v-hex) (not (contains? acc v-hex))
                               (if strict-pqc-qc? (and kdesc (:principal-proof att)) (or (and kdesc (:principal-proof att)) (and pub-raw sig)))
                               (try
                                 (if (and kdesc (:principal-proof att))
                                   (streamlet/verify-validator-principal-proof v-hex kdesc msg-bytes (:principal-proof att) pin-opts)
                                   (and (not strict-pqc-qc?)
                                        (let [pub-bytes (if (fressian/bytes? pub-raw) pub-raw (fressian/hex->bytes (str pub-raw)))]
                                          (and (crypto/verify pub-bytes msg-bytes (as-bytes sig))
                                               (streamlet/verify-hybrid-signature-fields att pub-bytes msg-bytes pin-opts)))))
                                 (catch #?(:clj Exception :cljs :default) _ false)))
                        (conj acc v-hex) acc)))
                  #{} qc)]
             (and (>= (count valid-signers) q-thresh)
                  (or (empty? proofs)
                      (let [valid-voters
                            (reduce
                             (fn [acc p]
                               (let [v-hex (:voter p)
                                     sig (or (:voter-signature p) (:signature p))
                                     val-kdesc (when (and (string? v-hex) (string/starts-with? (string/lower-case (string/trim v-hex)) "echp1"))
                                                 (streamlet/resolve-validator-key (assoc state :validator-keys norm-vks) v-hex))
                                     pub-raw (or val-kdesc (hex-peer-pub v-hex))]
                                 (if (and (string? v-hex) (contains? auth-vals v-hex) (not (contains? acc v-hex)) pub-raw sig
                                          (try
                                            (let [pub-or-desc (if (map? pub-raw) pub-raw (if (fressian/bytes? pub-raw) pub-raw (fressian/hex->bytes (str pub-raw))))
                                                  vote-map (cond-> (assoc p :block-hash (or (:block-hash p) b-hash))
                                                             (nil? (:voter-signature p))
                                                             (assoc :voter-signature (if (fressian/bytes? sig) (basalt/bytes->hex sig) (str sig))))
                                                  eff-opts (cond-> (or pin-opts {})
                                                             (seq norm-vks) (assoc :validator-keys norm-vks)
                                                             strict-pqc-qc? (assoc :require-pqc-validator-qc? true))]
                                              (streamlet/verify-vote-signature vote-map pub-or-desc eff-opts))
                                            (catch #?(:clj Exception :cljs :default) _ false)))
                                   (conj acc v-hex) acc)))
                             #{} proofs)]
                        (>= (count valid-voters) q-thresh))))))))))

(defn handle-request-checkpoint
  "Handles a :request-checkpoint or :receive-request-checkpoint event.
   If :sender is present (incoming request from a peer), builds a checkpoint snapshot and emits :send-checkpoint to :sender.
   If local command (no :sender), emits :send-request-checkpoint to :target or all validators."
  [state event]
  (if-let [requester (:sender event)]
    (let [snap (murmur/build-checkpoint-snapshot state)]
      (if (and (pos? (long (:finalized-epoch snap 0)))
               (some? (:latest-finalized-block-hash snap)))
        {:state state
         :commands [{:type :send-checkpoint
                     :target requester
                     :checkpoint snap}]}
        {:state state :commands []}))
    (let [targets (if-let [t (:target event)]
                    [t]
                    (let [active-res (streamlet/resolve-active-validators state (or (:epoch state) 0))
                          vals-vec (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state))]
                      (vec (sort (remove #(streamlet/same-validator-key? % (:node-pubkey state)) vals-vec)))))]
      {:state state
       :commands (if (seq targets)
                   [{:type :send-request-checkpoint
                     :targets targets}]
                   [])})))

(defn handle-receive-checkpoint
  "Handles an incoming :receive-checkpoint event (INV-D15-4, B-CARB-2).
   Verifies the checkpoint quorum certificate and state digest fail-closed,
   and when finalized-epoch > :last-executed-finalized-epoch, installs the snapshot
   and roots the Streamlet block tree at :latest-finalized-block-hash."
  [state event]
  (let [checkpoint (or (:checkpoint event) event)
        snapshot (or (:snapshot checkpoint) checkpoint)
        fin-epoch (long (or (:finalized-epoch checkpoint) (:finalized-epoch snapshot) -1))
        last-exec (long (or (:last-executed-finalized-epoch state) 0))]
    (if-not (and (> fin-epoch last-exec)
                 (verify-checkpoint-qc? state checkpoint))
      (contagion/diag-reject state :invalid-checkpoint-rejected {:finalized-epoch fin-epoch :last-executed-finalized-epoch last-exec})
      (let [b-hash (or (:latest-finalized-block-hash checkpoint) (:latest-finalized-block-hash snapshot))
            raw-block (or (:latest-finalized-block checkpoint) (:latest-finalized-block snapshot))
            block-rec (streamlet/map->Block raw-block)
            depth (long (or (:depth checkpoint) (:depth snapshot) fin-epoch 1))
            restored-ledger (into {}
                                  (map (fn [[k v]]
                                         [(str k) (if (record? v) v (account/map->AccountState v))])
                                       (or (:ledger snapshot) {})))
            new-vals (vec (sort (distinct (keep streamlet/normalize-validator-hex
                                                (or (:validators snapshot)
                                                    (let [ar (streamlet/resolve-active-validators state (max 0 fin-epoch))]
                                                      (if (:ok? ar) (:validators ar) (streamlet/extract-validator-hexes state))))))))
            new-mesh (deploy/canonical-membership-mesh (or (:mesh-nodes snapshot) new-vals))
            next-peers-map (contagion/derive-active-peers-map (:peers-map state) nil (set/union (set new-vals) (set (keys new-mesh))))
            next-last-pruned (max (long (or (:last-pruned-mint-epoch state) -1))
                                  (long (or (:last-pruned-mint-epoch snapshot) -1)))
            snap-ver (long (or (:snapshot-schema-version snapshot) 1))]
        {:state (cond-> (-> state
                            (cond-> (< snap-ver 3) (merge (contagion/extract-v1-checkpoint-fields snapshot)))
                            (contagion/apply-membership-maps new-vals new-mesh next-peers-map)
                            (assoc :ledger restored-ledger
                                   :last-pruned-mint-epoch next-last-pruned
                                   :blocks {b-hash block-rec}
                                   :block-depths {b-hash depth}
                                   :notarized-blocks #{b-hash}
                                   :finalized-blocks #{b-hash}
                                   :executed-finalized-blocks #{b-hash}
                                   :executed-finalized-blocks-order [b-hash]
                                   :head-hash b-hash
                                   :latest-finalized-block-hash b-hash
                                   :last-executed-finalized-epoch fin-epoch
                                   :epoch (max (long (or (:epoch state) 0)) fin-epoch)
                                   :pending-receipts []
                                   :mempool [])
                            (fx/record-diag :checkpoints-applied))
                  (= 2 snap-ver)
                  (-> (dissoc :fee-scale-bps :treasury)
                      (merge (contagion/extract-v2-checkpoint-fields snapshot))
                      (assoc-in [:durable :bridge/htlc] (or (get-in snapshot [:durable :bridge/htlc]) {})))
                  (= 3 snap-ver)
                  (-> (dissoc :escrows :bounty-escrows :vaults :fee-scale-bps :treasury)
                      (merge (dissoc (contagion/extract-v3-checkpoint-fields snapshot) :durable))
                      (assoc :snapshot-schema-version 3)
                      (assoc-in [:durable :bridge/htlc] (dissoc (or (get-in snapshot [:durable :bridge/htlc]) {}) :htlcs))))
         :commands []}))))

(defn reconcile-quorum-ledger-sync
  "Pure fail-closed quorum ledger reconciler.
   Verifies peer `:peer-ledger-sync-response` maps against `(:validators state)` and `expected-nonce`,
   rejects stale-epoch rollbacks (`peer-fin-epoch < min-accepted-fin`, bounded by
   `max-ledger-sync-lag-epochs`), and requires `>= ceil(2N/3)` distinct committee validators
   agreeing on the exact same `canonical-ledger-hash` (within `max-epoch-skew = 15`).
   Returns `[new-state effects]` with counted `:diagnose` effects."
  [state responses expected-nonce]
  (let [active-vals (vec (or (:validators state) []))
        q-size (contagion/ledger-quorum-threshold (count active-vals))
        local-fin (long (or (:last-executed-finalized-epoch state) 0))
        req-fin (get-in state [:ledger-sync :request-finalized-epoch])
        min-accepted-fin (if (integer? req-fin)
                           (min local-fin (long req-fin))
                           local-fin)
        deduped (vals (into {}
                            (keep (fn [r]
                                    (when (and (map? r) (string? (:validator-pubkey r)))
                                      [(string/lower-case (string/trim (:validator-pubkey r))) r])))
                            (or responses [])))
        verifications (mapv #(murmur/verify-ledger-sync-response % active-vals expected-nonce) deduped)
        error-counts (frequencies (keep :error (remove :ok? verifications)))
        valid-resps (->> verifications
                         (filter :ok?)
                         (map :response)
                         (filter #(>= (long (or (:finalized-epoch %) 0)) min-accepted-fin))
                         vec)
        rejected-cnt (- (count deduped) (count valid-resps))
        norm-pk #(string/lower-case (string/trim (str %)))]
    (if (< (count valid-resps) q-size)
      [state [(contagion/diag-cmd :ledger-quorum-sync-unmet
                                  {:valid-count (count valid-resps) :rejected-count rejected-cnt
                                   :error-counts error-counts :quorum-size q-size})]]
      (let [by-hash (group-by :ledger-hash valid-resps)
            [top-hash agreeing] (apply max-key (fn [[_ rs]] (count rs)) by-hash)
            local-hash (contagion/canonical-ledger-hash (:ledger state) active-vals)
            epochs (vec (sort (map #(long (or (:finalized-epoch %) 0)) agreeing)))
            skew (- (peek epochs) (first epochs))]
        (cond
          (< (count agreeing) q-size)
          [state [(contagion/diag-cmd :ledger-quorum-sync-disagreement {:agreeing-count (count agreeing) :quorum-size q-size})]]

          (= local-hash top-hash)
          [(-> state (assoc :needs-ledger-reconcile? false) (assoc-in [:ledger-sync :phase] :idle))
           [(contagion/diag-cmd :ledger-quorum-already-synced {:ledger-hash local-hash :quorum-count (count agreeing)})]]

          (> skew 15)
          [state [(contagion/diag-cmd :ledger-quorum-sync-epoch-skew {:skew skew :quorum-size q-size})]]

          :else
          (let [median-epoch (nth epochs (quot (dec (count epochs)) 2))
                lag (- local-fin median-epoch)
                local-ahead-burns? (boolean
                                    (some (fn [[ep amt]]
                                            (and (integer? ep)
                                                 (> (long ep) median-epoch)
                                                 (pos? (long (or amt 0)))))
                                          (or (:epoch-burns state) {})))]
            (cond
              (> lag contagion/max-ledger-sync-lag-epochs)
              [(assoc-in state [:ledger-sync :phase] :idle)
               [(contagion/diag-cmd :ledger-quorum-sync-stale-lag
                                    {:local-fin local-fin :median-epoch median-epoch :lag lag :max-lag contagion/max-ledger-sync-lag-epochs})]]

              local-ahead-burns?
              [(assoc-in state [:ledger-sync :phase] :idle)
               [(contagion/diag-cmd :ledger-quorum-sync-ahead-burns
                                    {:local-fin local-fin :median-epoch median-epoch :lag lag})]]

              :else
              (let [best (first (filter #(= (long (or (:finalized-epoch %) 0)) median-epoch) agreeing))
                    val-set (into #{} (map norm-pk) active-vals)
                    preserved-val-accts (into {} (filter (fn [[pk _]] (contains? val-set (norm-pk pk)))) (or (:ledger state) {}))
                    rebuilt-user-ledger (into {}
                                              (keep (fn [[pk entry]]
                                                      (when-not (contains? val-set (norm-pk pk))
                                                        [pk (account/map->AccountState
                                                             {:balance (long (or (:balance entry) 0))
                                                              :seq (long (or (:seq entry) 0))
                                                              :deps (vec (or (:deps entry) []))})])))
                                              (:ledger best))
                    rebuilt-ledger (merge preserved-val-accts rebuilt-user-ledger)
                    dropped-local-cnt (count (remove #(contains? rebuilt-ledger %) (keys (or (:ledger state) {}))))
                    merged-burns (merge (or (:epoch-burns state) {}) (or (:epoch-burns best) {}))
                    new-fin (max local-fin median-epoch)
                    new-state (-> state
                                  (assoc :ledger rebuilt-ledger
                                         :epoch-burns merged-burns
                                         :last-executed-finalized-epoch new-fin
                                         :needs-ledger-reconcile? false)
                                  (assoc-in [:ledger-sync :phase] :idle)
                                  (fx/record-diag :ledger-quorum-reconciled))]
                [new-state [(contagion/diag-cmd :ledger-quorum-reconciled
                                                {:before-hash local-hash :after-hash top-hash :quorum-count (count agreeing)
                                                 :dropped-local-accounts dropped-local-cnt :finalized-epoch new-fin})]]))))))))

(defn- handle-receive-ledger-sync-response
  [state event]
  (let [ls (:ledger-sync state)
        resp (:response event)
        vpk (when (map? resp) (:validator-pubkey resp))]
    (if (and (= :syncing (:phase ls)) (string? vpk) (= (str (:nonce resp)) (str (:nonce ls))))
      (let [next-resps (assoc (or (:responses ls) {}) vpk resp)
            st1 (assoc-in state [:ledger-sync :responses] next-resps)
            [st2 effs] (reconcile-quorum-ledger-sync st1 (vals next-resps) (:nonce ls))]
        {:state st2 :commands effs})
      (contagion/diag-reject state :stale-ledger-sync-response))))

(defn- handle-htlc-event
  "L-C1B-2: Thin pure consensus admission & execution reducer for `:htlc-lock`, `:htlc-claim`, `:htlc-refund`."
  [state event]
  (let [ev-type (:type event)
        cur-ep (long (if (and (contagion/consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                       (:epoch state) (or (:epoch event) (:epoch state) 0)))
        sender-hex (contagion/htlc-hex (:sender event))
        actor-hex (case ev-type
                    :htlc-lock (contagion/htlc-hex (or (:payer event) (:sender event)))
                    :htlc-claim (contagion/htlc-hex (or (:caller event) (:sender event)))
                    nil)
        rcpt (cond-> (select-keys event [:type :receipt-id :htlc-id :payer :receiver :asset-id :amount
                                         :hashlock :timelock-epoch :pair-role :caller :preimage :epoch
                                         :signature :principal-proof])
               (= :htlc-lock ev-type) (assoc :payer actor-hex)
               (= :htlc-claim ev-type) (assoc :caller actor-hex))
        reject #(do {:state state
                     :commands [{:fx/type :fx/diagnose :reason :htlc-tx-rejected :verb ev-type :error %}]})]
    (cond
      (and (not= :htlc-refund ev-type) (not (contagion/htlc-actor-authorized? state event actor-hex sender-hex)))
      (reject :htlc-unauthorized)

      (and (= :htlc-lock ev-type) (contagion/consensus-mode? state) (= :ECHO (or (:asset-id rcpt) :ECHO))
           (< (murmur/spendable-balance state (contagion/resolve-ledger-id state actor-hex)) (long (or (:amount rcpt) 0))))
      (reject :htlc-insufficient-balance)

      :else
      (let [res (contagion/htlc-apply-tx state rcpt cur-ep)]
        (if-not (:ok? res)
          (if (:diag-code res)
            (contagion/diag-reject state (:diag-code res) {:verb ev-type :error (:error res)})
            (reject (:error res)))
          (if (contagion/consensus-mode? state)
            (let [rid (or (:receipt-id rcpt) (str (name ev-type) ":" (:htlc-id rcpt)))
                  staged (contagion/stage-receipt state (assoc rcpt :receipt-id rid :type ev-type))]
              (if (:ok? staged)
                {:state (:state staged) :commands (contagion/receipt-gossip-commands state staged)}
                (reject :htlc-stage-failed)))
            {:state (:state res) :commands []}))))))

(defn- handle-bounty-event
  [state event verb rid-pfx diag-k apply-fn]
  (let [rcpt (cond-> (dissoc event :sender :sender-pubkey-bytes :rng :protocol-version :dac
                             :envelope-version "envelope-version" "envelope_version")
               (nil? (:receipt-id event)) (assoc :receipt-id (str rid-pfx (:bounty-id event))))
        m-pub (or (:maintainer-pubkey rcpt) (when (= :bounty-create verb) (:payer rcpt)))
        m-id (contagion/canonical-bounty-party-id state m-pub)
        pproof (or (:principal-proof rcpt) (get rcpt "principal_proof"))]
    (cond
      (and (map? pproof) (not (contagion/receipt-sig-valid-or-exempt? state rcpt (or m-id m-pub))))
      (contagion/reject-non-proof-pqc state verb :sender m-pub)

      (not (validate-gossiped-receipt? state rcpt))
      (contagion/diag-reject state diag-k {:bounty-id (:bounty-id rcpt)})

      (contagion/consensus-mode? state)
      (contagion/stage-and-gossip state rcpt)

      :else
      (let [br (apply-fn state rcpt (:epoch state 0))]
        (if (:ok? br)
          {:state (:state br) :commands []}
          {:state (fx/record-diag state diag-k) :commands []})))))

(defn handle-event
  "Pure root reducer. Takes the current state and an event,
   returns a map with :state (new state) and :commands (side-effects to perform)."
  [state event]
  (murmur/attach-cell-shadow-mirror
   state
   event
   (let [event-subnet (or (:subnet-id event) (get event "subnet-id"))
         state-subnet (or (:subnet-id state) "global")
         net-uri (contagion/state-network-uri state)]
     (cond
       (and (some? event-subnet)
            (not (contains? #{:bounty-create :bounty-settle :lock-rollup-escrow :rollup-subnet-charges :refund-rollup-escrow} (:type event)))
            (not= (str event-subnet) "*")
            (not= (str state-subnet) "*")
            (not (config/equivalent-subnet-id? event-subnet state-subnet net-uri)))
       (contagion/diag-reject state :subnet-mismatch-dropped {:event-subnet event-subnet :state-subnet state-subnet})

       (contagion/foreign-network-replay? state event)
       (contagion/diag-reject state :network-replay-rejected {:expected-network-uri net-uri
                                                              :actual-network-uri (or (:network-uri event) (get event "network-uri"))})

       (and (integer? (:network-generation event))
            (< (long (:network-generation event)) (long (or (:network-generation state) 1))))
       (let [g-res (deploy/validate-envelope-network-generation state event)]
         {:state (:state g-res)
          :commands (:effects g-res)})

       :else
       (case (:type event)
         :principal-rotate (let [rec (:record event)
                                 r (murmur/apply-principal-rotation state rec (or (:dsa-provider event) (pqc/default-mldsa65-provider)))]
                             (if-not (:ok? r)
                               {:state (:state r) :commands [(:diagnose r)]}
                               (if (contagion/consensus-mode? state)
                                 (contagion/stage-and-gossip state {:type :principal-rotate
                                                                    :receipt-id (or (:receipt-id event) (str "principal-rotate:" (:prev-principal-id rec) ":" (:new-principal-id rec)))
                                                                    :record rec})
                                 {:state (:state r) :commands []})))
         :stage-config-pointer (let [r (deploy/stage-config-pointer state (:pointer event) {:bft? (contagion/consensus-mode? state)})]
                                 (if-not (:ok? r)
                                   {:state (:state r) :commands (:effects r)}
                                   (if (contagion/consensus-mode? state)
                                     (if (:idempotent? r)
                                       {:state state :commands []}
                                       (let [p (:pointer r)]
                                         (contagion/stage-and-gossip state {:type :config-pointer-stage
                                                                            :receipt-id (or (:receipt-id event) (str "config-pointer-stage:" (:config-hash p) ":" (:seq p)))
                                                                            :pointer (dissoc p :staged-by-bft?)})))
                                     {:state (:state r) :commands (:effects r)})))
         :genesis-reset (let [r (deploy/execute-balance-preserving-genesis-reset state (:reset-pointer event) (:preserved-accounts-blob event))]
                          {:state (:state r) :commands (:effects r)})
         :contagion-broadcast (handle-contagion-broadcast state event)
         :tick (handle-tick state event)
         :broadcast (handle-broadcast state event)
         :signaling-burn (handle-signaling-burn state event)
         :settle-intent (handle-settle-intent state event)
         :lock-intent (handle-lock-intent state event)
         :release-intent (handle-release-intent state event)
         :refund-intent (murmur/handle-refund-intent state event)
         (:htlc-lock :htlc-claim :htlc-refund) (handle-htlc-event state event)
         :bounty-create (handle-bounty-event state event :bounty-create "bounty-rcpt-" :invalid-bounty-create murmur/apply-bounty-create-state)
         :bounty-settle (handle-bounty-event state event :bounty-settle "bounty-settle-rcpt-" :invalid-bounty-settle #(murmur/apply-bounty-settle-state %1 %2 %3 false))
         :vault-create (let [cur-ep (long (or (:epoch state) 0))
                             signed-ep (long (or (:created-epoch event) cur-ep))]
                         (if (> (abs (- cur-ep signed-ep)) 5)
                           (contagion/diag-reject state :vault-create-epoch-skew-rejected {:cur-ep cur-ep :signed-ep signed-ep})
                           (let [rcpt (assoc (select-keys event [:type :receipt-id :vault-id :entity-uri :custody-bucket
                                                                 :puzzle-hash :balance :created-epoch :payer :signature
                                                                 :funding-source :root-signatures :signatures :owner-signatures
                                                                 :principal-proof :nonce]) :created-epoch signed-ep)]
                             (murmur/handle-vault-checked-op state rcpt :vault-create
                                                             (or (:receipt-id rcpt) (str "vault-create:" (:vault-id rcpt) ":" signed-ep))
                                                             (vault/create-vault (contagion/with-state-network-uri state) rcpt)))))
         :vault-spend-dac-issue (let [cur-ep (long (or (:epoch state) 0))
                                      signed-ep (long (or (:issued-epoch event) cur-ep))]
                                  (if (> (abs (- cur-ep signed-ep)) 5)
                                    (contagion/diag-reject state :vault-dac-epoch-skew-rejected {:cur-ep cur-ep :signed-ep signed-ep})
                                    (let [rcpt (assoc (select-keys event [:type :receipt-id :dac-id :vault-id :holder-pubkey
                                                                          :max-per-epoch-bps :issued-epoch :expires-epoch
                                                                          :signer-pubkey :issuer-pubkey :revoker-pubkey
                                                                          :signature :signatures :owner-signatures :root-signatures
                                                                          :principal-proof :nonce]) :issued-epoch signed-ep)]
                                      (murmur/handle-vault-checked-op state rcpt :vault-spend-dac-issue
                                                                      (or (:receipt-id rcpt) (str "vdac-issue:" (:vault-id rcpt) ":" (:dac-id rcpt)))
                                                                      (vault/issue-vault-spend-dac (contagion/with-state-network-uri state) rcpt)))))
         :vault-spend-dac-spend (let [cur-ep (long (or (:epoch state) 0))
                                      signed-ep (long (or (:epoch event) cur-ep))
                                      dac (get-in state [:vault-spend-dacs (:dac-id event)])
                                      expired-now? (and dac (>= cur-ep (long (or (:expires-epoch dac) 0))))]
                                  (if (or (> (abs (- cur-ep signed-ep)) 5) expired-now?)
                                    (contagion/diag-reject state (if expired-now? :vault-dac-expired-at-admission :vault-dac-epoch-skew-rejected)
                                                           {:cur-ep cur-ep :signed-ep signed-ep})
                                    (let [rcpt (assoc (select-keys event [:type :receipt-id :dac-id :vault-id :receiver
                                                                          :amount :epoch :signature :holder-signature
                                                                          :principal-proof :nonce]) :epoch signed-ep)]
                                      (murmur/handle-vault-checked-op state rcpt :vault-spend-dac-spend
                                                                      (or (:receipt-id rcpt) (str "vdac-spend:" (:vault-id rcpt) ":" (:dac-id rcpt) ":" (:epoch rcpt) ":" (:amount rcpt)))
                                                                      (vault/spend-via-vault-dac (contagion/with-state-network-uri state) rcpt)))))
         :vault-spend-dac-revoke (let [rcpt (select-keys event [:type :receipt-id :dac-id :vault-id
                                                                :signer-pubkey :issuer-pubkey :revoker-pubkey
                                                                :signature :signatures :owner-signatures :root-signatures
                                                                :principal-proof :nonce])]
                                   (murmur/handle-vault-checked-op state rcpt :vault-spend-dac-revoke
                                                                   (or (:receipt-id rcpt) (str "vdac-revoke:" (:vault-id rcpt) ":" (:dac-id rcpt)))
                                                                   (vault/revoke-vault-spend-dac (contagion/with-state-network-uri state) rcpt)))
         :reconfigure-membership (handle-reconfigure-membership state event)
         :receive-receipt (handle-receive-receipt state event)
         :request-checkpoint (handle-request-checkpoint state event)
         :receive-request-checkpoint (handle-request-checkpoint state event)
         :receive-checkpoint (handle-receive-checkpoint state event)
         :epoch-mint (contagion/handle-epoch-mint state event)
         :apply-epoch-mint (contagion/handle-epoch-mint state event)
         :submit-transcript (murmur/handle-submit-transcript state event)
         :register-home-set (murmur/handle-register-home-set state event)
         :receive-offer-header (handle-receive-offer-header state event)
         :receive-push-view (contagion/handle-receive-push-view state event)
         :receive-summary (contagion/handle-receive-summary state event)
         :receive-subscribe (contagion/handle-receive-subscribe state event)
         :receive-pull-request (contagion/handle-receive-pull-request state event)
         :receive-gossip (handle-receive-gossip state event)
         :receive-sieve-echo (murmur/handle-receive-sieve-echo state event)
         :receive-contagion-ready (handle-receive-contagion-ready state event)
         :receive-propose (let [res (streamlet/handle-streamlet-event state event)
                                st' (execute-finalized-blocks (:state res))]
                            (contagion/maybe-emit-ledger-sync-request st' (:commands res)))
         :receive-vote (let [res (streamlet/handle-streamlet-event state event)
                             st' (execute-finalized-blocks (:state res))]
                         (contagion/maybe-emit-ledger-sync-request st' (:commands res)))
         :receive-ledger-sync-request (murmur/handle-receive-ledger-sync-request state event)
         :receive-ledger-sync-response (handle-receive-ledger-sync-response state event)
         :on-deliver (handle-on-deliver state event)
         :submit-vouchers (handle-submit-vouchers state event)
         :receive-transcript-sig (handle-receive-transcript-sig state event)
         :lock-rollup-escrow (murmur/apply-lock-rollup-escrow state event)
         :rollup-subnet-charges (murmur/apply-rollup-subnet-charges state event)
         :refund-rollup-escrow (contagion/apply-refund-rollup-escrow state event)
         :transition-physics-receipt-policy (contagion/apply-transition-physics-receipt-policy state event)
         {:state state :commands []})))))

;; =============================================================================
;; Kernel `:chain/*` Verb Registration (Inverted from `bitecho.kernel` in BIP-060 Wave 1B)
;; =============================================================================

(def mount-chain
  "Slice P1-A / Gap3 C2: Mounts `handle-event` at `[:durable :chain]` via
   `bitecho.fx/mount`, lifting valid chain commands to canonical `:fx/*` effects."
  (fx/mount [:durable :chain]
            (fn [chain-st event]
              (let [{:keys [state commands]} (handle-event chain-st (:sm-event event))]
                [state (fx/normalize-effects (mapv contagion/chain-command->fx commands))]))
            {:init-fn (fn [] (init-state [] ""))}))

(defn- apply-chain-event
  ([state event sm-event]
   (apply-chain-event state event sm-event contagion/trusted-chain-ingress))
  ([state event sm-event allowed-ingress]
   (if-not (contains? allowed-ingress (:ingress event))
     [state [{:fx/type :fx/diagnose
              :code :chain-untrusted-ingress
              :op (:op event)
              :ingress (:ingress event)}]]
     (mount-chain state {:sm-event sm-event}))))

(defmethod kernel/apply-verb :chain/event
  [state event]
  (apply-chain-event state event (:event event)))

(defmethod kernel/apply-verb :chain/tick
  [state event]
  (apply-chain-event
   state
   event
   (cond-> (assoc (or (:event event) {}) :type :tick)
     (and (some? (:rng event)) (nil? (:rng (:event event))))
     (assoc :rng (:rng event)))
   contagion/trusted-consensus-chain-ingress))

(defmethod kernel/apply-verb :chain/propose
  [state event]
  (apply-chain-event
   state
   event
   (cond-> (assoc (or (:event event) {}) :type :receive-propose)
     (some? (:block event)) (assoc :block (:block event))
     (some? (:sender event)) (assoc :sender (:sender event)))
   contagion/trusted-consensus-chain-ingress))

(defmethod kernel/apply-verb :chain/vote
  [state event]
  (apply-chain-event
   state
   event
   (cond-> (assoc (or (:event event) {}) :type :receive-vote)
     (some? (:vote event)) (assoc :vote (:vote event))
     (some? (:sender event)) (assoc :sender (:sender event)))
   contagion/trusted-consensus-chain-ingress))

(defmethod kernel/apply-verb :chain/tx
  [state event]
  (let [ev (or (:event event) {})]
    (apply-chain-event
     state
     event
     (if (:type ev) ev (assoc ev :type :receive-receipt)))))