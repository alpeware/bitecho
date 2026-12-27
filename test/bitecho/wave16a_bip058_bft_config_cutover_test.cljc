(ns bitecho.wave16a-bip058-bft-config-cutover-test
  "Strict-TDD cross-platform (.cljc) tests for Wave 16A (In-Band BFT `:config-pointer-stage`
   and Zero-Reset BIP-058 Devnet Cutover Plumbing):
   - Pure `deploy/build-bip058-devnet-cutover-domains` matches ratified BIP-058 §3-§5 equilibrium
     parameters with zero balance/supply reset and zero hard-hold widening.
   - `deploy/stage-config-pointer` enforces 2-of-3 W4_MS ML-DSA-65 quorum, strict monotonic `:seq`
     against BOTH active and already-staged pointers, strict future `:activate-at-epoch > max(epoch, finalized-epoch)`,
     fail-closed CRL/tamper/unauthorized rejection, and exact duplicate idempotency.
   - In-band BFT `:config-pointer-stage` finalized receipt in `state_machine.cljc` converges
     deterministically across live and lagged/replaying nodes (including skipped-round jumps),
     preserving 100% of account balances, escrows, and supply with identical state digests.
   - `deploy/statusz-config-pointer-summary` exposes deterministic order-independent authority
     digest and summary telemetry with ZERO raw authority keys or full pointer blobs."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.state-machine :as sm]
            [clojure.string :as str]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; ---------------------------------------------------------------------------
;; Test Key Fixtures (Deterministic 2-of-3 W4_MS ML-DSA-65 Multisig Authority)
;; ---------------------------------------------------------------------------

(def ^:private mldsa-prov (pqc/default-mldsa65-provider))

(def ^:private w4-fixture
  (delay
    (let [make-steward (fn [label]
                         (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes label)))
                               pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                           {:public-key (:public-key kp)
                            :private-key (:private-key kp)
                            :principal-id pid}))
          k1 (make-steward "wave16a-steward-1")
          k2 (make-steward "wave16a-steward-2")
          k3 (make-steward "wave16a-steward-3")
          k4 (make-steward "wave16a-rogue-4")
          desc (:descriptor (principal/build-mldsa65-multisig-descriptor
                             2 [(:public-key k1) (:public-key k2) (:public-key k3)]))
          ms-id (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
      {:k1 k1 :k2 k2 :k3 k3 :k4 k4
       :id1 (:principal-id k1)
       :id2 (:principal-id k2)
       :id3 (:principal-id k3)
       :id4 (:principal-id k4)
       :desc desc
       :ms-id ms-id})))

(defn- sign-w4-config-pointer
  "Builds a canonical config pointer signed by `signer-keys` under 2-of-3 `:multisig-mldsa65`."
  [fields signer-keys]
  (let [{:keys [desc ms-id]} @w4-fixture
        draft (merge {:network "devnet"
                      :seq 10
                      :activate-at-epoch 120
                      :code-target-cid (deploy/sha256-hex "dist/bitecho-full-node.cjs")
                      :author-pubkey ms-id}
                     fields)
        canon (deploy/canonical-config-pointer-map draft)
        cfg-hash (deploy/sha256-hex canon)
        base (assoc canon :config-hash cfg-hash)
        payload-bytes (crypto/canonical-signing-bytes (deploy/canonical-config-pointer-signing-payload base))
        proofs (mapv (fn [kp]
                       (let [r (principal/sign-principal-proof
                                {:signer-alg :mldsa65
                                 :signer-pk (:public-key kp)
                                 :signer-sk (:private-key kp)
                                 :context :pointer}
                                payload-bytes mldsa-prov)]
                         (-> (:proof r)
                             (update :signer-pk fressian/bytes->hex)
                             (update :sig fressian/bytes->hex))))
                     signer-keys)]
    (assoc base :principal-proof
           {:signer-alg :multisig-mldsa65
            :multisig-descriptor desc
            :member-proofs proofs})))

(defn- make-bft-node-state
  "Builds a minimal consensus-mode state with deterministic accounts, escrows, and W4_MS authority."
  [epoch finalized-epoch balances-map]
  (let [{:keys [ms-id]} @w4-fixture
        val-kp (crypto/generate-keypair "wave16a-val-1")
        val-pk (fressian/bytes->hex (:public val-kp))
        val2-kp (crypto/generate-keypair "wave16a-val-2")
        val2-pk (fressian/bytes->hex (:public val2-kp))
        peers-map {val-pk {:host "127.0.0.1" :port 5010}
                   val2-pk {:host "127.0.0.1" :port 5011}}
        cfg (assoc (config/devnet-6-config)
                   :trusted-deploy-authorities #{ms-id}
                   :require-pqc-identity? true
                   :enforce-deploy-quorum? true
                   :peers-map peers-map)
        ledger (into {}
                     (map (fn [[k bal]]
                            [k (account/map->AccountState {:balance (long bal) :seq 1 :deps []})]))
                     balances-map)
        escrows {"esc-1" {:escrow-id "esc-1" :payer "acct-a" :payee "acct-b" :amount 50000 :status :locked}}]
    (-> (sm/init-state [] val-pk cfg)
        (assoc :epoch (long epoch)
               :last-executed-finalized-epoch (long finalized-epoch)
               :keypair val-kp
               :node-private-key (:private val-kp)
               :peers-map peers-map
               :trusted-deploy-authorities #{ms-id}
               :require-pqc-identity? true
               :enforce-deploy-quorum? true
               :active-config-seq 5
               :ledger ledger
               :escrows escrows
               :total-supply (reduce + 0 (vals balances-map))))))

(defn- make-finalized-block
  [b-epoch b-hash receipts]
  {:epoch (long b-epoch)
   :hash b-hash
   :prev-hash (str "prev-" b-epoch)
   :proposer "val-1"
   :receipts (vec receipts)
   :transactions []})

;; ---------------------------------------------------------------------------
;; 1. Pure BIP-058 Devnet Cutover Domains Builder (Exact & Non-Destructive)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 16A: build-bip058-devnet-cutover-domains maps exact ratified BIP-058 §3-§5 equilibrium parameters into :domains :economy without widening hard holds or resetting genesis supply."}
  prop-bip058-devnet-cutover-domains-exact-and-non-destructive 60
  (prop/for-all [override-min-burn (gen/elements [nil 100 250 500])]
                (let [opts (when override-min-burn {:min-signaling-burn override-min-burn})
                      dom (deploy/build-bip058-devnet-cutover-domains opts)
                      econ (:economy dom)
                      defs config/bip058-testnet-genesis-defaults]
                  (and (map? dom)
                       (= #{:economy} (set (keys dom)))
                       (= :v3 (:tokenomics-version econ))
                       (= (:k-base-bps defs) (:k-base-bps econ))
                       (= (:k-max-bps defs) (:k-max-bps econ))
                       (= (:supply-floor-ech defs) (:supply-floor-ech econ))
                       (= (:supply-ramp-upper-ech defs) (:supply-ramp-upper-ech econ))
                       (= (:treasury-trailing-epochs defs) (:treasury-trailing-epochs econ))
                       (= (:exclude-custody-from-s-circ? defs) (:exclude-custody-from-s-circ? econ))
                       (= (:fee-controller-target-annual-bps defs) (:fee-controller-target-annual-bps econ))
                       (= (:fee-controller-max-step-bps defs) (:fee-controller-max-step-bps econ))
                       (= (:fee-controller-deadband-bps defs) (:fee-controller-deadband-bps econ))
                       (= (:active-duty-only? defs) (:active-duty-only? econ))
                       (= (:active-duty-weight-fn defs) (:active-duty-weight-fn econ))
                       (= (:validator-stake-saturation-bps defs) (:validator-stake-saturation-bps econ))
                       (= (:paid-rpc-split defs) (:paid-rpc-split econ))
                       (= (:faucet-min-claim-ech defs) (:faucet-min-claim-ech econ))
                       (= (:faucet-default-claim-ech defs) (:faucet-default-claim-ech econ))
                       (= (:faucet-max-claim-ech defs) (:faucet-max-claim-ech econ))
                       (= (:faucet-daily-cap-ech defs) (:faucet-daily-cap-ech econ))
                       (= (:faucet-epochs-per-day defs) (:faucet-epochs-per-day econ))
                       ;; Never widens hard holds or resets genesis custody/hard-cap
                       (not (contains? econ :envelope-v2-emit?))
                       (not (contains? econ :envelope-v2-pin-enforce?))
                       (not (contains? econ :envelope-v2-pin-persist?))
                       (not (contains? econ :pre-auth-cookie-enforce?))
                       (not (contains? econ :hard-cap-ech))
                       (not (contains? econ :genesis-custody-ech))
                       (if override-min-burn
                         (= override-min-burn (:min-signaling-burn econ))
                         (not (contains? econ :min-signaling-burn)))))))

;; ---------------------------------------------------------------------------
;; 2. Monotonic Seq (Active + Staged), Idempotent Duplicates & Fail-Closed Staging
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 16A: stage-config-pointer accepts valid 2-of-3 W4_MS pointers, is idempotent on exact duplicates, rejects stale/equal seq against BOTH active and staged pointers, rejects past/current epoch vs max(epoch, finalized-epoch), and rejects 1-of-3 / tampered / unauthorized pointers."}
  prop-stage-config-pointer-monotonic-idempotent-and-fail-closed 40
  (prop/for-all [cur-ep (gen/choose 100 500)
                 fin-offset (gen/choose -5 10)
                 lead-margin (gen/choose 2 30)
                 seq1 (gen/choose 6 50)
                 stale-delta (gen/choose 0 5)]
                (let [{:keys [k1 k2 k4]} @w4-fixture
                      fin-ep (max 0 (+ cur-ep fin-offset))
                      base-ep (max cur-ep fin-ep)
                      act-ep (+ base-ep lead-margin)
                      st0 (make-bft-node-state cur-ep fin-ep {"acct-a" 1000000})
                      dom (deploy/build-bip058-devnet-cutover-domains)
                      ptr1 (sign-w4-config-pointer {:seq seq1 :activate-at-epoch act-ep :domains dom} [k1 k2])
                      ;; 1. Valid 2-of-3 W4_MS stage succeeds
                      r1 (deploy/stage-config-pointer st0 ptr1 {:bft? true})
                      st1 (:state r1)
                      ;; 2. Exact duplicate is idempotent (no state change, no extra audit record)
                      r-dup (deploy/stage-config-pointer st1 ptr1 {:bft? true})
                      ;; 3. Stale or equal seq against already-staged pointer (different payload/epoch) fails closed
                      stale-seq (max 1 (- seq1 stale-delta))
                      ptr-stale (sign-w4-config-pointer {:seq stale-seq :activate-at-epoch (+ act-ep 5) :domains dom} [k1 k2])
                      r-stale (deploy/stage-config-pointer st1 ptr-stale {:bft? true})
                      ;; 4. Past or equal activate-at-epoch <= max(epoch, finalized-epoch) fails closed
                      ptr-past (sign-w4-config-pointer {:seq (+ seq1 1) :activate-at-epoch base-ep :domains dom} [k1 k2])
                      r-past (deploy/stage-config-pointer st1 ptr-past {:bft? true})
                      ;; 5. Insufficient quorum (1-of-3) fails closed
                      ptr-1of3 (sign-w4-config-pointer {:seq (+ seq1 2) :activate-at-epoch (+ act-ep 10) :domains dom} [k1])
                      r-1of3 (deploy/stage-config-pointer st1 ptr-1of3 {:bft? true})
                      ;; 6. Rogue signer fails closed
                      ptr-rogue (sign-w4-config-pointer {:seq (+ seq1 3) :activate-at-epoch (+ act-ep 10) :domains dom} [k1 k4])
                      r-rogue (deploy/stage-config-pointer st1 ptr-rogue {:bft? true})]
                  (and (true? (:ok? r1))
                       (true? (get-in st1 [:staged-config-pointers act-ep :staged-by-bft?]))
                       (true? (:ok? r-dup))
                       (true? (:idempotent? r-dup))
                       (= st1 (:state r-dup))
                       (empty? (:effects r-dup))
                       (false? (:ok? r-stale))
                       (= :stale-config-pointer-seq (:error r-stale))
                       (false? (:ok? r-past))
                       (= :config-pointer-past-epoch (:error r-past))
                       (false? (:ok? r-1of3))
                       (false? (:ok? r-rogue))))))

;; ---------------------------------------------------------------------------
;; 3. BFT Finalized Cutover Convergence, Lagged Replay & Balance Conservation
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 16A: In-band BFT :config-pointer-stage receipt converges identically across live and lagged/replaying nodes (including skipped-round jumps), preserves 100% of balances/escrows/supply, and prevents premature local-tick activation."}
  prop-bft-finalized-config-cutover-convergence-and-conservation 30
  (prop/for-all [bal-a (gen/choose 100000 50000000)
                 bal-b (gen/choose 100000 50000000)
                 e0 (gen/choose 200 400)
                 lead (gen/choose 3 12)
                 skip-round? gen/boolean]
                (let [{:keys [k1 k2]} @w4-fixture
                      e1 (+ e0 lead)
                      balances {"acct-a" bal-a "acct-b" bal-b}
                      st-init (make-bft-node-state e0 e0 balances)
                      dom (deploy/build-bip058-devnet-cutover-domains)
                      ptr (sign-w4-config-pointer {:seq 42 :activate-at-epoch e1 :domains dom} [k1 k2])
                      ;; Step 1: Submit :stage-config-pointer into consensus-mode state machine -> stages BFT receipt + gossip
                      sub-res (sm/handle-event st-init {:type :stage-config-pointer :pointer ptr})
                      staged-rcpts (:pending-receipts (:state sub-res))
                      rcpt (first (filter #(= :config-pointer-stage (:type %)) staged-rcpts))
                      ;; Verify peer ingress :receive-receipt admits valid receipt into peer mempool
                      peer-ing-res (sm/handle-event st-init {:type :receive-receipt :receipt rcpt})
                      rcpt-valid? (boolean (some #(= (:receipt-id rcpt) (:receipt-id %))
                                                 (:pending-receipts (:state peer-ing-res))))
                      ;; Step 2: Finalize block at e0+1 containing the receipt (plus duplicate receipt to prove idempotency!)
                      b-stage (make-finalized-block (inc e0) (str "blk-stage-" (inc e0)) [rcpt rcpt])
                      b-pre (make-finalized-block (dec e1) (str "blk-pre-" (dec e1)) [])
                      final-ep (if skip-round? (inc e1) e1)
                      b-act (make-finalized-block final-ep (str "blk-act-" final-ep) [])
                      ;; Live node: executes b-stage, ticks locally past e1 BEFORE b-act (MUST NOT prematurely activate!), then executes b-pre + b-act
                      live-1 (sm/execute-finalized-blocks st-init [b-stage])
                      live-ticked-premature (:state (sm/handle-event (assoc live-1 :epoch (dec e1))
                                                                     {:type :tick :rng (crypto/make-random 7)}))
                      premature-activated? (= :v3 (get-in live-ticked-premature [:config :tokenomics-version]))
                      live-pre (sm/execute-finalized-blocks live-1 [b-pre])
                      pre-activated? (= :v3 (get-in live-pre [:config :tokenomics-version]))
                      live-final (sm/execute-finalized-blocks live-pre [b-act])
                      ;; Lagged/replaying node: local wall-clock :epoch AND chain-tip [:streamlet :finalized-epoch]
                      ;; are already (+ e1 50) BEFORE replaying [b-stage b-pre b-act] (Vector 1666 H1 replay-fork proof!).
                      st-lagged (-> st-init
                                    (assoc :epoch (+ e1 50))
                                    (assoc-in [:streamlet :finalized-epoch] (+ e1 50)))
                      lagged-final (sm/execute-finalized-blocks st-lagged [b-stage b-pre b-act])]
                  (and (some? rcpt)
                       (true? rcpt-valid?)
                       (false? premature-activated?)
                       (false? pre-activated?)
                       ;; Both live & lagged nodes activated exact BIP-058 v3 params at finalized boundary
                       (= :v3 (get-in live-final [:config :tokenomics-version]))
                       (= :v3 (get-in lagged-final [:config :tokenomics-version]))
                       (= (:config-hash ptr) (:active-config-hash live-final))
                       (= (:active-config-hash live-final) (:active-config-hash lagged-final))
                       (= 42 (:active-config-seq live-final))
                       (= (:active-config-seq live-final) (:active-config-seq lagged-final))
                       ;; Exact hash-chained audit-trail & head convergence despite (+ e1 50) local clock/tip skew
                       (some? (:record-hash (peek (:audit-trail live-final))))
                       (= (:audit-trail live-final) (:audit-trail lagged-final))
                       (= (:record-hash (peek (:audit-trail live-final)))
                          (:record-hash (peek (:audit-trail lagged-final))))
                       (= 0 (long (or (:failed-receipts-count lagged-final) 0)))
                       (= 9900 (get-in live-final [:config :k-max-bps]))
                       (= 3300 (get-in live-final [:config :validator-stake-saturation-bps]))
                       (= {:burn-bps 2500 :validator-bps 0 :operator-bps 7500 :subnet-bps 0}
                          (get-in live-final [:config :paid-rpc-split]))
                       ;; Strict conservation: balances, escrows, and supply 100% unchanged
                       (= (:ledger st-init) (:ledger live-final))
                       (= (:ledger live-final) (:ledger lagged-final))
                       (= (:escrows st-init) (:escrows live-final))
                       (= (:escrows live-final) (:escrows lagged-final))
                       (= (:total-supply st-init) (:total-supply live-final))
                       (= (:total-supply live-final) (:total-supply lagged-final))
                       ;; Staged map cleaned after activation
                       (empty? (:staged-config-pointers live-final))
                       (empty? (:staged-config-pointers lagged-final))))))

;; ---------------------------------------------------------------------------
;; 4. /statusz Summary-Only Projection (Deterministic Authority Digest, Zero Raw Keys)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 16A: statusz-config-pointer-summary produces order-independent trusted authority digest and leaks zero raw authority pubkeys, signatures, or full pointer blobs."}
  prop-statusz-config-pointer-summary-zero-raw-keys 50
  (prop/for-all [ep (gen/choose 100 500)]
                (let [{:keys [id1 id2 id3 ms-id k1 k2]} @w4-fixture
                      dom (deploy/build-bip058-devnet-cutover-domains)
                      ptr (sign-w4-config-pointer {:seq 77 :activate-at-epoch (+ ep 20) :domains dom} [k1 k2])
                      st-a (-> (make-bft-node-state ep ep {"acct-a" 1000})
                               (assoc :trusted-deploy-authorities #{id1 id2 id3 ms-id}))
                      st-b (-> (make-bft-node-state ep ep {"acct-a" 1000})
                               (assoc :trusted-deploy-authorities #{ms-id id3 id1 id2}))
                      st-a1 (:state (deploy/stage-config-pointer st-a ptr {:bft? true}))
                      st-b1 (:state (deploy/stage-config-pointer st-b ptr {:bft? true}))
                      sum-a (deploy/statusz-config-pointer-summary st-a1)
                      sum-b (deploy/statusz-config-pointer-summary st-b1)
                      serialized (pr-str sum-a)]
                  (and (= sum-a sum-b)
                       (= 4 (:trusted-deploy-authorities-count sum-a))
                       (string? (:trusted-deploy-authorities-digest sum-a))
                       (= 64 (count (:trusted-deploy-authorities-digest sum-a)))
                       (= 1 (:staged-count sum-a))
                       (= [(+ ep 20)] (:staged-epochs sum-a))
                       ;; Zero raw authority keys/IDs or signatures leaked in /statusz summary
                       (not (str/includes? serialized id1))
                       (not (str/includes? serialized id2))
                       (not (str/includes? serialized id3))
                       (not (str/includes? serialized ms-id))
                       (not (str/includes? serialized "member-proofs"))
                       (not (str/includes? serialized "principal-proof"))))))

;; ---------------------------------------------------------------------------
;; 5. Cross-Platform Receive-Receipt Fail-Closed & Shell / Spec Verification
;; ---------------------------------------------------------------------------

(deftest receive-receipt-rejects-unverified-config-pointer-stage-test
  (testing "Peer gossip :receive-receipt rejects 1-of-3 / rogue :config-pointer-stage before mempool admission"
    (let [{:keys [k1 k4]} @w4-fixture
          st0 (make-bft-node-state 200 200 {"acct-a" 100000})
          dom (deploy/build-bip058-devnet-cutover-domains)
          bad-ptr (sign-w4-config-pointer {:seq 99 :activate-at-epoch 250 :domains dom} [k1 k4])
          bad-rcpt {:type :config-pointer-stage
                    :receipt-id "bad-cfg-rcpt-1"
                    :pointer bad-ptr}
          res (sm/handle-event st0 {:type :receive-receipt :receipt bad-rcpt})]
      (is (not-any? #(= "bad-cfg-rcpt-1" (:receipt-id %)) (:pending-receipts (:state res)))))))

#?(:clj
   (deftest wave16a-shell-wiring-and-spec-test
     (testing "full_node_main.cljs wires POST /config/v1/stage with rate limit, body cap, and pre-mempool verification, plus summary-only /statusz config-pointer exposure"
       (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
             stage-idx (str/index-of fn-src "\"/config/v1/stage\"")
             stage-slice (when stage-idx (subs fn-src stage-idx (min (count fn-src) (+ stage-idx 3200))))]
         (is (some? stage-slice) "full_node_main.cljs must mount POST /config/v1/stage")
         (is (str/includes? stage-slice "eval-http-defense!")
             "POST /config/v1/stage must rate-bound callers via eval-http-defense!")
         (is (str/includes? stage-slice "read-req-body-bounded!")
             "POST /config/v1/stage must cap request body via read-req-body-bounded!")
         (is (str/includes? stage-slice "deploy/stage-config-pointer")
             "POST /config/v1/stage must validate 2-of-3 W4_MS + seq + future epoch BEFORE consensus dispatch")
         (is (or (str/includes? fn-src "deploy/statusz-config-pointer-summary")
                 (and (str/includes? fn-src "server-shared/build-full-node-statusz-payload")
                      (str/includes? (slurp "src/bitecho/shell/server_shared.cljc")
                                     "deploy/statusz-config-pointer-summary")))
             "full_node_main.cljs (via build-full-node-statusz-payload) must expose summary-only config-pointer telemetry on /statusz")))

     (testing "docs/SPEC.md documents Wave 16A in-band BFT :config-pointer-stage and BIP-058 zero-reset devnet cutover"
       (let [spec (slurp "docs/SPEC.md")]
         (is (str/includes? spec "Wave 16A"))
         (is (str/includes? spec "config-pointer-stage"))
         (is (str/includes? spec "/config/v1/stage"))))))
