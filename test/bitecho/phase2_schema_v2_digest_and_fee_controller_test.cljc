(ns bitecho.phase2-schema-v2-digest-and-fee-controller-test
  "Strict-TDD cross-platform (.cljc) generative tests for Phase 2 Track 1:
   1. FOLLOWUP-SCHEMA-V2-HTLC-CELL-DIGEST (Lumen 811 M1 + seq 825):
      - Schema v1 (`nil` or `1`) digest & snapshot stay 100% frozen and byte-identical
        under mutations to `[:durable :bridge/htlc]`, `:cells`, `:cell-nullifiers`,
        `:rev-by-origin`, and `:fee-scale-bps`/`:treasury`.
      - Schema v2 (`:snapshot-schema-version 2`) deterministically projects and binds
        `[:durable :bridge/htlc]` (`:htlcs`, `:balances`, `:used-hashlocks`,
        `:used-hashlock-expiries`), active Cell ledger (`:cells`, `:cell-nullifiers`,
        `:rev-by-origin`), and `:fee-scale-bps` / fee-controller hysteresis with
        recursive canonical sorting for arbitrarily nested maps.
      - Any mutation in `[:durable :bridge/htlc]` or Cell ledger strictly changes the
        Schema v2 digest and fails `verify-checkpoint-qc?`.
      - Nested map / set insertion-order permutations produce identical Schema v2 digests
        across JVM & CLJS.
      - Roundtrip `build-checkpoint-snapshot` -> `handle-receive-checkpoint` preserves
        `[:durable :bridge/htlc]`, `:cells`, `:cell-nullifiers`, `:rev-by-origin`, and
        fee-controller state cleanly.
   2. V2-OPTB-FEE-CONTROLLER-WIRING (BIP-058 v3):
      - `:fee-controller-enabled?` defaults to `false` (pre-Option-B devnet unchanged).
      - When opted in (`:fee-controller-enabled? true`), `apply-epoch-treasury-boundary`
        forwards BIP-058 v3 config + hysteresis state, persists stepped `:fee-scale-bps`
        and `[:treasury :fee-controller]`, enforces per-epoch idempotency, updates
        `burn/effective-signaling-burn-floor` dynamically (even when `:config :fee-scale-bps`
        was seeded), and surfaces live telemetry via `deploy/statusz-config-pointer-summary`."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [clojure.string :as str]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- hex64 [seed]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str seed))))))

(defn- make-validator-fixture
  [label]
  (let [kp (crypto/generate-keypair label)
        pub (str/lower-case (basalt/bytes->hex (:public kp)))
        priv (:private kp)
        b (streamlet/->Block 12 "gen" [] pub 12)
        bh (streamlet/hash-block b)
        base (-> (sm/init-state [] pub (assoc config/default-config :validators [pub]))
                 (assoc :epoch 12
                        :last-executed-finalized-epoch 12
                        :latest-finalized-block-hash bh
                        :blocks {bh b}
                        :block-depths {bh 12}
                        :ledger {pub (account/map->AccountState {:balance 5000000000 :seq 1 :deps []})}
                        :bounty-escrows {"b1" {:status :open :gross-amount 50}}
                        :vault-spend-dacs {"vd1" {:dac-id "vd1" :vault-id "v1" :revoked? true}}
                        :rollup-ledger {:escrows {"r1" {:asset-id :ECHO :cap 100 :spent 20 :refunded? false}}
                                        :channels {}}
                        :settled-escrow-ids #{"old-e1"}))]
    {:kp kp :pub pub :priv priv :block b :block-hash bh :base base}))

(defn- make-sample-htlc-durable
  [n-extra amt-delta]
  (let [alice (hex64 "htlc-alice")
        bob (hex64 "htlc-bob")
        cid (hex64 "subnet-usdc-cid")
        hl1 (hex64 (str "preimage-1-" n-extra))
        hl2 (hex64 (str "preimage-2-" n-extra))
        amt1 (+ 1000 (long amt-delta))
        amt2 (+ 2500 (long amt-delta))]
    {:htlcs {"h1" {:entity/type :bridge/htlc
                   :htlc-id "h1"
                   :sender alice
                   :receiver bob
                   :asset-id :ECHO
                   :amount amt1
                   :hashlock hl1
                   :timelock-epoch 50
                   :pair-role :initiator
                   :status :locked
                   :created-epoch 10}
             "h2" {:entity/type :bridge/htlc
                   :htlc-id "h2"
                   :sender bob
                   :receiver alice
                   :asset-id [cid :USDC]
                   :amount amt2
                   :hashlock hl2
                   :timelock-epoch 70
                   :pair-role :responder
                   :status :locked
                   :created-epoch 11}}
     :balances {[alice :ECHO] (+ 5000 (long n-extra))
                [bob [cid :USDC]] (+ 9000 (long n-extra))}
     :used-hashlocks #{hl1 hl2}
     :used-hashlock-expiries {hl1 50 hl2 70}}))

(defn- make-sample-cell-state
  [seed-n amt-delta]
  (let [cid-a (hex64 (str "cell-a-" seed-n))
        cid-b (hex64 (str "cell-b-" seed-n))
        puz (hex64 "puzzle-1")
        nf1 (hex64 (str "nf-1-" seed-n))
        nf2 (hex64 (str "nf-2-" seed-n))]
    {:cells {cid-a {:entity/type :economy/cell
                    :cell-id cid-a
                    :origin-kind :vault
                    :origin-id "v1"
                    :owner (hex64 "owner-a")
                    :amount (+ 4000 (long amt-delta))
                    :asset-id :ECHO
                    :puzzle-cid puz
                    :custody-bucket nil
                    :seq 2
                    :shadow-rev 1
                    :epoch 10
                    :expires-epoch 200
                    :status :live
                    :nullifier nil
                    :spent-epoch nil
                    :chartered? false
                    :meta {:tag "alpha" :tier 2 :nested {:z 9 :a 1 :deep {:k2 "y" :k1 "x"}}}}
             cid-b {:entity/type :economy/cell
                    :cell-id cid-b
                    :origin-kind :htlc
                    :origin-id "h1"
                    :owner (hex64 "owner-b")
                    :amount (+ 1000 (long amt-delta))
                    :asset-id [(hex64 "subnet-usdc-cid") :USDC]
                    :puzzle-cid puz
                    :custody-bucket nil
                    :seq 1
                    :shadow-rev 0
                    :epoch 11
                    :expires-epoch 50
                    :status :live
                    :nullifier nil
                    :spent-epoch nil
                    :chartered? false
                    :meta {:pair :initiator :nested {:b 2 :a 1}}}}
     :cell-nullifiers {nf1 9 nf2 11}
     :rev-by-origin {[:vault "v1"] 1 [:htlc "h1"] 0}}))

;; ---------------------------------------------------------------------------
;; 1. Schema v1 Frozen Digest Invariant (N/N-1 Compatibility)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Schema v1 (nil or 1) digest & snapshot are 100% invariant under [:durable :bridge/htlc], :cells, :cell-nullifiers, :rev-by-origin, and fee-controller mutations."}
  prop-schema-v1-digest-invariant-under-htlc-cell-and-fee-mutations 40
  (prop/for-all [seed-n (gen/choose 0 500)
                 amt-delta (gen/choose 1 10000)
                 fee-scale (gen/choose 100 100000)
                 explicit-v1? gen/boolean]
                (let [{:keys [base]} (make-validator-fixture "v1-inv")
                      st0 (if explicit-v1?
                            (assoc-in base [:config :snapshot-schema-version] 1)
                            base)
                      cell-part (make-sample-cell-state seed-n amt-delta)
                      htlc-part (make-sample-htlc-durable seed-n amt-delta)
                      st-mut (-> st0
                                 (assoc-in [:durable :bridge/htlc] htlc-part)
                                 (merge cell-part)
                                 (assoc :fee-scale-bps fee-scale
                                        :treasury {:fee-scale-bps fee-scale
                                                   :fee-controller {:direction :down :direction-flips 2}}))
                      snap0 (sm/build-checkpoint-snapshot st0)
                      snap-mut (sm/build-checkpoint-snapshot st-mut)]
                  (and (= (sm/compute-checkpoint-state-digest st0)
                          (sm/compute-checkpoint-state-digest st-mut))
                       (= (sm/compute-checkpoint-state-digest snap0)
                          (sm/compute-checkpoint-state-digest snap-mut))
                       (= (:state-digest snap0) (:state-digest snap-mut))
                       (not (contains? snap-mut :snapshot-schema-version))
                       (not (contains? snap-mut :durable))
                       (not (contains? snap-mut :cells))
                       (not (contains? snap-mut :cell-nullifiers))
                       (not (contains? snap-mut :rev-by-origin))
                       (not (contains? snap-mut :fee-scale-bps))))))

;; ---------------------------------------------------------------------------
;; 2. Schema v2 Strict Sensitivity to ANY HTLC / Cell / Fee-Controller Mutation
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Schema v2 digest & verify-checkpoint-qc? strictly detect ANY mutation in [:durable :bridge/htlc], :cells (including nested :meta), :cell-nullifiers, :rev-by-origin, or fee-scale state."}
  prop-schema-v2-digest-detects-any-htlc-or-cell-mutation 40
  (prop/for-all [seed-n (gen/choose 1 500)
                 amt-delta (gen/choose 1 50000)
                 bump (gen/choose 1 999)]
                (let [{:keys [pub priv block-hash base]} (make-validator-fixture "v2-sens")
                      cell-part (make-sample-cell-state seed-n amt-delta)
                      htlc-part (make-sample-htlc-durable seed-n amt-delta)
                      st-v2 (-> base
                                (assoc-in [:config :snapshot-schema-version] 2)
                                (assoc-in [:config :min-snapshot-schema-version] 2)
                                (assoc-in [:durable :bridge/htlc] htlc-part)
                                (merge cell-part)
                                (assoc :fee-scale-bps 8750
                                       :treasury {:fee-scale-bps 8750
                                                  :last-k-bps 7450
                                                  :last-fee-controller-epoch 12
                                                  :fee-controller {:fee-scale-bps 8750
                                                                   :action :lower
                                                                   :direction :down
                                                                   :direction-flips 1}}))
                      snap (sm/build-checkpoint-snapshot st-v2)
                      d0 (:state-digest snap)
                      att (sm/sign-checkpoint-attestation priv pub 12 block-hash d0)
                      cp (assoc snap :checkpoint-qc [att])
                      cid-a (first (sort (keys (:cells cell-part))))
                      nf1 (first (sort (keys (:cell-nullifiers cell-part))))
                      hl1 (first (sort (:used-hashlocks htlc-part)))
                      bal-k (first (keys (:balances htlc-part)))
                      mutations
                      [(update-in cp [:durable :bridge/htlc :htlcs "h1" :amount] + bump)
                       (assoc-in cp [:durable :bridge/htlc :htlcs "h1" :status] :claimed)
                       (update-in cp [:durable :bridge/htlc :htlcs] dissoc "h2")
                       (update-in cp [:durable :bridge/htlc :balances bal-k] + bump)
                       (update-in cp [:durable :bridge/htlc :used-hashlocks] conj (hex64 (str "extra-hl-" bump)))
                       (update-in cp [:durable :bridge/htlc :used-hashlock-expiries hl1] + bump)
                       (update-in cp [:cells cid-a :amount] + bump)
                       (assoc-in cp [:cells cid-a :meta :nested :deep :k1] (str "tampered-" bump))
                       (update cp :cells dissoc cid-a)
                       (update-in cp [:cell-nullifiers nf1] + bump)
                       (assoc-in cp [:cell-nullifiers (hex64 (str "extra-nf-" bump))] 12)
                       (update-in cp [:rev-by-origin [:vault "v1"]] + bump)
                       (assoc cp :fee-scale-bps (+ 8750 bump))
                       (assoc-in cp [:treasury :fee-scale-bps] (+ 8750 bump))
                       (assoc-in cp [:treasury :last-fee-controller-epoch] (+ 12 bump))
                       (assoc-in cp [:treasury :last-k-bps] (+ 7450 bump))
                       (assoc-in cp [:treasury :fee-controller :fee-scale-bps] (+ 8750 bump))
                       (assoc-in cp [:treasury :fee-controller :action] :raise)
                       (assoc-in cp [:treasury :fee-controller :direction] :up)
                       (assoc-in cp [:treasury :fee-controller :direction-flips] (+ 1 bump))]]
                  (and (= d0 (sm/compute-checkpoint-state-digest st-v2))
                       (true? (sm/verify-checkpoint-qc? st-v2 cp))
                       (every? (fn [m]
                                 (and (not= d0 (sm/compute-checkpoint-state-digest m))
                                      (false? (sm/verify-checkpoint-qc? st-v2 m))))
                               mutations)))))

;; ---------------------------------------------------------------------------
;; 3. Recursive Nested Map / Set Insertion-Order Determinism (Lumen seq 825)
;; ---------------------------------------------------------------------------

(defn- build-array-map-from-pairs
  [pairs]
  (apply array-map (mapcat identity pairs)))

(defspec ^{:doc "Schema v2 digest is 100% invariant to map & set insertion order at ALL nesting depths across :cells, nested :meta, and [:durable :bridge/htlc] (JVM & CLJS)."}
  prop-schema-v2-nested-map-insertion-order-deterministic 50
  (prop/for-all [k-order (gen/shuffle [:k1 :k2 :k3 :k4])
                 deep-order (gen/shuffle [:z :m :a :b])
                 amt1 (gen/choose 10 100000)
                 amt2 (gen/choose 10 100000)]
                (let [{:keys [base]} (make-validator-fixture "v2-order")
                      alice (hex64 "ord-alice")
                      bob (hex64 "ord-bob")
                      cid (hex64 "ord-subnet")
                      hl1 (hex64 "ord-hl-1")
                      hl2 (hex64 "ord-hl-2")
                      hl3 (hex64 "ord-hl-3")
                      c1 (hex64 "ord-cell-1")
                      c2 (hex64 "ord-cell-2")
                      nf1 (hex64 "ord-nf-1")
                      nf2 (hex64 "ord-nf-2")
                      make-deep (fn [ks]
                                  (build-array-map-from-pairs
                                   (mapv (fn [k] [k (str "val-" (name k))]) ks)))
                      make-meta (fn [outer-ks inner-ks]
                                  (build-array-map-from-pairs
                                   (mapv (fn [k]
                                           [k (if (= k :k2)
                                                (make-deep inner-ks)
                                                (str "m-" (name k)))])
                                         outer-ks)))
                      cell-a-fwd (build-array-map-from-pairs
                                  [[:cell-id c1] [:origin-kind :vault] [:origin-id "v1"]
                                   [:amount amt1] [:asset-id :ECHO]
                                   [:meta (assoc (make-meta k-order deep-order)
                                                 :items (list (make-deep deep-order)))]])
                      cell-a-rev (build-array-map-from-pairs
                                  (reverse [[:cell-id c1] [:origin-kind :vault] [:origin-id "v1"]
                                            [:amount amt1] [:asset-id :ECHO]
                                            [:meta (assoc (make-meta (reverse k-order) (reverse deep-order))
                                                          :items [(make-deep (reverse deep-order))])]]))
                      cell-b-fwd {:cell-id c2 :origin-kind :htlc :origin-id "h1" :amount amt2 :asset-id [cid :USDC]
                                  :meta (make-meta deep-order k-order)}
                      cell-b-rev (build-array-map-from-pairs
                                  [[:meta (make-meta (reverse deep-order) (reverse k-order))]
                                   [:asset-id [cid :USDC]] [:amount amt2] [:origin-id "h1"]
                                   [:origin-kind :htlc] [:cell-id c2]])
                      htlc-1-fwd (build-array-map-from-pairs
                                  [[:htlc-id "h1"] [:sender alice] [:receiver bob]
                                   [:asset-id :ECHO] [:amount amt1] [:hashlock hl1]
                                   [:timelock-epoch 50] [:status :locked]
                                   [:meta (make-meta k-order deep-order)]])
                      htlc-1-rev (build-array-map-from-pairs
                                  (reverse [[:htlc-id "h1"] [:sender alice] [:receiver bob]
                                            [:asset-id :ECHO] [:amount amt1] [:hashlock hl1]
                                            [:timelock-epoch 50] [:status :locked]
                                            [:meta (make-meta (reverse k-order) (reverse deep-order))]]))
                      htlc-2 {:htlc-id "h2" :sender bob :receiver alice :asset-id [cid :USDC]
                              :amount amt2 :hashlock hl2 :timelock-epoch 60 :status :locked}
                      st-fwd (-> base
                                 (assoc :snapshot-schema-version 2
                                        :cells (build-array-map-from-pairs [[c1 cell-a-fwd] [c2 cell-b-fwd]])
                                        :cell-nullifiers (build-array-map-from-pairs [[nf1 5] [nf2 8]])
                                        :rev-by-origin (build-array-map-from-pairs [[[:vault "v1"] 2] [[:htlc "h1"] 1]]))
                                 (assoc-in [:durable :bridge/htlc]
                                           {:htlcs (build-array-map-from-pairs [["h1" htlc-1-fwd] ["h2" htlc-2]])
                                            :balances (build-array-map-from-pairs [[[alice :ECHO] amt1] [[bob [cid :USDC]] amt2]])
                                            :used-hashlocks (set [hl1 hl2 hl3])
                                            :used-hashlock-expiries (build-array-map-from-pairs [[hl1 50] [hl2 60]])}))
                      st-rev (-> base
                                 (assoc :snapshot-schema-version 2
                                        :cells (build-array-map-from-pairs [[c2 cell-b-rev] [c1 cell-a-rev]])
                                        :cell-nullifiers (build-array-map-from-pairs [[nf2 8] [nf1 5]])
                                        :rev-by-origin (build-array-map-from-pairs [[[:htlc "h1"] 1] [[:vault "v1"] 2]]))
                                 (assoc-in [:durable :bridge/htlc]
                                           {:htlcs (build-array-map-from-pairs [["h2" htlc-2] ["h1" htlc-1-rev]])
                                            :balances (build-array-map-from-pairs [[[bob [cid :USDC]] amt2] [[alice :ECHO] amt1]])
                                            :used-hashlocks (set [hl3 hl2 hl1])
                                            :used-hashlock-expiries (build-array-map-from-pairs [[hl2 60] [hl1 50]])}))]
                  (= (sm/compute-checkpoint-state-digest st-fwd)
                     (sm/compute-checkpoint-state-digest st-rev)))))

;; ---------------------------------------------------------------------------
;; 4. Schema v2 Checkpoint Roundtrip (build -> verify -> restore -> live HTLC claim)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Schema v2 build-checkpoint-snapshot -> verify-checkpoint-qc? -> handle-receive-checkpoint roundtrips [:durable :bridge/htlc], active Cells, and fee-controller state cleanly."}
  prop-schema-v2-checkpoint-roundtrip-preserves-htlc-cells-and-fee-controller 30
  (prop/for-all [lock-amt (gen/choose 100 50000)
                 fee-scale (gen/choose 500 25000)
                 flips (gen/choose 0 5)]
                (let [{:keys [pub priv block-hash base]} (make-validator-fixture "v2-rt")
                      alice-kp (crypto/generate-keypair "rt-alice")
                      bob-kp (crypto/generate-keypair "rt-bob")
                      alice (str/lower-case (basalt/bytes->hex (:public alice-kp)))
                      bob (str/lower-case (basalt/bytes->hex (:public bob-kp)))
                      preimage (crypto/sha256 (fressian/utf8->bytes (str "rt-pre-" lock-amt)))
                      hl (str/lower-case (basalt/bytes->hex (crypto/sha256 preimage)))
                      ;; Lock a real consensus HTLC via bridge/htlc adapter
                      st-seeded (-> base
                                    (assoc-in [:config :snapshot-schema-version] 2)
                                    (assoc-in [:config :min-snapshot-schema-version] 2)
                                    (assoc-in [:ledger alice] (account/map->AccountState {:balance (+ lock-amt 5000) :seq 1 :deps []}))
                                    (assoc-in [:ledger bob] (account/map->AccountState {:balance 1000 :seq 0 :deps []})))
                      lock-res (htlc/apply-consensus-htlc-lock
                                st-seeded
                                {:htlc-id "htlc-rt-1"
                                 :sender alice
                                 :receiver bob
                                 :asset-id :ECHO
                                 :amount lock-amt
                                 :hashlock hl
                                 :timelock-epoch 40
                                 :current-epoch 12})
                      ;; Populate active Cells via cell-shadow genesis lift
                      sh0 (cell/init-shadow-state {:mode :shadow-read-only
                                                   :network-uri "testnet.bitecho.org"
                                                   :network-genesis-cid (hex64 "old-gen")})
                      [sh1 _] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :vault :origin-id "v-rt"
                                                         :owner alice :amount 9000 :asset-id :ECHO
                                                         :puzzle-cid (hex64 "puz-rt") :epoch 10})
                      [sh2 _] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :vault :origin-id "v-rt"
                                                         :spend-kind :dac-spend :new-amount 8500
                                                         :released-net 495 :burn-amount 5 :seq 2 :epoch 11})
                      lifted (cell/lift-shadow-to-genesis-cells sh2 {:network-uri "testnet.bitecho.org"
                                                                     :network-genesis-cid (hex64 "new-gen")})
                      st-v2 (-> (:state lock-res)
                                (assoc :cells (:cells lifted)
                                       :cell-nullifiers (:nullifiers lifted)
                                       :rev-by-origin (:rev-by-origin lifted)
                                       :fee-scale-bps fee-scale
                                       :treasury {:fee-scale-bps fee-scale
                                                  :last-k-bps 7450
                                                  :last-fee-controller-epoch 12
                                                  :fee-controller {:fee-scale-bps fee-scale
                                                                   :direction :down
                                                                   :direction-flips flips}}))
                      snap (sm/build-checkpoint-snapshot st-v2)
                      d-orig (:state-digest snap)
                      att (sm/sign-checkpoint-attestation priv pub 12 block-hash d-orig)
                      cp (assoc snap :checkpoint-qc [att])
                      ;; Fresh v2 node with stale local fee-scale-bps catches up via handle-receive-checkpoint
                      fresh-v2 (-> (sm/init-state [] pub (assoc config/default-config
                                                                :validators [pub]
                                                                :snapshot-schema-version 2
                                                                :min-snapshot-schema-version 2))
                                   (assoc :epoch 0
                                          :last-executed-finalized-epoch 0
                                          :fee-scale-bps 99999))
                      restored (:state (sm/handle-receive-checkpoint fresh-v2 cp))
                      ;; Verify restored HTLC can be claimed cleanly!
                      claim-res (htlc/apply-consensus-htlc-claim
                                 restored
                                 {:htlc-id "htlc-rt-1"
                                  :caller bob
                                  :preimage preimage
                                  :current-epoch 13})]
                  (and (true? (:ok? lock-res))
                       (true? (:ok? lifted))
                       (true? (sm/verify-checkpoint-qc? fresh-v2 cp))
                       (= (get-in st-v2 [:durable :bridge/htlc])
                          (get-in restored [:durable :bridge/htlc]))
                       (= (:cells st-v2) (:cells restored))
                       (= (:cell-nullifiers st-v2) (:cell-nullifiers restored))
                       (= (:rev-by-origin st-v2) (:rev-by-origin restored))
                       (= fee-scale (:fee-scale-bps restored))
                       (= (:treasury st-v2) (:treasury restored))
                       (= d-orig (sm/compute-checkpoint-state-digest restored))
                       (true? (:ok? claim-res))
                       (= :claimed (get-in (:state claim-res) [:durable :bridge/htlc :htlcs "htlc-rt-1" :status]))
                       (= (+ 1000 lock-amt) (get-in (:state claim-res) [:ledger bob :balance]))))))

;; ---------------------------------------------------------------------------
;; 5. V2-OPTB-FEE-CONTROLLER-WIRING (Default OFF + Option B End-to-End Wiring)
;; ---------------------------------------------------------------------------

(deftest bip058-fee-controller-default-off-and-optb-state-machine-wiring-test
  (let [v0-kp (crypto/generate-keypair "optb-v0")
        cust-kp (crypto/generate-keypair "optb-custody")
        v0 (str/lower-case (basalt/bytes->hex (:public v0-kp)))
        cust (str/lower-case (basalt/bytes->hex (:public cust-kp)))
        base-ledger {cust (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                     v0 (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})}]
    (testing "Pre-Option-B default keeps :fee-controller-enabled? FALSE and state 100% untouched"
      (let [st0 (-> (sm/init-state [] v0 (assoc config/default-config
                                                :validators [v0]
                                                :treasury-trailing-epochs 1))
                    (assoc :ledger base-ledger
                           :epoch-burns {1 10000000}))
            st1 (sm/apply-epoch-treasury-boundary st0 2)]
        (is (nil? (:fee-scale-bps st1)))
        (is (nil? (get-in st1 [:treasury :fee-controller])))
        (is (= 100 (burn/effective-signaling-burn-floor st1)))))

    (testing "Option B opt-in wires fee-controller through apply-epoch-treasury-boundary, burn floor, hysteresis, idempotency, and /statusz (whole-ECH & 4.2e15 atomic scale)"
      (let [optb-cfg (merge config/default-config
                            config/bip058-testnet-genesis-defaults
                            {:validators [v0]
                             :custody-pubkeys #{cust}
                             :emission-mode :burn-and-recycle
                             :fee-controller-enabled? true
                             :fee-scale-bps 10000
                             :sub-units-per-ech 1
                             :hard-cap-atomic treasury/hard-cap
                             :treasury-trailing-epochs 1})
            ;; High burn relative to 1-epoch 5%/yr target -> controller lowers :fee-scale-bps
            st0 (-> (sm/init-state [] v0 optb-cfg)
                    (assoc :ledger base-ledger
                           :epoch-burns {1 10000000}))
            st1 (sm/apply-epoch-treasury-boundary st0 2)
            ;; Calling again for the same epoch 2 MUST be strictly idempotent (no double step!)
            st1-dup (sm/apply-epoch-treasury-boundary st1 2)
            ;; Next epoch with 0 burn -> controller raises :fee-scale-bps & increments :direction-flips!
            st2 (-> st1
                    (assoc :epoch-burns {2 0})
                    (sm/apply-epoch-treasury-boundary 3))
            summary1 (deploy/statusz-config-pointer-summary st1)]
        (is (= :lower (get-in st1 [:treasury :fee-controller :action])))
        (is (= :down (get-in st1 [:treasury :fee-controller :direction])))
        (is (= 0 (get-in st1 [:treasury :fee-controller :direction-flips])))
        (is (< (:fee-scale-bps st1) 10000))
        (is (= (:fee-scale-bps st1) (get-in st1 [:treasury :fee-scale-bps])))
        ;; S_circ = 4.5B -> recycle-floor-k-bps = 7450 recorded in [:treasury :last-k-bps]
        (is (= 7450 (get-in st1 [:treasury :last-k-bps])))
        ;; Live :fee-scale-bps overrides initial genesis [:config :fee-scale-bps] 10000 in burn floor!
        (is (= (:fee-scale-bps st1) (burn/resolve-fee-scale-bps st1)))
        (is (< (burn/effective-signaling-burn-floor st1) 100))
        (is (>= (burn/effective-signaling-burn-floor st1) 1))
        ;; Statusz projection surfaces live stepped :fee-scale-bps and :k-bps
        (is (= (:fee-scale-bps st1) (:fee-scale-bps summary1)))
        (is (= 7450 (:k-bps summary1)))
        ;; Idempotency on duplicate epoch 2 call
        (is (= (:fee-scale-bps st1) (:fee-scale-bps st1-dup)))
        (is (= (:treasury st1) (:treasury st1-dup)))
        ;; Stale epoch replay (< last-fee-controller-epoch) MUST NOT overwrite :last-k-bps or :fee-scale-bps (L1)
        (let [st-stale (-> st1
                           (assoc-in [:ledger v0 :balance] 3000000000)
                           (sm/apply-epoch-treasury-boundary 1))]
          (is (= 7450 (get-in st-stale [:treasury :last-k-bps])))
          (is (= (:fee-scale-bps st1) (:fee-scale-bps st-stale))))
        ;; Hysteresis carried into epoch 3: :down -> :up increments :direction-flips to 1!
        (is (= :raise (get-in st2 [:treasury :fee-controller :action])))
        (is (= :up (get-in st2 [:treasury :fee-controller :direction])))
        (is (= 1 (get-in st2 [:treasury :fee-controller :direction-flips])))
        (is (> (:fee-scale-bps st2) (:fee-scale-bps st1)))))

    (testing "total-supply-ech accounts for all locked non-chartered ECHO buckets and active-cutover :cells without double-counting (M2)"
      (let [st-buckets {:ledger {v0 (account/map->AccountState {:balance 1000 :seq 0 :deps []})}
                        :escrows {"e1" {:status :locked :amount 200}
                                  "e2" {:status :released :amount 999}}
                        :bounty-escrows {"b1" {:status :open :gross-amount 300}
                                         "b2" {:status :settled :gross-amount 999}}
                        :vaults {"v1" {:balance 400 :status :active}
                                 "v-chart" {:balance 888 :status :active :chartered? true}
                                 "v-chart-set" {:balance 777 :status :active}
                                 "v-dissolved" {:balance 666 :status :dissolved}}
                        :chartered-vaults #{"v-chart-set"}
                        :rollup-ledger {:escrows {"r1" {:asset-id :ECHO :cap 600 :spent 100 :refunded? false}
                                                  "r2" {:asset-id :ECHO :cap 600 :spent 100 :refunded? true}
                                                  "r3" {:asset-id [(hex64 "cid") :USDC] :cap 999 :spent 0 :refunded? false}}}
                        :durable {:bridge/htlc {:htlcs {"h1" {:status :locked :asset-id :ECHO :amount 600}
                                                        "h2" {:status :claimed :asset-id :ECHO :amount 999}
                                                        "h3" {:status :locked :asset-id [(hex64 "cid") :USDC] :amount 999}}}}
                        :root-unallocated 700
                        ;; Shadow cells present while NOT in :active-cutover MUST NOT be double-counted!
                        :cells {"c-ignored" {:status :live :asset-id :ECHO :amount 5555 :chartered? false}}}
            st-active-cells {:config {:cell-shadow-mode :active-cutover}
                             :ledger {v0 (account/map->AccountState {:balance 1000 :seq 0 :deps []})}
                             ;; Legacy ledgers present alongside :active-cutover MUST NOT be double-counted!
                             :escrows {"e1" {:status :locked :amount 200}}
                             :vaults {"v1" {:balance 400 :status :active}}
                             :cells {"c1" {:status :live :asset-id :ECHO :amount 2000 :chartered? false}
                                     "c2" {:status :live :asset-id :ECHO :amount 999 :chartered? true}
                                     "c3" {:status :spent :asset-id :ECHO :amount 999 :chartered? false}
                                     "c4" {:status :live :asset-id [(hex64 "cid") :USDC] :amount 999 :chartered? false}}
                             :root-unallocated 700}
            st-active-post-g2b (dissoc st-active-cells :escrows :vaults)]
        ;; Legacy mode: 1000 + 200 + 300 + 400 + 500 + 600 + 700 = 3700 (excludes chartered/dissolved/non-ECHO/shadow cells)
        (is (= 3700 (treasury/total-supply-ech st-buckets)))
        ;; Active-cutover mode: 1000 + 2000 + 700 = 3700 (excludes legacy ledgers, chartered/spent/non-ECHO cells)
        (is (= 3700 (treasury/total-supply-ech st-active-cells)))
        ;; G-C2b survival: deleting legacy ledgers preserves exact total-supply-ech
        (is (= 3700 (treasury/total-supply-ech st-active-post-g2b)))))

    (testing "BIP-058 Option B 4.2e15 atomic sub-unit scale (:sub-units-per-ech 100000, :hard-cap-atomic 4.2e15) (M3)"
      (let [t-kp (crypto/generate-keypair "optb-atomic-treasury")
            t-pub (str/lower-case (basalt/bytes->hex (:public t-kp)))
            atomic-cfg (merge config/default-config
                              config/bip058-testnet-genesis-defaults
                              {:validators [v0]
                               :mesh-nodes [v0]
                               :custody-pubkeys #{cust}
                               :treasury-pubkey t-pub
                               :emission-mode :burn-and-recycle
                               :fee-controller-enabled? true
                               :active-duty-only? false
                               :treasury-trailing-epochs 1})
            ;; Custody = 18.9B ECH (1.89e15 atomic), Circulating = 4.5B ECH (4.5e14 atomic) -> total = 2.34e15 atomic!
            ;; Way above whole-ECH 4.2e10, well below atomic hard-cap 4.2e15!
            atomic-ledger {cust (account/map->AccountState {:balance 1890000000000000 :seq 0 :deps []})
                           v0 (account/map->AccountState {:balance 450000000000000 :seq 0 :deps []})}
            st-atom0 (-> (sm/init-state [] v0 atomic-cfg)
                         (assoc :ledger atomic-ledger
                                :epoch-burns {1 1000000000000}))
            st-atom1 (sm/apply-epoch-treasury-boundary st-atom0 2)
            ;; Near-cap atomic test: total = 4.2e15 - 500 across ledger + locked vault -> mint capped at <= 500!
            st-near-cap (-> (sm/init-state [] v0 atomic-cfg)
                            (assoc :ledger {cust (account/map->AccountState {:balance 1890000000000000 :seq 0 :deps []})
                                            v0 (account/map->AccountState {:balance 2309999999999000 :seq 0 :deps []})}
                                   :vaults {"v-lock" {:balance 500 :status :active}}
                                   :epoch-burns {1 10000000}))
            st-near-cap1 (sm/apply-epoch-treasury-boundary st-near-cap 2)]
        (is (= 4200000000000000 (treasury/effective-hard-cap atomic-cfg)))
        (is (= 42000000000 (treasury/effective-hard-cap {})))
        ;; At S_circ = 4.5e14 (4.5B ECH in atomic units), recycle-floor-k-bps MUST equal 7450 bps!
        (is (= 7450 (treasury/recycle-floor-k-bps 450000000000000 atomic-cfg)))
        (is (= 5000 (treasury/recycle-floor-k-bps 600000000000000 atomic-cfg)))
        (is (= 9900 (treasury/recycle-floor-k-bps 300000000000000 atomic-cfg)))
        ;; Epoch boundary minting succeeds at 2.34e15 atomic supply (NOT frozen at 4.2e10!)
        (is (= 7450 (get-in st-atom1 [:treasury :last-k-bps])))
        (is (= 745000000000 (:total-minted st-atom1)))
        (is (= :lower (get-in st-atom1 [:treasury :fee-controller :action])))
        (is (< (:fee-scale-bps st-atom1) 10000))
        ;; Near-cap mint respects locked vault & never exceeds 4.2e15 hard-cap-atomic!
        (is (<= (:total-minted st-near-cap1) 500))
        (is (<= (treasury/total-supply-ech st-near-cap1) 4200000000000000))))))

(defspec ^{:doc "Property: Option B fee-controller stepping via apply-epoch-treasury-boundary always stays within [min-fee-scale-bps, max-fee-scale-bps], keeps burn floor >= 1, and is strictly idempotent per epoch."}
  prop-optb-fee-controller-bounds-and-idempotency 40
  (prop/for-all [burn-amt (gen/choose 0 50000000)
                 init-scale (gen/choose burn/min-fee-scale-bps burn/max-fee-scale-bps)
                 enabled? gen/boolean]
                (let [v0 (hex64 "prop-v0")
                      cust (hex64 "prop-cust")
                      cfg (merge config/default-config
                                 config/bip058-testnet-genesis-defaults
                                 {:validators [v0]
                                  :custody-pubkeys #{cust}
                                  :emission-mode :burn-and-recycle
                                  :fee-controller-enabled? enabled?
                                  :treasury-trailing-epochs 1})
                      st0 (-> (sm/init-state [] v0 cfg)
                              (assoc :ledger {cust (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                                              v0 (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})}
                                     :epoch-burns {4 burn-amt})
                              (cond-> enabled? (assoc :fee-scale-bps init-scale)))
                      st1 (sm/apply-epoch-treasury-boundary st0 5)
                      st1-again (sm/apply-epoch-treasury-boundary st1 5)
                      floor1 (burn/effective-signaling-burn-floor st1)]
                  (if-not enabled?
                    (and (nil? (:fee-scale-bps st1))
                         (nil? (get-in st1 [:treasury :fee-controller]))
                         (= 100 floor1))
                    (let [sc (:fee-scale-bps st1)
                          fc (get-in st1 [:treasury :fee-controller])]
                      (and (map? fc)
                           (= 5 (get-in st1 [:treasury :last-fee-controller-epoch]))
                           (integer? sc)
                           (>= sc treasury/min-fee-scale-bps)
                           (<= sc treasury/max-fee-scale-bps)
                           (>= floor1 1)
                           (= sc (burn/resolve-fee-scale-bps st1))
                           (= sc (:fee-scale-bps st1-again))
                           (= (:treasury st1) (:treasury st1-again))))))))
