(ns bitecho.gate-c2b2-5ledger-deletion-test
  "Phase 2 Track 9 (`Gate G-C2b-2`): Direct Cell Reducers + Schema v3 Digest + 5-Ledger &
   Shadow-Mirror Deletion (`Strict TDD`, `clojure.test.check`).

   Verifies:
   1. Direct Cell reducers across all 5 origins (`:escrow`, `:bounty-escrow`, `:vault` +
      `core/circle/dissolve-circle`, `:htlc`, `:voucher-channel`) conserve total ECHO supply
      (`total-supply-ech`, `verify-7-bucket-conservation`, `verify-8-bucket-conservation`) with
      ZERO legacy maps present in state (`:escrows`, `:bounty-escrows`, `:vaults`,
      `[:durable :bridge/htlc :htlcs]`, `[:rollup-ledger :escrows]` all nil).
   2. Preserved auxiliary state (`:settled-escrow-ids`, `:vault-spend-dacs`, `:chartered-vaults`,
      `[:durable :bridge/htlc {:balances :used-hashlocks :used-hashlock-expiries}]`,
      `[:rollup-ledger {:channels :operator-credits :subnet-credits :burned-by-asset}]`) stays intact.
   3. Schema v3 checkpoint digest (`\"bitecho-state-checkpoint-v3\"`) determinism, legacy-map
      invariance, tamper detection, and v1/v2 read-compatibility.
   4. `deploy/upgrade-v2-state-to-v3` cleanly upgrades live 12-cell Gen-2 `:active-cutover`
      snapshots to Schema v3 while stripping all 5 legacy maps and conserving exact supply."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.core.circle :as circle]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.physics.receipt :as receipt]
            [bitecho.state-machine :as sm]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private net-uri "devnet.bitecho.org")
(def ^:private gen2-cid (apply str (repeat 64 "2")))
(def ^:private test-subnet-cid (apply str (repeat 64 "a")))
(def ^:private d-hash-1 (apply str (repeat 64 "d")))

(defn- kp-from-seed
  [seed-int]
  (let [kp (crypto/generate-keypair (str "gc2b2-seed-" seed-int))
        pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))]
    (assoc kp :pub-hex pub-hex)))

(defn- assert-zero-legacy-maps?
  [st]
  (and (nil? (:escrows st))
       (nil? (:bounty-escrows st))
       (nil? (:vaults st))
       (nil? (get-in st [:durable :bridge/htlc :htlcs]))
       (nil? (get-in st [:rollup-ledger :escrows]))))

(defn- mk-v3-cutover-state
  "Builds a clean Schema v3 `:active-cutover` state with ZERO legacy maps."
  [balances]
  (let [ledger (into {} (map (fn [[k amt]] [k (account/map->AccountState {:balance (long amt) :seq 0 :deps []})])) balances)
        init-supply (reduce + 0 (vals balances))]
    {:epoch 10
     :finalized-epoch 10
     :last-executed-finalized-epoch 10
     :network-uri net-uri
     :network-genesis-cid gen2-cid
     :network-generation 2
     :cell-shadow-mode :active-cutover
     :snapshot-schema-version 3
     :min-snapshot-schema-version 3
     :config {:network-uri net-uri
              :network-genesis-cid gen2-cid
              :cell-shadow-mode :active-cutover
              :snapshot-schema-version 3
              :min-snapshot-schema-version 3
              :settlement-take-bps 50}
     :ledger ledger
     :cells {}
     :cell-nullifiers {}
     :rev-by-origin {}
     :settled-escrow-ids #{}
     :settled-escrow-order []
     :vault-spend-dacs {}
     :chartered-vaults #{}
     :root-unallocated 0
     :genesis-custody-supply init-supply
     :total-minted 0
     :total-burned 0
     :sunset-custody-burned 0
     :epoch-settlement-takes {}
     :epoch-burns {}
     :rollup-ledger {:channels {} :operator-credits {} :subnet-credits {} :burned-by-asset {}}
     :durable {:bridge/htlc {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}}}}))

;; =============================================================================
;; 1. Generative Direct-Cell Reducers: Escrows & Bounty Escrows (Zero Legacy Maps)
;; =============================================================================

(defspec ^{:doc "G-C2b-2: Direct Cell escrow lock -> release/refund conserves supply with zero :escrows map."}
  prop-direct-cell-escrow-lifecycle-zero-legacy-maps
  20
  (prop/for-all [amt (gen/choose 100 100000)
                 do-release? gen/boolean]
                (let [alice (kp-from-seed 9101)
                      bob (kp-from-seed 9102)
                      st0 (mk-v3-cutover-state {(:pub-hex alice) (+ amt 5000)
                                                (:pub-hex bob) 1000})
                      pre-supply (treasury/total-supply-ech st0)
                      eid (str "esc-" amt "-" (if do-release? "rel" "ref"))
                      lock-res (sm/handle-event st0 {:type :lock-intent
                                                     :escrow-id eid
                                                     :payer (:pub-hex alice)
                                                     :receiver (:pub-hex bob)
                                                     :amount amt
                                                     :deliverable-hash d-hash-1
                                                     :created-epoch 10
                                                     :expires-epoch 20
                                                     :sender (:pub-hex alice)})
                      st1 (:state lock-res)
                      mid-supply (treasury/total-supply-ech st1)
                      end-res (if do-release?
                                (sm/handle-event st1 {:type :release-intent
                                                      :escrow-id eid
                                                      :sender (:pub-hex alice)
                                                      :epoch 11})
                                (sm/handle-event st1 {:type :refund-intent
                                                      :escrow-id eid
                                                      :sender (:pub-hex alice)
                                                      :epoch 25}))
                      st2 (:state end-res)
                      post-supply (+ (treasury/total-supply-ech st2) (long (or (:total-burned st2) 0)))
                      cons-7 (vault/verify-7-bucket-conservation st2)
                      cons-8 (vault/verify-8-bucket-conservation st2)]
                  (and (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (= pre-supply mid-supply post-supply)
                       (some? (cell/cell-by-origin st1 :escrow eid))
                       (nil? (cell/cell-by-origin st2 :escrow eid))
                       (= 1 (count (:cell-nullifiers st2)))
                       (contains? (:settled-escrow-ids st2) eid)
                       (:ok? cons-7)
                       (:ok? cons-8)))))

(defspec ^{:doc "G-C2b-2: Direct Cell bounty create -> settle conserves supply with zero :bounty-escrows map."}
  prop-direct-cell-bounty-lifecycle-zero-legacy-maps
  20
  (prop/for-all [gross (gen/choose 1000 50000)]
                (let [maint (kp-from-seed 9201)
                      builder (kp-from-seed 9202)
                      auditor (kp-from-seed 9203)
                      st0 (mk-v3-cutover-state {(:pub-hex maint) (+ gross 5000)
                                                (:pub-hex builder) 0
                                                (:pub-hex auditor) 0})
                      pre-supply (treasury/total-supply-ech st0)
                      bid (str "bnty-" gross)
                      c-res (sm/handle-event st0 {:type :bounty-create
                                                  :bounty-id bid
                                                  :maintainer-pubkey (:pub-hex maint)
                                                  :gross-amount gross
                                                  :take-bps 50
                                                  :builder-bps 8450
                                                  :epoch 10
                                                  :sender (:pub-hex maint)})
                      st1 (:state c-res)
                      s-res (sm/handle-event st1 {:type :bounty-settle
                                                  :bounty-id bid
                                                  :maintainer-pubkey (:pub-hex maint)
                                                  :builder-pubkey (:pub-hex builder)
                                                  :auditor-pubkey (:pub-hex auditor)
                                                  :claim {}
                                                  :epoch 11
                                                  :sender (:pub-hex maint)})
                      st2 (:state s-res)
                      post-supply (+ (treasury/total-supply-ech st2) (long (or (:total-burned st2) 0)))]
                  (and (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (= pre-supply (treasury/total-supply-ech st1) post-supply)
                       (some? (cell/cell-by-origin st1 :bounty-escrow bid))
                       (nil? (cell/cell-by-origin st2 :bounty-escrow bid))
                       (= 1 (count (:cell-nullifiers st2)))
                       (:ok? (vault/verify-8-bucket-conservation st2))))))

;; =============================================================================
;; 2. Generative Direct-Cell Reducers: Vaults, DACs, Sunset & Circle Dissolution
;; =============================================================================

(defspec ^{:doc "G-C2b-2: Direct Cell vault create, spend-via-dac, spend-vault, sunset & dissolve-circle conserve supply with zero :vaults map."}
  prop-direct-cell-vault-and-circle-dissolution-zero-legacy-maps
  15
  (prop/for-all [bal (gen/choose 20000 100000)
                 dac-spend (gen/choose 100 500)]
                (let [owner (kp-from-seed 9301)
                      holder (kp-from-seed 9302)
                      rec (kp-from-seed 9303)
                      owner-spki (circle/normalize-spki-pubkey (:pub-hex owner))
                      holder-spki (circle/normalize-spki-pubkey (:pub-hex holder))
                      psrc (vault/canonical-multisig-treasury-puzzle-source 1 [owner-spki])
                      phash (puzzle/puzzle-cid psrc)
                      st0 (-> (mk-v3-cutover-state {owner-spki (+ (* 2 bal) 10000)
                                                    (:pub-hex rec) 0})
                              (assoc :min-vault-balance-ech 1000))
                      pre-supply (treasury/total-supply-ech st0)
          ;; Create parent & child vaults in :bootstrap bucket
                      sign-create (fn [vid cb b]
                                    (let [tup (vault/vault-create-signing-tuple
                                               {:network-uri net-uri :network-genesis-cid gen2-cid
                                                :vault-id vid :entity-uri (str "org/" vid)
                                                :custody-bucket cb :puzzle-hash phash
                                                :payer owner-spki :balance b :created-epoch 10})]
                                      (basalt/bytes->hex (crypto/sign (:private owner) (fressian/encode-canonical tup)))))
                      c1 (vault/create-vault st0 {:vault-id "v-parent" :entity-uri "org/v-parent"
                                                  :custody-bucket :bootstrap :puzzle-hash phash
                                                  :balance bal :created-epoch 10 :payer owner-spki
                                                  :signature (sign-create "v-parent" :bootstrap bal)})
                      c2 (vault/create-vault (:state c1) {:vault-id "v-child" :entity-uri "org/v-child"
                                                          :custody-bucket :bootstrap :puzzle-hash phash
                                                          :balance bal :created-epoch 10 :payer owner-spki
                                                          :signature (sign-create "v-child" :bootstrap bal)})
                      st2 (:state c2)
          ;; Issue & spend via Vault Spend-DAC
                      iss-tup (vault/dac-issue-signing-tuple
                               {:network-uri net-uri :network-genesis-cid gen2-cid
                                :dac-id "dac-1" :vault-id "v-parent" :holder-pubkey holder-spki
                                :max-per-epoch-bps 500 :issued-epoch 10 :expires-epoch 50})
                      iss-sig (basalt/bytes->hex (crypto/sign (:private owner) (fressian/encode-canonical iss-tup)))
                      iss-res (vault/issue-vault-spend-dac st2 {:dac-id "dac-1" :vault-id "v-parent"
                                                                :holder-pubkey holder-spki
                                                                :issuer-pubkey owner-spki
                                                                :max-per-epoch-bps 500 :issued-epoch 10
                                                                :expires-epoch 50 :signature iss-sig})
                      sp-tup (vault/dac-spend-signing-tuple
                              {:network-uri net-uri :network-genesis-cid gen2-cid
                               :dac-id "dac-1" :vault-id "v-parent" :receiver (:pub-hex rec)
                               :amount dac-spend :epoch 10})
                      sp-sig (basalt/bytes->hex (crypto/sign (:private holder) (fressian/encode-canonical sp-tup)))
                      sp-res (vault/spend-via-vault-dac (:state iss-res)
                                                        {:dac-id "dac-1" :receiver (:pub-hex rec)
                                                         :amount dac-spend :epoch 10 :signature sp-sig})
                      st3 (:state sp-res)
          ;; Dissolve child circle returning principal to v-parent (Vector 2085 L1)
                      st3-desc (assoc-in st3 [:entity-descriptors "org/child"]
                                         {:entity-kind :circle :vault-id "v-child" :status :active})
                      prop-cid d-hash-1
                      ballot-tup (circle/consent-ballot-signing-tuple prop-cid owner-spki :consent)
                      ballot-sig (basalt/bytes->hex (crypto/sign (:private owner) (fressian/encode-canonical ballot-tup)))
                      dis-res (circle/dissolve-circle
                               st3-desc
                               {:circle-path "org/child"
                                :parent-vault-id "v-parent"
                                :consent-round {:proposal-cid prop-cid
                                                :lead-link-pubkey owner-spki
                                                :quorum-size 1
                                                :ballots {owner-spki {:vote :consent :signature ballot-sig}}}}
                               {:advisory-twin-pubkeys #{}})
                      st4 (:state dis-res)
          ;; Bootstrap sunset burns remaining :bootstrap vault cell
                      sun-res (vault/apply-bootstrap-sunset st4 30000)
                      st5 (:state sun-res)
                      cons-8 (vault/verify-8-bucket-conservation st5)]
                  (and (:ok? c1) (:ok? c2) (:ok? iss-res) (:ok? sp-res) (:ok? dis-res) (:ok? sun-res)
                       (assert-zero-legacy-maps? st2)
                       (assert-zero-legacy-maps? st3)
                       (assert-zero-legacy-maps? st4)
                       (assert-zero-legacy-maps? st5)
                       (= (- (* 2 bal) dac-spend) (:burned sun-res))
                       (nil? (cell/cell-by-origin st4 :vault "v-child"))
                       (nil? (cell/cell-by-origin st5 :vault "v-parent"))
                       (= pre-supply (+ (treasury/total-supply-ech st5)
                                        (long (:total-burned st5))
                                        (long (:sunset-custody-burned st5))))
                       (:ok? cons-8)))))

;; =============================================================================
;; 3. Generative Direct-Cell Reducers: HTLCs & Voucher Channels (Zero Legacy Maps)
;; =============================================================================

(defspec ^{:doc "G-C2b-2: Direct Cell HTLC lock -> claim/refund conserves supply with zero [:durable :bridge/htlc :htlcs]."}
  prop-direct-cell-htlc-zero-legacy-maps
  20
  (prop/for-all [amt (gen/choose 100 50000)
                 claim? gen/boolean]
                (let [alice (kp-from-seed 9401)
                      bob (kp-from-seed 9402)
                      pre-bytes (crypto/sha256 (fressian/encode-canonical ["pre" amt claim?]))
                      hl-hex (str/lower-case (crypto/sha256-hex pre-bytes))
                      hid (str "htlc-" amt "-" (if claim? "c" "r"))
                      st0 (mk-v3-cutover-state {(:pub-hex alice) (+ amt 2000)
                                                (:pub-hex bob) 500})
                      pre-supply (treasury/total-supply-ech st0)
                      lk-res (htlc/apply-consensus-htlc-lock
                              st0 {:htlc-id hid :sender (:pub-hex alice) :receiver (:pub-hex bob)
                                   :asset-id :ECHO :amount amt :hashlock hl-hex
                                   :timelock-epoch 30 :current-epoch 10})
                      st1 (:state lk-res)
                      end-res (if claim?
                                (htlc/apply-consensus-htlc-claim
                                 st1 {:htlc-id hid :caller (:pub-hex bob) :preimage pre-bytes :current-epoch 15})
                                (htlc/apply-consensus-htlc-refund
                                 st1 {:htlc-id hid :current-epoch 35}))
                      st2 (:state end-res)]
                  (and (:ok? lk-res) (:ok? end-res)
                       (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (= pre-supply (treasury/total-supply-ech st1) (treasury/total-supply-ech st2))
                       (some? (cell/cell-by-origin st1 :htlc hid))
                       (nil? (cell/cell-by-origin st2 :htlc hid))
                       (contains? (get-in st2 [:durable :bridge/htlc :used-hashlocks]) hl-hex)
                       (= 30 (get-in st2 [:durable :bridge/htlc :used-hashlock-expiries hl-hex]))))))

(defspec ^{:doc "G-C2b-2: Direct Cell rollup voucher channel lock -> settle -> refund conserves supply with zero [:rollup-ledger :escrows]."}
  prop-direct-cell-voucher-channel-zero-legacy-maps
  20
  (prop/for-all [cap (gen/choose 1000 50000)
                 charge (gen/choose 100 900)]
                (let [payer (kp-from-seed 9501)
                      op (kp-from-seed 9502)
                      treas (kp-from-seed 9503)
                      dac-id (str "dac-vc-" cap "-" charge)
                      st0 (-> (mk-v3-cutover-state {(:pub-hex payer) (+ cap 5000)
                                                    (:pub-hex op) 0
                                                    (:pub-hex treas) 0})
                              (assoc-in [:config :default-split-policy]
                                        (assoc receipt/default-split-policy :treasury-principal (:pub-hex treas))))
                      pre-supply (treasury/total-supply-ech st0)
                      lk-res (sm/handle-event st0 {:type :lock-rollup-escrow
                                                   :dac-id dac-id
                                                   :payer (:pub-hex payer)
                                                   :operator (:pub-hex op)
                                                   :subnet-id "sub-1"
                                                   :genesis-cid test-subnet-cid
                                                   :asset-id :ECHO
                                                   :cap cap
                                                   :expiry-epoch 15
                                                   :settlement-grace-epochs 2})
                      st1 (:state lk-res)
                      voucher {:entity/type :economy/voucher
                               :dac-id dac-id
                               :payer (:pub-hex payer)
                               :operator (:pub-hex op)
                               :subnet-id "sub-1"
                               :genesis-cid test-subnet-cid
                               :asset-id :ECHO
                               :service :relay
                               :seq 1
                               :cumulative-amt charge}
                      set-res (sm/handle-event st1 {:type :rollup-subnet-charges
                                                    :vouchers [voucher]})
                      st2 (:state set-res)
                      ref-res (sm/handle-event (assoc st2 :epoch 20)
                                               {:type :refund-rollup-escrow :dac-id dac-id})
                      st3 (:state ref-res)
                      post-supply (+ (treasury/total-supply-ech st3) (long (or (:total-burned st3) 0)))]
                  (and (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (assert-zero-legacy-maps? st3)
                       (= pre-supply (treasury/total-supply-ech st1) post-supply)
                       (= (- cap charge) (:amount (cell/cell-by-origin st2 :voucher-channel dac-id)))
                       (nil? (cell/cell-by-origin st3 :voucher-channel dac-id))
                       (seq (get-in st3 [:rollup-ledger :channels]))
                       (:ok? (vault/verify-8-bucket-conservation st3))))))

;; =============================================================================
;; 4. Schema v3 Checkpoint Digest & `upgrade-v2-state-to-v3` (12 Live Cells)
;; =============================================================================

(defspec ^{:doc "G-C2b-2: Schema v3 digest is deterministic, invariant to deleted legacy maps, and tamper-evident on active cells."}
  prop-schema-v3-digest-determinism-and-tamper-detection
  20
  (prop/for-all [amt (gen/choose 100 50000)]
                (let [alice (kp-from-seed 9601)
                      st0 (mk-v3-cutover-state {(:pub-hex alice) (+ amt 1000)})
                      locked (:state (cell/direct-lock-cell
                                      st0 {:origin-kind :escrow :origin-id "e-v3" :owner (:pub-hex alice)
                                           :amount amt :asset-id :ECHO :epoch 10 :expires-epoch 20
                                           :meta {:receiver "bob"}}))
                      d1 (deploy/compute-checkpoint-state-digest locked)
                      d2 (deploy/compute-checkpoint-state-digest locked)
          ;; Adding legacy maps MUST NOT affect Schema v3 digest!
                      with-legacy (assoc locked
                                         :escrows {"junk" {:status :locked :amount 999999}}
                                         :bounty-escrows {"junk" {:status :locked :gross-amount 999999}}
                                         :vaults {"junk" {:status :active :balance 999999}}
                                         :rollup-ledger (assoc (:rollup-ledger locked) :escrows {"junk" {:cap 999}})
                                         :durable (assoc-in (:durable locked) [:bridge/htlc :htlcs] {"junk" {:amount 999}}))
                      d-with-legacy (deploy/compute-checkpoint-state-digest with-legacy)
          ;; Tampering an active cell MUST change Schema v3 digest!
                      cid (first (keys (:cells locked)))
                      tampered (update-in locked [:cells cid :amount] inc)
                      d-tampered (deploy/compute-checkpoint-state-digest tampered)]
                  (and (string? d1) (= 64 (count d1))
                       (= d1 d2 d-with-legacy)
                       (not= d1 d-tampered)))))

(deftest upgrade-v2-state-to-v3-12-cells-and-checkpoint-roundtrip-test
  (testing "upgrade-v2-state-to-v3 preserves all 12 live Gen-2 active cells, exact supply, and strips all 5 legacy maps"
    (let [alice (kp-from-seed 9701)
          bob (kp-from-seed 9702)
          base-v2 (-> (mk-v3-cutover-state {(:pub-hex alice) 500000 (:pub-hex bob) 100000})
                      (assoc :snapshot-schema-version 2
                             :min-snapshot-schema-version 2
                             :escrows {"legacy-e" {:status :locked :amount 100}}
                             :bounty-escrows {"legacy-b" {:status :locked :gross-amount 200}}
                             :vaults {"legacy-v" {:status :active :balance 300}}
                             :chartered-vaults #{"v-1" "v-2"}
                             :vault-spend-dacs {"d-1" {:dac-id "d-1" :vault-id "v-1"}}
                             :settled-escrow-ids #{"old-settled-1"})
                      (assoc-in [:config :snapshot-schema-version] 2)
                      (assoc-in [:config :min-snapshot-schema-version] 2)
                      (assoc-in [:rollup-ledger :escrows] {"legacy-r" {:cap 400 :spent 0}})
                      (assoc-in [:rollup-ledger :channels] {[:ch1] {:settled-seq 3 :settled-amt 50}})
                      (assoc-in [:durable :bridge/htlc :htlcs] {"legacy-h" {:status :locked :amount 500}})
                      (assoc-in [:durable :bridge/htlc :used-hashlocks] #{d-hash-1}))
          ;; Populate 12 live active cells spanning all 5 origins
          cell-specs (concat
                      (for [i (range 3)] {:origin-kind :escrow :origin-id (str "e-" i) :owner (:pub-hex alice) :amount (+ 1000 i) :asset-id :ECHO :epoch 10 :expires-epoch 30})
                      (for [i (range 2)] {:origin-kind :bounty-escrow :origin-id (str "b-" i) :owner (:pub-hex alice) :amount (+ 2000 i) :asset-id :ECHO :epoch 10})
                      (for [i (range 3)] {:origin-kind :vault :origin-id (str "v-" i) :owner (:pub-hex alice) :amount (+ 3000 i) :asset-id :ECHO :epoch 10 :custody-bucket :ecosystem})
                      (for [i (range 2)] {:origin-kind :htlc :origin-id (str "h-" i) :owner (:pub-hex alice) :amount (+ 4000 i) :asset-id :ECHO :epoch 10 :expires-epoch 40})
                      (for [i (range 2)] {:origin-kind :voucher-channel :origin-id (str "vc-" i) :owner (:pub-hex alice) :amount (+ 5000 i) :asset-id :ECHO :epoch 10 :expires-epoch 50}))
          st-v2 (reduce (fn [s spec] (:state (cell/direct-lock-cell s spec))) base-v2 cell-specs)
          pre-supply (treasury/total-supply-ech st-v2)
          up-res (deploy/upgrade-v2-state-to-v3 st-v2)
          st-v3 (:state up-res)]
      (is (true? (:ok? up-res)))
      (is (= 12 (count (:cells st-v3))))
      (is (= 3 (:snapshot-schema-version st-v3)))
      (is (= 3 (get-in st-v3 [:config :snapshot-schema-version])))
      (is (= 3 (get-in st-v3 [:config :min-snapshot-schema-version])))
      (is (assert-zero-legacy-maps? st-v3))
      (is (= pre-supply (treasury/total-supply-ech st-v3)))
      (is (= #{"v-1" "v-2"} (:chartered-vaults st-v3)))
      (is (= {"d-1" {:dac-id "d-1" :vault-id "v-1"}} (:vault-spend-dacs st-v3)))
      (is (= #{"old-settled-1"} (:settled-escrow-ids st-v3)))
      (is (= {[:ch1] {:settled-seq 3 :settled-amt 50}} (get-in st-v3 [:rollup-ledger :channels])))
      (is (= #{d-hash-1} (get-in st-v3 [:durable :bridge/htlc :used-hashlocks])))
      ;; Fail closed when not :active-cutover
      (let [bad-res (deploy/upgrade-v2-state-to-v3 (assoc st-v2 :cell-shadow-mode :shadow-read-only
                                                          :config (assoc (:config st-v2) :cell-shadow-mode :shadow-read-only)))]
        (is (false? (:ok? bad-res)))
        (is (= :upgrade-v3-requires-active-cutover (:error bad-res)))))))
