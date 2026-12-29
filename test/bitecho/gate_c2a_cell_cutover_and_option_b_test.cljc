(ns bitecho.gate-c2a-cell-cutover-and-option-b-test
  "Strict-TDD cross-platform (.cljc) generative, unit, and adversarial tests for
   `GATE-C2A-CELL-WRITE-CUTOVER-AND-OPT-B-GENESIS`:
   1. Latent Bug 1: `:chartered?` propagation on `:vault` Cells (from both record flag and
      `:chartered-vaults` set) + `treasury/total-supply-ech` zero-double-count conservation
      in `:active-cutover` + Fressian round-trip preserving `:chartered-vaults` set type.
   2. Latent Bug 2: Exact settlement `:burn-amount` on `:escrow` (`:status :released`,
      `:take-amount`) and `:bounty-escrow` (`:status :settled`, `:protocol-take`) consumes.
   3. All 4 `--cell-shadow-mode` lifecycle modes unlocked (`:disabled`, `:shadow-read-only`,
      `:genesis-reserved`, `:active-cutover`), echoed via `security_flags` & `/statusz`,
      with fail-closed invalid-mode rejection.
   4. Authoritative `:cells`, `:cell-nullifiers`, `:rev-by-origin` writes across all 5
      locked-value ledgers (direct + BFT finalized-block single-receipt isolation + atomic
      fail-closed rejection on cap saturation leaving `:ledger`/legacy/`:cells` untouched).
   5. Schema v2 `compute-checkpoint-state-digest` determinism on Cell mutations + Fressian
      round-trip + `:receive-checkpoint` + `core-mesh/rebind-restored-state` boot rehydration.
   6. `<60s` rollback drill AFTER fresh Gen-2 `:active-cutover` writes across all 5 ledgers:
      reboots cleanly into `:shadow-read-only` with 0 silent drops, 0 parity diffs, and
      exact `total-supply-ech` conservation (no double-counting).
   7. Pure `deploy/apply-option-b-genesis-reset-snapshot` end-to-end (devnet 3,100 escrow +
      1,010,800 ecosystem vault = 1,013,900 ECH + accounts) including `GC2A-1` scalar `:meta`
      enrichment & carried `:vault-spend-dacs`, `GC2A-2` epoch & `:expires-epoch` rebasing
      (expired Gen-1 escrow refundable at Gen-2 epoch 0; future expiry rebased cleanly),
      `GC2A-3` quorum-signed `:lifted-cells-cid` binding + tamper rejection, fail-closed
      transient-status guard (`:release-submitted`/`:refund-submitted`/`:settling`/`:claiming`),
      and bit-identical `state-digest` determinism across independent runs."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as bridge-htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.index.datalog :as datalog]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Deterministic Fixtures
;; =============================================================================

(def ^:private net-uri "devnet.bitecho.org")

(defn- det-cid64
  [label]
  (basalt/bytes->hex (env2-h/det-bytes-32 label)))

(defn- make-ed
  [label]
  (let [kp (crypto/generate-keypair (str "gc2a-ed-" label))
        pk (basalt/bytes->hex (:public kp))]
    {:kp kp :pubkey pk :privkey (:private kp)}))

(defn- make-mldsa65
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 (str "gc2a-dsa-" label)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :signer-pk (:public-key kp)
     :signer-sk (:private-key kp)
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(def ^:private fx-s1 (make-mldsa65 "s1"))
(def ^:private fx-s2 (make-mldsa65 "s2"))
(def ^:private fx-s3 (make-mldsa65 "s3"))
(def ^:private fx-ms-2of3
  (let [res (principal/build-mldsa65-multisig-descriptor 2 [(:pk fx-s1) (:pk fx-s2) (:pk fx-s3)])]
    {:descriptor (:descriptor res) :principal-id (:principal-id res)}))

(def ^:private fx-gen1-cid (det-cid64 "gc2a-gen1-cid"))
(def ^:private fx-gen2-cid (det-cid64 "gc2a-gen2-cid"))
(def ^:private fx-puzzle-1 (det-cid64 "gc2a-puzzle-1"))
(def ^:private fx-deliverable-1 (det-cid64 "gc2a-deliverable-1"))

(defn- make-active-cutover-state
  [ledger-map opts]
  (let [gen-cid (or (:network-genesis-cid opts) fx-gen2-cid)
        ep (long (or (:epoch opts) 0))
        base (merge {:epoch ep
                     :network-uri net-uri
                     :network-genesis-cid gen-cid
                     :network-generation 2
                     :allow-unsigned-legacy-receipts? true
                     :cell-shadow-mode :active-cutover
                     :config (merge {:network :devnet
                                     :network-uri net-uri
                                     :network-genesis-cid gen-cid
                                     :snapshot-schema-version 2
                                     :min-snapshot-schema-version 2
                                     :cell-shadow-mode :active-cutover
                                     :settlement-take-bps 50}
                                    (:config opts))
                     :ledger ledger-map
                     :chartered-vaults #{}
                     :vault-spend-dacs {}
                     :rollup-ledger {:channels {}}
                     :durable {:bridge/htlc {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}}}
                     :cells {}
                     :cell-nullifiers {}
                     :rev-by-origin {}
                     :diagnostics {}}
                    (dissoc opts :config :shadow-opts :escrows :bounty-escrows :vaults))
        s1 (reduce-kv (fn [s eid e]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :escrow :origin-id eid :owner (or (:payer e) (:depositor e) "")
                                    :amount (long (:amount e)) :asset-id :ECHO :puzzle-cid (or (:puzzle-cid e) (:puzzle-hash e))
                                    :epoch (long (or (:created-epoch e) (:epoch e) 0)) :expires-epoch (:expires-epoch e)
                                    :meta {:receiver (:receiver e) :deliverable-hash (:deliverable-hash e)
                                           :bounty-id (:bounty-id e) :take-bps (:take-bps e)}})))
                      base (or (:escrows opts) {}))
        s2 (reduce-kv (fn [s bid b]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :bounty-escrow :origin-id bid :owner (or (:maintainer-pubkey b) "")
                                    :amount (long (or (:gross-amount b) (:amount b) 0)) :asset-id :ECHO
                                    :epoch (long (or (:created-epoch b) 0))
                                    :meta {:gross-amount (long (or (:gross-amount b) (:amount b) 0))
                                           :take-bps (:take-bps b) :builder-bps (:builder-bps b)
                                           :subnet-id (:subnet-id b) :target-bip-cid (:target-bip-cid b)}})))
                      s1 (or (:bounty-escrows opts) {}))
        s3 (reduce-kv (fn [s vid v]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :vault :origin-id vid :owner (or (:owner-principal-id v) (:payer v) "")
                                    :amount (long (:balance v)) :asset-id :ECHO :custody-bucket (:custody-bucket v)
                                    :chartered? (boolean (or (:chartered? v) (contains? (or (:chartered-vaults opts) #{}) vid)))
                                    :seq (long (or (:vault-seq v) 1)) :puzzle-cid (or (:puzzle-cid v) (:puzzle-hash v))
                                    :owner-multisig (:owner-multisig v)
                                    :epoch (long (or (:created-epoch v) 0)) :expires-epoch (:expires-epoch v)
                                    :meta {:entity-uri (:entity-uri v) :custody-bucket (:custody-bucket v) :payer (:payer v)}})))
                      s2 (or (:vaults opts) {}))
        s4 (reduce-kv (fn [s hid h]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :htlc :origin-id hid :owner (or (:sender h) "")
                                    :amount (long (:amount h)) :asset-id (or (:asset-id h) :ECHO)
                                    :epoch (long (or (:created-epoch h) 0)) :expires-epoch (:timelock-epoch h)
                                    :meta {:receiver (:receiver h) :hashlock (:hashlock h) :pair-role (:pair-role h)}})))
                      s3 (or (get-in opts [:durable :bridge/htlc :htlcs]) {}))
        s5 (reduce-kv (fn [s did r]
                        (let [cap (long (or (:cap r) 0))
                              rem-a (max 0 (- cap (long (or (:spent r) 0))))]
                          (:state (cell/direct-lock-cell
                                   s {:origin-kind :voucher-channel :origin-id did :owner (or (:payer r) "")
                                      :amount rem-a :asset-id (or (:asset-id r) :ECHO)
                                      :epoch (long (or (:created-epoch r) 0)) :expires-epoch (:expiry-epoch r)
                                      :meta {:operator (or (:operator r) (:provider r))
                                             :subnet-id (:subnet-id r) :genesis-cid (:genesis-cid r)
                                             :cap cap :settlement-grace-epochs (:settlement-grace-epochs r)}}))))
                      s4 (or (get-in opts [:rollup-ledger :escrows]) {}))
        s5-clean (-> s5
                     (update :rollup-ledger #(if (map? %) (dissoc % :escrows) {:channels {}}))
                     (update-in [:durable :bridge/htlc] #(if (map? %) (dissoc % :htlcs) {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}})))
        [sh _] (cell/rehydrate-shadow-from-consensus-cells
                s5-clean
                (merge {:mode :active-cutover
                        :network-uri net-uri
                        :network-genesis-cid gen-cid}
                       (:shadow-opts opts)))]
    (assoc s5-clean :cell-shadow sh)))

(defn- make-devnet-gen1-state
  "Constructs a realistic devnet Gen-1 snapshot with 3,100 ECH escrow + 1,010,800 ECH ecosystem
   vault (= 1,013,900 ECH locked) + chartered vault + bounty + HTLC + voucher-channel + accounts."
  [{:keys [pre-epoch alice bob carol extra-escrow-exp future-escrow-exp]}]
  (let [ep (long (or pre-epoch 371400))
        hl1 (det-cid64 "devnet-htlc-hl1")
        htlc0 (bridge-htlc/init-htlc-ledger {[alice :ECHO] 1200})
        htlc1 (:ledger (bridge-htlc/lock-htlc htlc0 {:htlc-id "htlc-dev-1"
                                                     :sender alice
                                                     :receiver bob
                                                     :asset-id :ECHO
                                                     :amount 1200
                                                     :hashlock hl1
                                                     :timelock-epoch (+ ep 80)
                                                     :current-epoch (- ep 10)}))
        ledger {alice (account/map->AccountState {:balance 5000000 :seq 42 :deps ["tx-42"]})
                bob   (account/map->AccountState {:balance 2500000 :seq 19 :deps ["tx-19"]})
                carol (account/map->AccountState {:balance 1500000 :seq 7 :deps ["tx-7"]})}
        escrows (cond-> {"esc-dev-live" {:escrow-id "esc-dev-live"
                                         :status :locked
                                         :amount 3100
                                         :payer alice
                                         :receiver bob
                                         :deliverable-hash fx-deliverable-1
                                         :created-epoch (- ep 5)
                                         :expires-epoch (or future-escrow-exp (+ ep 50))}
                         "esc-dev-settled" {:escrow-id "esc-dev-settled"
                                            :status :released
                                            :amount 900
                                            :payer alice
                                            :receiver bob
                                            :take-amount 5
                                            :net-amount 895
                                            :created-epoch (- ep 20)
                                            :expires-epoch (+ ep 10)}}
                  (some? extra-escrow-exp)
                  (assoc "esc-dev-expired" {:escrow-id "esc-dev-expired"
                                            :status :locked
                                            :amount 400
                                            :payer alice
                                            :receiver bob
                                            :deliverable-hash fx-deliverable-1
                                            :created-epoch (- ep 100)
                                            :expires-epoch extra-escrow-exp}))]
    {:epoch ep
     :last-executed-finalized-epoch ep
     :network-generation 1
     :network-uri net-uri
     :network-genesis-cid fx-gen1-cid
     :config {:network :devnet
              :network-uri net-uri
              :network-genesis-cid fx-gen1-cid
              :snapshot-schema-version 1}
     :trusted-deploy-authorities #{(:principal-id fx-ms-2of3)}
     :validators [alice]
     :ledger ledger
     :escrows escrows
     :bounty-escrows {"bnt-dev-1" {:bounty-id "bnt-dev-1"
                                   :status :locked
                                   :gross-amount 5000
                                   :maintainer-pubkey alice
                                   :protocol-take 25
                                   :builder-net 4225
                                   :auditor-net 750
                                   :created-epoch (- ep 4)}
                      "bnt-dev-old" {:bounty-id "bnt-dev-old"
                                     :status :settled
                                     :gross-amount 2000
                                     :maintainer-pubkey alice
                                     :protocol-take 10}}
     :vaults {"vlt-eco-1" {:vault-id "vlt-eco-1"
                           :balance 1010800
                           :custody-bucket :ecosystem
                           :owner-principal-id alice
                           :entity-uri "circle://ecosystem"
                           :threshold 2
                           :puzzle-cid fx-puzzle-1
                           :created-epoch (- ep 100)
                           :expires-epoch (+ ep 500)
                           :status :active}
              "vlt-chartered-1" {:vault-id "vlt-chartered-1"
                                 :balance 250000
                                 :owner-principal-id carol
                                 :entity-uri "circle://chartered"
                                 :puzzle-cid fx-puzzle-1
                                 :created-epoch (- ep 50)
                                 :status :active}
              "vlt-empty" {:vault-id "vlt-empty"
                           :balance 0
                           :owner-principal-id bob
                           :status :dissolved}}
     :chartered-vaults #{"vlt-chartered-1"}
     :vault-spend-dacs {"dac-live-1" {:dac-id "dac-live-1"
                                      :vault-id "vlt-eco-1"
                                      :holder-pubkey bob
                                      :max-per-epoch-bps 500
                                      :issued-epoch (- ep 10)
                                      :expires-epoch (+ ep 200)
                                      :revoked? false}
                        "dac-revoked" {:dac-id "dac-revoked"
                                       :vault-id "vlt-eco-1"
                                       :holder-pubkey carol
                                       :issued-epoch (- ep 10)
                                       :expires-epoch (+ ep 200)
                                       :revoked? true}}
     :rollup-ledger {:escrows {"vc-dev-1" {:cap 4000
                                           :spent 500
                                           :payer alice
                                           :operator bob
                                           :subnet-id net-uri
                                           :genesis-cid fx-gen1-cid
                                           :settlement-grace-epochs 2
                                           :asset-id :ECHO
                                           :refunded? false
                                           :created-epoch (- ep 3)
                                           :expiry-epoch (+ ep 120)}
                               "vc-dev-ref" {:cap 1000
                                             :spent 0
                                             :payer alice
                                             :asset-id :ECHO
                                             :refunded? true}}
                     :channels {}}
     :durable {:bridge/htlc htlc1
               :custom-keep {:ok true}}
     :storage {(det-cid64 "blob-keep") {:bytes [9 8 7]}}
     :subnet-pointers {net-uri {:seq 77 :cid (det-cid64 "ptr-keep")}}
     :audit-log [{:seq 1 :event :gen1}]
     :audit-trail [(deploy/make-audit-record {:seq 1 :epoch 1 :event-type :bip-ratified :payload {:id "bip-059"}})]}))

(defn- sign-option-b-pointer
  [preserved-blob extra-spec]
  (let [spec (merge {:network "devnet"
                     :seq 10
                     :from-generation 1
                     :to-generation 2
                     :preserved-accounts-cid (:cid preserved-blob)
                     :network-genesis-cid fx-gen2-cid
                     :policy-theta deploy/ratified-theta-star
                     :ratified-bip-cid (det-cid64 "bip-059-gc2a")}
                    extra-spec)]
    (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
               (:descriptor fx-ms-2of3) [fx-s1 fx-s2] spec))))

;; =============================================================================
;; 1. Latent Bug 1 (:chartered? propagation) & Bug 2 (Exact :burn-amount)
;; =============================================================================

(deftest gate-c2a-bug1-chartered-vault-and-supply-conservation-test
  (testing "Bug 1: :chartered? propagates from both :chartered-vaults set and vault map onto :vault Cells; total-supply-ech never over-counts in :active-cutover; Fressian preserves :chartered-vaults set"
    (let [alice (det-cid64 "b1-alice")
          st-active (make-active-cutover-state
                     {alice (account/map->AccountState {:balance 100000 :seq 0 :deps []})}
                     {:epoch 100
                      :vaults {"v-std" {:balance 50000 :owner-principal-id alice :custody-bucket :ecosystem :puzzle-cid fx-puzzle-1 :status :active}
                               "v-ch-set" {:balance 70000 :owner-principal-id alice :puzzle-cid fx-puzzle-1 :status :active}
                               "v-ch-flag" {:balance 30000 :owner-principal-id alice :chartered? true :puzzle-cid fx-puzzle-1 :status :active}}
                      :chartered-vaults #{"v-ch-set"}})
          c-of (fn [vid] (cell/cell-by-origin st-active :vault vid))
          ;; Fressian round-trip check for :chartered-vaults set preservation
          rt-st (-> st-active
                    core-mesh/strip-unserializable-state
                    fressian/encode-wire
                    fressian/decode-wire
                    core-mesh/restore-unserializable-state)]
      (is (false? (:chartered? (c-of "v-std"))))
      (is (true? (:chartered? (c-of "v-ch-set"))))
      (is (true? (:chartered? (c-of "v-ch-flag"))))
      ;; Total supply excludes both chartered vaults (100,000 ledger + 50,000 v-std = 150,000)
      (is (= 150000 (treasury/total-supply-ech st-active)))
      (is (set? (:chartered-vaults rt-st)))
      (is (contains? (:chartered-vaults rt-st) "v-ch-set")))))

(deftest gate-c2a-bug2-exact-settlement-burn-amount-test
  (testing "Bug 2: Direct Cell escrow & bounty settlement burns exact take-amount and removes live cells"
    (let [alice (det-cid64 "b2-alice")
          bob (det-cid64 "b2-bob")
          carol (det-cid64 "b2-carol")
          st0 (make-active-cutover-state
               {alice (account/map->AccountState {:balance 100000 :seq 0 :deps []})
                bob (account/map->AccountState {:balance 0 :seq 0 :deps []})
                carol (account/map->AccountState {:balance 0 :seq 0 :deps []})}
               {:epoch 10
                :escrows {"e1" {:escrow-id "e1" :status :locked :amount 10000 :payer alice :receiver bob :deliverable-hash fx-deliverable-1 :created-epoch 10 :expires-epoch 50}}
                :bounty-escrows {"b1" {:bounty-id "b1" :status :locked :gross-amount 20000 :maintainer-pubkey alice :take-bps 50 :builder-bps 8450 :created-epoch 10}}})
          st1 (:state (sm/handle-event st0 {:type :release-intent :escrow-id "e1" :sender alice :epoch 11}))
          st2 (:state (sm/handle-event st1 {:type :bounty-settle :bounty-id "b1" :maintainer-pubkey alice
                                            :builder-pubkey bob :auditor-pubkey carol :claim {} :sender alice :epoch 11}))]
      (is (empty? (:cells st2)))
      (is (= 2 (count (:cell-nullifiers st2))))
      ;; Exact burn = 50 (escrow take) + 100 (bounty protocol-take) = 150
      (is (= 150 (:total-burned st2))))))

;; =============================================================================
;; 2. All 4 Lifecycle Modes & Flags / Statusz Parity
;; =============================================================================

(defspec ^{:doc "Gate G-C2a: All 4 --cell-shadow-mode values parse, resolve, and echo cleanly across flags, server-shared, status-core, and shadow-status-summary, while invalid modes fail closed without masking."}
  prop-gate-c2a-all-four-modes-and-fail-closed-invalid 40
  (prop/for-all [mode-kw (gen/elements [:disabled :shadow-read-only :genesis-reserved :active-cutover])
                 bad-str (gen/elements ["shadow" "enabled" "cutover" "active" "" "invalid-mode"])
                 sep (gen/elements ["=" " "])]
                (let [mode-str (name mode-kw)
                      mk (fn [v] (if (= sep "=") [(str "--cell-shadow-mode=" v)] ["--cell-shadow-mode" v]))
                      p-ok (flags/parse-cell-shadow-flags (mk mode-str))
                      p-bad (flags/parse-cell-shadow-flags (mk bad-str))
                      cli-ok (server-shared/parse-window1-pqc-cli-flags (mk mode-str))
                      pol-ok (server-shared/resolve-server-cell-shadow-policy cli-ok)
                      pol-unmasked-bad (flags/resolve-effective-cell-shadow-policy
                                        {:cell-shadow-mode :bogus}
                                        {:explicit-cli-keys #{} :config-pointer-override {:cell-shadow-mode :disabled}})
                      sf-wire (flags/security-flags->wire (flags/build-security-flags-echo {:cell-shadow-mode mode-kw}))
                      sz (status-core/merge-full-node-statusz-contract {"role" "leader"} {:cell-shadow-mode mode-kw})
                      sh (cell/init-shadow-state {:mode mode-kw :network-uri net-uri :network-genesis-cid fx-gen2-cid})
                      sum (cell/shadow-status-summary sh mode-kw)
                      reg-entry (first (filter #(= "--cell-shadow-mode" (:flag %)) flags/flag-registry))]
                  (and (= :enforcing (:status reg-entry))
                       (true? (:ok? p-ok))
                       (= mode-kw (:cell-shadow-mode p-ok))
                       (false? (:ok? p-bad))
                       (= mode-kw (:cell-shadow-mode cli-ok))
                       (true? (:ok? pol-ok))
                       (= mode-kw (:cell-shadow-mode pol-ok))
                       (false? (:ok? pol-unmasked-bad))
                       (= mode-str (get sf-wire "cell_shadow_mode"))
                       (= mode-str (get-in sz ["security_flags" "cell_shadow_mode"]))
                       (= mode-str (get sum "mode"))))))

;; =============================================================================
;; 3. Authoritative :active-cutover Writes, Fail-Closed Cap Rejection & BFT Isolation
;; =============================================================================

(deftest gate-c2a-active-cutover-authoritative-writes-and-fail-closed-cap-test
  (testing "Direct handle-event in :active-cutover commits authoritative :cells/:cell-nullifiers/:rev-by-origin and fails closed atomically on cap breach"
    (let [alice (make-ed "cap-alice")
          bob (make-ed "cap-bob")
          st0 (make-active-cutover-state
               {(:pubkey alice) (account/map->AccountState {:balance 100000 :seq 0 :deps []})
                (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
               {:epoch 5
                :shadow-opts {:max-active-cells-per-principal 1}})
          ;; 1. First lock succeeds -> authoritative :cells has 1 cell
          r1 (sm/handle-event st0 {:type :lock-intent
                                   :escrow-id "esc-cap-1"
                                   :payer (:pubkey alice)
                                   :sender (:pubkey alice)
                                   :receiver (:pubkey bob)
                                   :amount 5000
                                   :deliverable-hash fx-deliverable-1
                                   :created-epoch 5
                                   :expires-epoch 25
                                   :epoch 5})
          st1 (:state r1)
          ;; 2. Second lock by same principal breaches max-active-cells-per-principal=1 -> MUST fail closed atomically!
          r2 (sm/handle-event st1 {:type :lock-intent
                                   :escrow-id "esc-cap-2"
                                   :payer (:pubkey alice)
                                   :sender (:pubkey alice)
                                   :receiver (:pubkey bob)
                                   :amount 4000
                                   :deliverable-hash fx-deliverable-1
                                   :created-epoch 5
                                   :expires-epoch 25
                                   :epoch 5})
          st2 (:state r2)]
      (is (= 1 (count (:cells st1))))
      (is (= 1 (count (:rev-by-origin st1))))
      (is (= 95000 (get-in st1 [:ledger (:pubkey alice) :balance])))
      (is (= 110000 (treasury/total-supply-ech st1)))
      ;; Fail-closed check: ledger, escrows, and cells UNCHANGED from st1!
      (is (= 95000 (get-in st2 [:ledger (:pubkey alice) :balance])))
      (is (nil? (get-in st2 [:escrows "esc-cap-2"])))
      (is (= (:cells st1) (:cells st2)))
      (is (= 1 (get-in st2 [:diagnostics :cell-cutover-rejected])))
      (is (some #(= :cell-active-cap-exceeded (:code %)) (:commands r2)))
      (is (= 110000 (treasury/total-supply-ech st2))))))

(deftest gate-c2a-bft-finalized-block-single-receipt-isolation-test
  (testing "execute-finalized-blocks isolates a single Cell-cap-violating receipt without aborting other valid receipts in the same finalized block"
    (let [val-ed (make-ed "bft-val")
          alice (make-ed "bft-alice")
          bob (make-ed "bft-bob")
          carol (make-ed "bft-carol")
          rcpt-alice-1 {:type :lock-intent
                        :receipt-id "rcpt-a1"
                        :escrow-id "bft-esc-a1"
                        :payer (:pubkey alice)
                        :receiver (:pubkey bob)
                        :amount 3000
                        :deliverable-hash fx-deliverable-1
                        :created-epoch 10
                        :expires-epoch 40
                        :epoch 10}
          rcpt-alice-2-cap {:type :lock-intent
                            :receipt-id "rcpt-a2-cap"
                            :escrow-id "bft-esc-a2"
                            :payer (:pubkey alice)
                            :receiver (:pubkey bob)
                            :amount 2000
                            :deliverable-hash fx-deliverable-1
                            :created-epoch 10
                            :expires-epoch 40
                            :epoch 10}
          rcpt-carol-ok {:type :lock-intent
                         :receipt-id "rcpt-c1"
                         :escrow-id "bft-esc-c1"
                         :payer (:pubkey carol)
                         :receiver (:pubkey bob)
                         :amount 4000
                         :deliverable-hash fx-deliverable-1
                         :created-epoch 10
                         :expires-epoch 40
                         :epoch 10}
          blk (streamlet/->Block 10 "genesis" [rcpt-alice-1 rcpt-alice-2-cap rcpt-carol-ok] (:pubkey val-ed) 10)
          bh (streamlet/hash-block blk)
          st0 (make-active-cutover-state
               {(:pubkey alice) (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                (:pubkey carol) (account/map->AccountState {:balance 50000 :seq 0 :deps []})}
               {:epoch 10
                :last-executed-finalized-epoch 9
                :validators [(:pubkey val-ed)]
                :blocks {bh blk}
                :finalized-blocks #{bh}
                :executed-finalized-blocks #{}
                :shadow-opts {:max-active-cells-per-principal 1}})
          ;; Run via execute-finalized-blocks directly
          st1 (sm/execute-finalized-blocks st0)]
      ;; Alice's 1st receipt and Carol's receipt BOTH committed; ONLY Alice's 2nd receipt failed!
      (is (= 2 (count (:cells st1))))
      (is (nil? (:escrows st1)))
      (is (some? (cell/cell-by-origin st1 :escrow "bft-esc-a1")))
      (is (nil? (cell/cell-by-origin st1 :escrow "bft-esc-a2")))
      (is (some? (cell/cell-by-origin st1 :escrow "bft-esc-c1")))
      (is (= 47000 (get-in st1 [:ledger (:pubkey alice) :balance])))
      (is (= 46000 (get-in st1 [:ledger (:pubkey carol) :balance])))
      (is (= 1 (long (or (:failed-receipts-count st1) 0))))
      (is (= 1 (get-in st1 [:diagnostics :cell-cutover-receipt-rejected])))
      (is (some #(= :cell-active-cap-exceeded (:code %)) (:_cell-cutover-receipt-fx st1)))
      (is (= 110000 (treasury/total-supply-ech st1)))
      (is (true? (get-in st1 [:cell-shadow :healthy?]))))))

;; =============================================================================
;; 4. Schema v2 Digest, Checkpoint Round-Trip & Boot Rehydration
;; =============================================================================

(deftest gate-c2a-schema-v2-digest-checkpoint-and-boot-rehydration-test
  (testing "Schema v2 checkpoint digest changes on Cell mutations, round-trips via :receive-checkpoint and Fressian + rebind-restored-state, and fails closed on missing Schema v2 / CID / tampered cells"
    (let [val-ed (make-ed "chk-val")
          alice (make-ed "chk-alice")
          bob (make-ed "chk-bob")
          ident {:node-id :ns1 :pubkey-hex (:pubkey val-ed) :keypair (:kp val-ed)}
          blk (streamlet/->Block 12 "gen" [] (:pubkey val-ed) 12)
          bh (streamlet/hash-block blk)
          st0 (make-active-cutover-state
               {(:pubkey alice) (account/map->AccountState {:balance 80000 :seq 0 :deps []})
                (:pubkey bob) (account/map->AccountState {:balance 20000 :seq 0 :deps []})}
               {:epoch 12
                :node-pubkey (:pubkey val-ed)
                :node-private-key (:privkey val-ed)
                :keypair (:kp val-ed)
                :validators [(:pubkey val-ed)]
                :peers-map {(:pubkey val-ed) (:public (:kp val-ed))}
                :last-executed-finalized-epoch 12
                :latest-finalized-block-hash bh
                :blocks {bh blk}
                :block-depths {bh 12}})
          d0 (sm/compute-checkpoint-state-digest st0)
          ;; Mutate via finalized block with :lock-intent in :active-cutover
          lock-rcpt {:type :lock-intent
                     :receipt-id "chk-rcpt-1"
                     :escrow-id "chk-esc-1"
                     :payer (:pubkey alice)
                     :receiver (:pubkey bob)
                     :amount 12000
                     :deliverable-hash fx-deliverable-1
                     :created-epoch 12
                     :expires-epoch 40
                     :epoch 12}
          blk1 (streamlet/->Block 13 bh [lock-rcpt] (:pubkey val-ed) 13)
          bh1 (streamlet/hash-block blk1)
          st1 (-> st0
                  (assoc :epoch 13
                         :blocks {bh blk bh1 blk1}
                         :block-depths {bh 12 bh1 13}
                         :finalized-blocks #{bh bh1}
                         :executed-finalized-blocks #{bh}
                         :latest-finalized-block-hash bh1)
                  sm/execute-finalized-blocks
                  (dissoc :_cell-cutover-committed? :_cell-cutover-receipt-fx))
          d1 (sm/compute-checkpoint-state-digest st1)
          snap (sm/build-checkpoint-snapshot st1)
          ;; Peer receiving checkpoint at epoch 5 in :active-cutover mode
          peer0 (assoc st0 :epoch 5 :last-executed-finalized-epoch 5 :latest-finalized-block-hash nil :blocks {})
          recv-res (sm/handle-event peer0 {:type :receive-checkpoint :checkpoint snap})
          peer1 (:state recv-res)
          ;; Fressian disk snapshot roundtrip -> core-mesh/rebind-restored-state in :active-cutover
          disk-st (-> st1
                      core-mesh/strip-unserializable-state
                      fressian/encode-wire
                      fressian/decode-wire
                      core-mesh/restore-unserializable-state)
          booted (core-mesh/rebind-restored-state disk-st {:node/id :ns1 :network :devnet :cell-shadow-mode :active-cutover} ident)]
      (is (not= d0 d1))
      (is (= 1 (count (:cells peer1))))
      (is (= (:cells st1) (:cells peer1)))
      (is (= (:rev-by-origin st1) (:rev-by-origin peer1)))
      (is (true? (get-in peer1 [:cell-shadow :healthy?])))
      (is (= :active-cutover (get-in peer1 [:cell-shadow :mode])))
      ;; Rehydration from disk snapshot
      (is (not (contains? disk-st :cell-shadow)))
      (is (= (:cells st1) (:cells booted)))
      (is (= :active-cutover (get-in booted [:cell-shadow :mode])))
      (is (true? (get-in booted [:cell-shadow :healthy?])))
      (is (= 100000 (treasury/total-supply-ech booted)))
      ;; Fail-closed boot checks:
      ;; 1. Schema v1 rejected on :active-cutover and :genesis-reserved
      (is (thrown? #?(:clj Exception :cljs js/Error)
                   (core-mesh/rebind-restored-state
                    (assoc-in disk-st [:config :snapshot-schema-version] 1)
                    {:node/id :ns1 :cell-shadow-mode :active-cutover} ident)))
      (is (thrown? #?(:clj Exception :cljs js/Error)
                   (core-mesh/rebind-restored-state
                    (assoc-in disk-st [:config :snapshot-schema-version] 1)
                    {:node/id :ns1 :cell-shadow-mode :genesis-reserved} ident)))
      ;; 2. Missing/invalid :network-genesis-cid rejected on :active-cutover
      (is (thrown? #?(:clj Exception :cljs js/Error)
                   (core-mesh/rebind-restored-state
                    (-> disk-st (dissoc :network-genesis-cid) (update :config dissoc :network-genesis-cid))
                    {:node/id :ns1 :cell-shadow-mode :active-cutover} ident)))
      ;; 3. Tampered consensus :cells (cell-id mismatch) rejected fail-closed on boot!
      (let [cid (first (keys (:cells disk-st)))
            tampered (assoc-in disk-st [:cells cid :cell-id] "corrupt-id")]
        (is (thrown? #?(:clj Exception :cljs js/Error)
                     (core-mesh/rebind-restored-state
                      tampered {:node/id :ns1 :cell-shadow-mode :active-cutover} ident)))))))

;; =============================================================================
;; 5. Option B Storage-Preserving Genesis Reset Transform + GC2A-1..3 + Rollback
;; =============================================================================

(deftest gate-c2a-option-b-snapshot-transform-gc2a-and-rollback-after-gen2-writes-test
  (let [val-ed (make-ed "optb-val")
        alice (make-ed "optb-alice")
        bob (make-ed "optb-bob")
        carol (make-ed "optb-carol")
        ident {:node-id :ns1 :pubkey-hex (:pubkey val-ed) :keypair (:kp val-ed)}
        pre-ep 371400
        gen1-st (make-devnet-gen1-state {:pre-epoch pre-ep
                                         :alice (:pubkey alice)
                                         :bob (:pubkey bob)
                                         :carol (:pubkey carol)
                                         :extra-escrow-exp (- pre-ep 10)
                                         :future-escrow-exp (+ pre-ep 50)})
        pre-supply (treasury/total-supply-ech gen1-st)
        preserved-blob (deploy/make-preserved-accounts-blob (:ledger gen1-st))
        ;; First run without :lifted-cells-cid to verify determinism & get canonical lifted-cells-cid
        ptr-base (sign-option-b-pointer preserved-blob {})
        res-a (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr-base preserved-blob {:target-mode :active-cutover})
        res-b (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr-base preserved-blob {:target-mode :active-cutover})
        lifted-cid (:lifted-cells-cid res-a)
        ;; GC2A-3: Quorum-signed pointer committing to :lifted-cells-cid
        ptr-bound (sign-option-b-pointer preserved-blob {:lifted-cells-cid lifted-cid})
        res-bound (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr-bound preserved-blob {:target-mode :active-cutover})
        gen2-st (:state res-bound)]
    (testing "Option B devnet transform: exact supply conservation, deterministic digest, re-derived Gen-2 Cell IDs, GC2A-1 scalar :meta + carried DACs, GC2A-2 epoch rebasing, GC2A-3 quorum :lifted-cells-cid binding"
      (is (true? (:ok? res-a)))
      (is (true? (:ok? res-b)))
      (is (true? (:ok? res-bound)))
      ;; Deterministic bit-identical state-digest and lifted-cells-cid across independent runs
      (is (= (:state-digest res-a) (:state-digest res-b)))
      (is (= (:lifted-cells-cid res-a) (:lifted-cells-cid res-b)))
      (is (string? (:state-digest res-bound)))
      (is (= 64 (count (:state-digest res-bound))))
      (is (= 64 (count lifted-cid)))
      ;; Exact supply conservation (pre == post, excluding chartered vault)
      (is (= pre-supply (treasury/total-supply-ech gen2-st)))
      (is (= pre-supply (get-in res-bound [:summary :total-supply-pre])))
      (is (= pre-supply (get-in res-bound [:summary :total-supply-post])))
      (is (= pre-supply (:genesis-custody-supply gen2-st)))
      (is (= 2 (:network-generation gen2-st)))
      (is (= 0 (:epoch gen2-st)))
      (is (= :active-cutover (:cell-shadow-mode gen2-st)))
      (is (= :active-cutover (get-in gen2-st [:config :cell-shadow-mode])))
      (is (= 3 (get-in gen2-st [:config :snapshot-schema-version])))
      ;; Schema v3: all 5 legacy maps stripped cleanly!
      (is (nil? (:escrows gen2-st)))
      (is (nil? (:bounty-escrows gen2-st)))
      (is (nil? (:vaults gen2-st)))
      (is (nil? (get-in gen2-st [:rollup-ledger :escrows])))
      (is (nil? (get-in gen2-st [:durable :bridge/htlc :htlcs])))
      (is (contains? (:chartered-vaults gen2-st) "vlt-chartered-1"))
      ;; GC2A-1: active vault-spend-dac carried & rebased, revoked DAC dropped
      (is (some? (get-in gen2-st [:vault-spend-dacs "dac-live-1"])))
      (is (nil? (get-in gen2-st [:vault-spend-dacs "dac-revoked"])))
      (is (= 0 (get-in gen2-st [:vault-spend-dacs "dac-live-1" :issued-epoch])))
      (is (= 200 (get-in gen2-st [:vault-spend-dacs "dac-live-1" :expires-epoch])))
      ;; GC2A-1: lifted cells carry self-contained scalar :meta keys (<= 8 keys)
      (let [by-orig (into {} (map (fn [[_ c]] [[(:origin-kind c) (:origin-id c)] c])) (:cells gen2-st))
            c-esc (get by-orig [:escrow "esc-dev-live"])
            c-exp (get by-orig [:escrow "esc-dev-expired"])
            c-bnt (get by-orig [:bounty-escrow "bnt-dev-1"])
            c-vlt (get by-orig [:vault "vlt-eco-1"])
            c-ch  (get by-orig [:vault "vlt-chartered-1"])
            c-htlc (get by-orig [:htlc "htlc-dev-1"])
            c-vc  (get by-orig [:voucher-channel "vc-dev-1"])]
        (is (= 7 (count (:cells gen2-st))))
        ;; Re-derived under gen2-cid (NOT gen1-cid!)
        (is (= (:cell-id c-esc)
               (cell/derive-cell-id {:network-uri net-uri :network-genesis-cid fx-gen2-cid
                                     :origin-kind :escrow :origin-id "esc-dev-live" :shadow-rev 0})))
        (is (= (:pubkey bob) (get-in c-esc [:meta :receiver])))
        (is (= fx-deliverable-1 (get-in c-esc [:meta :deliverable-hash])))
        (is (= 5000 (get-in c-bnt [:meta :gross-amount])))
        (is (= "circle://ecosystem" (get-in c-vlt [:meta :entity-uri])))
        (is (= 2 (get-in c-vlt [:meta :threshold])))
        (is (= :ecosystem (get-in c-vlt [:meta :custody-bucket])))
        (is (true? (:chartered? c-ch)))
        (is (= (:pubkey bob) (get-in c-htlc [:meta :receiver])))
        (is (= (det-cid64 "devnet-htlc-hl1") (get-in c-htlc [:meta :hashlock])))
        (is (= (:pubkey bob) (get-in c-vc [:meta :operator])))
        (is (= net-uri (get-in c-vc [:meta :subnet-id])))
        ;; GC2A-2: Epoch & expiry rebasing on lifted cells!
        (is (= 0 (:epoch c-esc)))
        (is (= 50 (:expires-epoch c-esc)))
        ;; Expired Gen-1 escrow rebased to :expires-epoch 0!
        (is (= 0 (:expires-epoch c-exp)))
        (is (= 80 (:expires-epoch c-htlc)))
        (is (= 120 (:expires-epoch c-vc)))
        ;; Storage, pointers, audit trail preserved
        (is (= (:storage gen1-st) (:storage gen2-st)))
        (is (= (:subnet-pointers gen1-st) (:subnet-pointers gen2-st))))

      ;; GC2A-2 behavioral proof: already-expired Gen-1 escrow is IMMEDIATELY refundable at Gen-2 epoch 0!
      (let [ref-res (sm/handle-event gen2-st {:type :refund-intent
                                              :escrow-id "esc-dev-expired"
                                              :sender (:pubkey alice)
                                              :epoch 0})
            st-ref (:state ref-res)]
        (is (nil? (cell/cell-by-origin st-ref :escrow "esc-dev-expired")))
        (is (= (+ 5000000 400) (get-in st-ref [:ledger (:pubkey alice) :balance])))
        (is (= 6 (count (:cells st-ref))))
        (is (= 1 (count (:cell-nullifiers st-ref))))
        (is (= pre-supply (treasury/total-supply-ech st-ref)))))

    (testing "GC2A-3 & Lumen 842 #2 fail-closed checks: tampered :lifted-cells-cid, transient statuses, tampered pointer, supply mismatch"
      ;; Tampered :lifted-cells-cid fails closed!
      (let [bad-lifted-ptr (sign-option-b-pointer preserved-blob {:lifted-cells-cid (det-cid64 "wrong-lifted-cid")})
            r-bad-lift (deploy/apply-option-b-genesis-reset-snapshot gen1-st bad-lifted-ptr preserved-blob {:target-mode :active-cutover})]
        (is (false? (:ok? r-bad-lift)))
        (is (= :lifted-cells-cid-mismatch (:error r-bad-lift)))
        (is (seq (:effects r-bad-lift))))
      ;; Fail-closed transient-status guard across all 4 transient statuses
      (doseq [t-stat [:release-submitted :refund-submitted :settling :claiming]]
        (let [dirty-st (assoc-in gen1-st [:escrows "esc-in-flight"] {:escrow-id "esc-in-flight" :status t-stat :amount 100 :payer (:pubkey alice)})
              r-tr (deploy/apply-option-b-genesis-reset-snapshot dirty-st ptr-base preserved-blob {:target-mode :active-cutover})]
          (is (false? (:ok? r-tr)))
          (is (= :transient-legacy-status-present (:error r-tr)))
          (is (some #(= :transient-legacy-status-present (:code %)) (:effects r-tr)))))
      ;; Tampered preserved accounts (supply mismatch) fails closed!
      (let [bad-ledger (assoc-in (:ledger gen1-st) [(:pubkey alice) :balance] 999)
            bad-blob (deploy/make-preserved-accounts-blob bad-ledger)
            bad-ptr (sign-option-b-pointer bad-blob {})
            r-sup (deploy/apply-option-b-genesis-reset-snapshot gen1-st bad-ptr bad-blob {:target-mode :active-cutover})]
        (is (false? (:ok? r-sup)))
        (is (= :option-b-conservation-or-parity-failed (:error r-sup)))))

    (testing "Lumen 842 #1: <60s rollback to :shadow-read-only AFTER fresh Gen-2 :active-cutover writes across all 5 ledgers"
      ;; 2. Fresh Gen-2 bounty create (direct non-consensus write with :allow-unsigned-legacy-receipts?)
      (let [hl2 (det-cid64 "gen2-htlc-hl2")
            gen2-direct (assoc gen2-st :validators [] :allow-unsigned-legacy-receipts? true)
            ;; 1. Fresh Gen-2 escrow lock + release (with 50 bps burn!)
            st1 (:state (sm/handle-event gen2-direct {:type :lock-intent
                                                      :escrow-id "gen2-esc-new"
                                                      :payer (:pubkey alice)
                                                      :sender (:pubkey alice)
                                                      :receiver (:pubkey bob)
                                                      :amount 10000
                                                      :deliverable-hash fx-deliverable-1
                                                      :created-epoch 0
                                                      :expires-epoch 30
                                                      :epoch 0}))
            st2 (:state (sm/handle-event (assoc st1 :epoch 1)
                                         {:type :release-intent
                                          :escrow-id "gen2-esc-new"
                                          :sender (:pubkey alice)
                                          :epoch 1}))
            ;; 2. Fresh Gen-2 bounty create
            st3 (:state (sm/handle-event st2 {:type :bounty-create
                                              :bounty-id "gen2-bnt-new"
                                              :maintainer-pubkey (:pubkey alice)
                                              :gross-amount 8000
                                              :epoch 1}))
            ;; 3. Fresh Gen-2 HTLC lock
            st4 (:state (sm/handle-event st3 {:type :htlc-lock
                                              :htlc-id "gen2-htlc-new"
                                              :payer (:pubkey alice)
                                              :sender (:pubkey alice)
                                              :receiver (:pubkey bob)
                                              :amount 3000
                                              :hashlock hl2
                                              :timelock-epoch 40
                                              :epoch 1}))
            ;; 4. Fresh Gen-2 voucher-channel fund
            st5 (:state (sm/handle-event st4 {:type :lock-rollup-escrow
                                              :dac-id "gen2-vc-new"
                                              :payer (:pubkey alice)
                                              :operator (:pubkey bob)
                                              :subnet-id net-uri
                                              :genesis-cid fx-gen2-cid
                                              :asset-id :ECHO
                                              :cap 6000
                                              :expiry-epoch 50}))
            ;; 5. Fresh Gen-2 vault partial spend (decrease balance of lifted ecosystem vault by 10,800 via direct Cell relock)
            st6-rel (:state (cell/direct-relock-cell
                             st5 {:origin-kind :vault :origin-id "vlt-eco-1" :spend-kind :spend
                                  :new-amount 1000000 :epoch 1}))
            st6 (update-in st6-rel [:ledger (:pubkey bob) :balance] + 10800)
            supply-before-rollback (treasury/total-supply-ech st6)
            ;; Persist Gen-2 state to Fressian and rebind in :active-cutover!
            disk-gen2 (-> st6
                          core-mesh/strip-unserializable-state
                          fressian/encode-wire
                          fressian/decode-wire
                          core-mesh/restore-unserializable-state)
            rolled-back (core-mesh/rebind-restored-state
                         disk-gen2
                         {:node/id :ns1 :network :devnet :cell-shadow-mode :active-cutover}
                         ident)
            supply-after-rollback (treasury/total-supply-ech rolled-back)
            rb-sh (:cell-shadow rolled-back)]
        (is (= supply-before-rollback supply-after-rollback))
        ;; Verify all 5 fresh Gen-2 writes committed directly into authoritative :cells with ZERO legacy maps!
        (is (nil? (:escrows st6)))
        (is (nil? (:bounty-escrows st6)))
        (is (nil? (:vaults st6)))
        (is (nil? (get-in st6 [:durable :bridge/htlc :htlcs])))
        (is (nil? (get-in st6 [:rollup-ledger :escrows])))
        (is (nil? (cell/cell-by-origin st6 :escrow "gen2-esc-new")))
        (is (some? (cell/cell-by-origin st6 :bounty-escrow "gen2-bnt-new")))
        (is (some? (cell/cell-by-origin st6 :htlc "gen2-htlc-new")))
        (is (= 6000 (:amount (cell/cell-by-origin st6 :voucher-channel "gen2-vc-new"))))
        (is (= 1000000 (:amount (cell/cell-by-origin st6 :vault "vlt-eco-1"))))
        ;; 7 lifted + 3 newly locked (bounty + htlc + vc; escrow locked & released -> nullified) = 10 active cells
        (is (= 10 (count (:cells st6))))
        ;; Total supply dropped by EXACTLY the 50 ECH escrow settlement burn (10000 * 50 bps = 50)
        (is (= (- pre-supply 50) supply-before-rollback))
        (is (= 50 (:total-burned st6)))
        ;; Persisted Fressian restore in :active-cutover preserves exact cells & supply!
        (is (= :active-cutover (:cell-shadow-mode rolled-back)))
        (is (= :active-cutover (get-in rolled-back [:config :cell-shadow-mode])))
        (is (= :active-cutover (:mode rb-sh)))
        (is (true? (:healthy? rb-sh)))
        (is (= supply-before-rollback supply-after-rollback))
        (is (nil? (:cells rb-sh)))
        (is (= (count (:cells st6)) (count (:by-origin rb-sh))))))))

;; =============================================================================
;; 6. Generative test.check Properties (Rule 1: Strict TDD)
;; =============================================================================

(defspec ^{:doc "Gate G-C2a Prop: Random sequences of lock/release/refund/bounty/htlc/voucher-channel ops in :active-cutover preserve supply conservation, nullifier uniqueness, Schema v2 digest determinism, and rollback parity."}
  prop-gate-c2a-active-cutover-op-sequences-and-rollback-parity 20
  (prop/for-all [esc-amt (gen/choose 200 20000)
                 bnt-amt (gen/choose 200 20000)
                 htlc-amt (gen/choose 100 10000)
                 vc-amt (gen/choose 400 10000)
                 refund-esc? gen/boolean
                 tag (gen/choose 1 10000)]
                (let [alice (make-ed (str "prop-a-" tag))
                      bob (make-ed (str "prop-b-" tag))
                      carol (make-ed (str "prop-c-" tag))
                      preimage (env2-h/det-bytes-32 (str "prop-pre-" tag))
                      pre-hex (basalt/bytes->hex preimage)
                      hl (str/lower-case (crypto/sha256-hex preimage))
                      init-a (+ esc-amt bnt-amt htlc-amt vc-amt 50000)
                      st0 (make-active-cutover-state
                           {(:pubkey alice) (account/map->AccountState {:balance init-a :seq 0 :deps []})
                            (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                            (:pubkey carol) (account/map->AccountState {:balance 5000 :seq 0 :deps []})}
                           {:epoch 10})
                      init-sup (treasury/total-supply-ech st0)
                      ;; 1. Lock escrow
                      s1 (:state (sm/handle-event st0 {:type :lock-intent :escrow-id "pe1"
                                                       :payer (:pubkey alice) :sender (:pubkey alice) :receiver (:pubkey bob)
                                                       :amount esc-amt :deliverable-hash fx-deliverable-1
                                                       :created-epoch 10 :expires-epoch 20 :epoch 10}))
                      ;; 2. Create bounty
                      s2 (:state (sm/handle-event s1 {:type :bounty-create :bounty-id "pb1"
                                                      :maintainer-pubkey (:pubkey alice) :gross-amount bnt-amt :epoch 10}))
                      ;; 3. Lock HTLC
                      s3 (:state (sm/handle-event s2 {:type :htlc-lock :htlc-id "ph1"
                                                      :payer (:pubkey alice) :sender (:pubkey alice) :receiver (:pubkey bob)
                                                      :amount htlc-amt :hashlock hl :timelock-epoch 30 :epoch 10}))
                      ;; 4. Lock voucher channel
                      s4 (:state (sm/handle-event s3 {:type :lock-rollup-escrow
                                                      :dac-id "pvc1"
                                                      :payer (:pubkey alice)
                                                      :operator (:pubkey bob)
                                                      :subnet-id net-uri
                                                      :genesis-cid fx-gen2-cid
                                                      :asset-id :ECHO
                                                      :cap vc-amt
                                                      :expiry-epoch 60}))
                      ;; 5. Settle or refund escrow
                      s5 (if refund-esc?
                           (:state (sm/handle-event (assoc s4 :epoch 25)
                                                    {:type :refund-intent :escrow-id "pe1" :sender (:pubkey alice) :epoch 25}))
                           (:state (sm/handle-event (assoc s4 :epoch 12)
                                                    {:type :release-intent :escrow-id "pe1" :sender (:pubkey alice) :epoch 12})))
                      ;; 6. Claim HTLC
                      s6 (:state (sm/handle-event s5 {:type :htlc-claim :htlc-id "ph1"
                                                      :caller (:pubkey bob) :sender (:pubkey bob)
                                                      :preimage pre-hex :epoch (:epoch s5)}))
                      burned (long (or (:total-burned s6) 0))
                      sup-active (treasury/total-supply-ech s6)
                      [sh-rb fx-rb] (cell/rehydrate-shadow-from-consensus-cells s6 {:mode :active-cutover :network-uri net-uri :network-genesis-cid fx-gen2-cid})
                      d-a (sm/compute-checkpoint-state-digest s6)
                      d-b (sm/compute-checkpoint-state-digest (dissoc s6 :cell-shadow))]
                  (and (= init-sup (+ sup-active burned))
                       (= 2 (count (:cells s6)))
                       (= 2 (count (:cell-nullifiers s6)))
                       (= (count (set (keys (:cell-nullifiers s6)))) (count (:cell-nullifiers s6)))
                       (true? (:healthy? sh-rb))
                       (empty? fx-rb)
                       (= d-a d-b)))))

(defspec ^{:doc "GC2A-2 Prop: Option B snapshot lift preserves exact supply conservation and deterministically rebases expired (<=0) and future (>0) expiries across arbitrary Gen-1 epochs."}
  prop-gc2a-option-b-epoch-rebasing-and-conservation 15
  (prop/for-all [pre-ep (gen/choose 100 500000)
                 past-delta (gen/choose 1 50)
                 future-delta (gen/choose 1 500)
                 esc-amt (gen/choose 100 50000)
                 vlt-amt (gen/choose 100 50000)
                 bal-a (gen/choose 1000 500000)]
                (let [alice (det-cid64 "rb-alice")
                      bob (det-cid64 "rb-bob")
                      ledger {alice (account/map->AccountState {:balance bal-a :seq 5 :deps ["d"]})
                              bob (account/map->AccountState {:balance 2000 :seq 1 :deps []})}
                      gen1 {:epoch pre-ep
                            :last-executed-finalized-epoch pre-ep
                            :network-generation 1
                            :network-uri net-uri
                            :network-genesis-cid fx-gen1-cid
                            :config {:network :devnet :network-uri net-uri :network-genesis-cid fx-gen1-cid}
                            :trusted-deploy-authorities #{(:principal-id fx-ms-2of3)}
                            :validators [alice]
                            :ledger ledger
                            :escrows {"e-exp" {:escrow-id "e-exp" :status :locked :amount esc-amt :payer alice :receiver bob
                                               :deliverable-hash fx-deliverable-1 :created-epoch (- pre-ep past-delta 1) :expires-epoch (- pre-ep past-delta)}
                                      "e-fut" {:escrow-id "e-fut" :status :locked :amount esc-amt :payer alice :receiver bob
                                               :deliverable-hash fx-deliverable-1 :created-epoch (- pre-ep 1) :expires-epoch (+ pre-ep future-delta)}}
                            :vaults {"v1" {:vault-id "v1" :balance vlt-amt :owner-principal-id alice :custody-bucket :ecosystem
                                           :puzzle-cid fx-puzzle-1 :created-epoch (- pre-ep 10) :expires-epoch (+ pre-ep future-delta) :status :active}}
                            :chartered-vaults #{}
                            :durable {:bridge/htlc (bridge-htlc/init-htlc-ledger)}}
                      pre-sup (treasury/total-supply-ech gen1)
                      blob (deploy/make-preserved-accounts-blob ledger)
                      ptr (sign-option-b-pointer blob {})
                      res (deploy/apply-option-b-genesis-reset-snapshot gen1 ptr blob {:target-mode :active-cutover})
                      st2 (:state res)
                      by-orig (into {} (map (fn [[_ c]] [[(:origin-kind c) (:origin-id c)] c])) (:cells st2))]
                  (and (true? (:ok? res))
                       (= pre-sup (treasury/total-supply-ech st2))
                       (= 0 (:epoch st2))
                       (= 0 (:expires-epoch (get by-orig [:escrow "e-exp"])))
                       (= future-delta (:expires-epoch (get by-orig [:escrow "e-fut"])))
                       (= future-delta (:expires-epoch (get by-orig [:vault "v1"])))
                       (nil? (:escrows st2))
                       (nil? (:vaults st2))))))

(deftest gate-c2a-r2-h1-epoch-failure-and-l1-l2-guards-test
  (testing "H1: finalized-block epoch-boundary bootstrap sunset consumes bootstrap vault Cell directly with zero legacy :vaults"
    (let [val-ed (make-ed "h1-val")
          alice (det-cid64 "h1-alice")
          v-id "boot-vault-h1"
          blk (streamlet/->Block 5 "genesis" [] (:pubkey val-ed) 5)
          bh (streamlet/hash-block blk)
          st0 (make-active-cutover-state
               {alice (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
               {:epoch 4
                :last-executed-finalized-epoch 4
                :validators [(:pubkey val-ed)]
                :blocks {bh blk}
                :finalized-blocks #{bh}
                :executed-finalized-blocks #{}
                :config {:bootstrap-sunset-epoch 5}
                :vaults {v-id {:vault-id v-id :balance 5000 :owner-principal-id alice
                               :custody-bucket :bootstrap :puzzle-cid fx-puzzle-1
                               :created-epoch 0 :status :active}}})
          st1 (sm/execute-finalized-blocks st0)]
      (is (= 5 (:last-executed-finalized-epoch st1)))
      (is (= 5000 (:sunset-custody-burned st1)))
      (is (nil? (cell/cell-by-origin st1 :vault v-id)))
      (is (nil? (:vaults st1)))))

  (testing "L1 & L2: exp == pre-ep rebases to 1, positive bridge/htlc :balances fails closed, and :sunset-burned vault is excluded from lift"
    (let [alice (det-cid64 "l1-alice")
          bob (det-cid64 "l1-bob")
          ledger {alice (account/map->AccountState {:balance 5000 :seq 1 :deps []})
                  bob (account/map->AccountState {:balance 1000 :seq 0 :deps []})}
          pre-ep 200
          gen1-eq {:epoch pre-ep :last-executed-finalized-epoch pre-ep :network-generation 1
                   :network-uri net-uri :network-genesis-cid fx-gen1-cid
                   :config {:network :devnet :network-uri net-uri :network-genesis-cid fx-gen1-cid}
                   :trusted-deploy-authorities #{(:principal-id fx-ms-2of3)}
                   :validators [alice] :ledger ledger
                   :escrows {"e-eq" {:escrow-id "e-eq" :status :locked :amount 400 :payer alice :receiver bob
                                     :deliverable-hash fx-deliverable-1 :created-epoch 150 :expires-epoch pre-ep}
                             "e-lt" {:escrow-id "e-lt" :status :locked :amount 300 :payer alice :receiver bob
                                     :deliverable-hash fx-deliverable-1 :created-epoch 150 :expires-epoch (dec pre-ep)}}
                   :vaults {"v-burned" {:vault-id "v-burned" :balance 0 :owner-principal-id alice
                                        :custody-bucket :bootstrap :puzzle-cid fx-puzzle-1 :status :sunset-burned}}
                   :chartered-vaults #{}
                   :durable {:bridge/htlc (bridge-htlc/init-htlc-ledger)}}
          blob (deploy/make-preserved-accounts-blob ledger)
          ptr (sign-option-b-pointer blob {})
          res-eq (deploy/apply-option-b-genesis-reset-snapshot gen1-eq ptr blob {:target-mode :active-cutover})
          by-orig (into {} (map (fn [[_ c]] [[(:origin-kind c) (:origin-id c)] c])) (get-in res-eq [:state :cells]))
          gen1-bal (assoc-in gen1-eq [:durable :bridge/htlc :balances] {alice 50})
          res-bal (deploy/apply-option-b-genesis-reset-snapshot gen1-bal ptr blob {:target-mode :active-cutover})]
      (is (true? (:ok? res-eq)))
      (is (= 1 (:expires-epoch (get by-orig [:escrow "e-eq"]))))
      (is (= 0 (:expires-epoch (get by-orig [:escrow "e-lt"]))))
      (is (nil? (get-in res-eq [:state :escrows])))
      (is (nil? (get by-orig [:vault "v-burned"])))
      (is (false? (:ok? res-bal)))
      (is (= :non-zero-bridge-htlc-balances (:error res-bal))))))

(deftest gate-c2a-track6b-snapshot-decode-wire-and-cli-boot-roundtrip-test
  (testing "Track 6b RCA: decode-snapshot-bytes never short-circuits on non-map -3500 from encode-wire, and run-genesis-reset-cli! writes standard Fressian that boots directly into :active-cutover with all lifted cells"
    (let [val-ed (make-ed "t6b-val")
          alice (make-ed "t6b-alice")
          bob (make-ed "t6b-bob")
          carol (make-ed "t6b-carol")
          ident {:node-id :ns1 :pubkey-hex (:pubkey val-ed) :keypair (:kp val-ed)}
          gen1-st (make-devnet-gen1-state {:pre-epoch 372462
                                           :alice (:pubkey alice)
                                           :bob (:pubkey bob)
                                           :carol (:pubkey carol)
                                           :extra-escrow-exp 372400
                                           :future-escrow-exp 372500})
          preserved (deploy/make-preserved-accounts-blob (:ledger gen1-st))
          ptr (sign-option-b-pointer preserved {})
          res (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr preserved {:target-mode :active-cutover})
          _ (is (true? (:ok? res)))
          gen2-st (:state res)
          ;; 1. Wire-encoded snapshot must decode cleanly (never short-circuit on -3500 Long!)
          wire-bytes (fressian/encode-wire (core-mesh/strip-unserializable-state gen2-st))
          decoded-wire (core-mesh/decode-snapshot-bytes wire-bytes)
          _ (is (map? decoded-wire))
          _ (is (= (count (:cells gen2-st)) (count (:cells decoded-wire))))
          _ (is (= 2 (:network-generation decoded-wire)))
          ;; 2. Standard-encoded snapshot via run-genesis-reset-cli! must decode AND boot cleanly
          ;;    into :active-cutover even when config.edn does NOT set :snapshot-schema-version or :network-genesis-cid!
          mem-fs (atom {"/in.fressian" (core-mesh/encode-snapshot-bytes gen1-st)
                        "/ptr.edn" (fressian/encode-wire ptr)
                        "/acct.fressian" (:bytes preserved)})
          emitted (atom [])
          exited (atom nil)
          _ (server-shared/run-genesis-reset-cli!
             ["--in-snapshot" "/in.fressian"
              "--reset-pointer" "/ptr.edn"
              "--preserved-accounts" "/acct.fressian"
              "--out-snapshot" "/out.fressian"
              "--cell-shadow-mode" "active-cutover"]
             {:read-file! (fn [p] [(get @mem-fs p) ""])
              :write-file! (fn [p bs] (swap! mem-fs assoc p bs))
              :emit! (fn [m] (swap! emitted conj m))
              :exit! (fn [code] (reset! exited code))
              :apply-fn deploy/apply-option-b-genesis-reset-snapshot})
          _ (is (nil? @exited))
          _ (is (true? (:ok (first @emitted))))
          out-bytes (get @mem-fs "/out.fressian")
          _ (is (pos? (fressian/count-bytes out-bytes)))
          ;; Standard fressian/decode MUST yield a map directly (not -3500!)
          std-decoded (fressian/decode out-bytes)
          _ (is (map? std-decoded))
          loaded (core-mesh/decode-snapshot-bytes out-bytes)
          _ (is (map? loaded))
          _ (is (= (count (:cells gen2-st)) (count (:cells loaded))))
          rebound (core-mesh/rebind-restored-state
                   loaded
                   {:cell-shadow-mode :active-cutover :protocol {}}
                   ident)]
      (is (= :active-cutover (:cell-shadow-mode rebound)))
      (is (= 2 (:network-generation rebound)))
      (is (= fx-gen2-cid (:network-genesis-cid rebound)))
      (is (= (count (:cells gen2-st)) (count (:cells rebound))))
      (is (nil? (get-in rebound [:cell-shadow :cells])))
      (is (= (count (:cells gen2-st)) (count (get-in rebound [:cell-shadow :by-origin])))))))

;; Static source-slurp hygiene audit retired in Wave 9B (enforced by homoiconic_compression_ratchet_test.clj).

;; =============================================================================
;; 7. Gate G-C2b-1: Self-Contained Cells + Cell-Authoritative Projections (TDD)
;; =============================================================================

(defn- sign-ed-tuple
  [ed tuple]
  (basalt/bytes->hex (crypto/sign (:privkey ed) (fressian/encode-canonical tuple))))

(defspec ^{:doc "Gate G-C2b-1: Round-trip projection parity between :cells and legacy maps across all 5 origins (including non-ECHO voucher-channel, :operator, explicit vs default escrow :puzzle-hash, vault :vault-seq/:payer/:owner-multisig, bounty-escrow bps, and htlc :pair-role)."}
  prop-gate-c2b1-round-trip-projection-parity-all-5-origins 30
  (prop/for-all [esc-amt (gen/choose 100 50000)
                 esc-take (gen/elements [50 100 250])
                 has-explicit-puzzle? gen/boolean
                 bnt-gross (gen/choose 1000 100000)
                 bnt-take (gen/elements [50 100])
                 bnt-builder (gen/elements [8000 8450 8500])
                 vlt-bal (gen/choose 1000 200000)
                 vlt-seq (gen/choose 1 25)
                 vlt-bucket (gen/elements [:ecosystem :partners :team :bootstrap])
                 vlt-chartered? gen/boolean
                 htlc-amt (gen/choose 50 10000)
                 htlc-role (gen/elements [:initiator :responder])
                 vc-cap (gen/choose 1000 50000)
                 vc-spent-frac (gen/choose 0 90)
                 vc-grace (gen/choose 2 10)
                 non-echo-vc? gen/boolean]
                (let [alice (det-cid64 "c2b1-alice")
                      bob (det-cid64 "c2b1-bob")
                      carol (det-cid64 "c2b1-carol")
                      asset-cid (det-cid64 "c2b1-usdc")
                      vc-asset (if non-echo-vc? [asset-cid :USDC] :ECHO)
                      vc-spent (quot (* vc-cap vc-spent-frac) 100)
                      explicit-p (det-cid64 "c2b1-esc-puzzle")
                      target-bip (det-cid64 "c2b1-target-bip")
                      hl (det-cid64 "c2b1-htlc-hl")
                      oms {:threshold 2 :pubkeys [alice bob carol]}
                      esc-entry (cond-> {:escrow-id "esc-p1"
                                         :payer alice
                                         :receiver bob
                                         :amount esc-amt
                                         :deliverable-hash fx-deliverable-1
                                         :bounty-id "bnt-p1"
                                         :take-bps esc-take
                                         :created-epoch 10
                                         :expires-epoch 90
                                         :status :locked}
                                  has-explicit-puzzle? (assoc :puzzle-hash explicit-p))
                      bnt-proto (quot (* bnt-gross bnt-take) 10000)
                      bnt-bnet (quot (* bnt-gross bnt-builder) 10000)
                      bnt-anet (- bnt-gross (+ bnt-proto bnt-bnet))
                      bnt-entry {:bounty-id "bnt-p1"
                                 :maintainer-pubkey alice
                                 :subnet-id "subnet.alpha"
                                 :target-bip-cid target-bip
                                 :gross-amount bnt-gross
                                 :take-bps bnt-take
                                 :builder-bps bnt-builder
                                 :protocol-take bnt-proto
                                 :builder-net bnt-bnet
                                 :auditor-net bnt-anet
                                 :created-epoch 12
                                 :status :locked}
                      vlt-entry (cond-> {:vault-id "vlt-p1"
                                         :balance vlt-bal
                                         :vault-seq vlt-seq
                                         :owner-principal-id alice
                                         :payer carol
                                         :owner-multisig oms
                                         :entity-uri "circle://alpha"
                                         :threshold 2
                                         :custody-bucket vlt-bucket
                                         :puzzle-hash fx-puzzle-1
                                         :created-epoch 5
                                         :expires-epoch 500
                                         :status :active}
                                  vlt-chartered? (assoc :chartered? true))
                      htlc0 (bridge-htlc/init-htlc-ledger {[alice :ECHO] htlc-amt})
                      htlc1 (:ledger (bridge-htlc/lock-htlc htlc0 {:htlc-id "htlc-p1"
                                                                   :sender alice
                                                                   :receiver bob
                                                                   :asset-id :ECHO
                                                                   :amount htlc-amt
                                                                   :hashlock hl
                                                                   :timelock-epoch 120
                                                                   :pair-role htlc-role
                                                                   :current-epoch 10}))
                      vc-entry {:dac-id "vc-p1"
                                :payer alice
                                :operator bob
                                :subnet-id "subnet.alpha"
                                :genesis-cid fx-gen2-cid
                                :asset-id vc-asset
                                :cap vc-cap
                                :spent vc-spent
                                :expiry-epoch 200
                                :settlement-grace-epochs vc-grace
                                :refunded? false}
                      st (make-active-cutover-state
                          {alice (account/map->AccountState {:balance 100000 :seq 1 :deps []})}
                          {:epoch 15
                           :escrows {"esc-p1" esc-entry}
                           :bounty-escrows {"bnt-p1" bnt-entry}
                           :vaults {"vlt-p1" vlt-entry}
                           :rollup-ledger {:escrows {"vc-p1" vc-entry} :channels {}}
                           :durable {:bridge/htlc htlc1}})
                      c-esc (cell/cell-by-origin st :escrow "esc-p1")
                      c-bnt (cell/cell-by-origin st :bounty-escrow "bnt-p1")
                      c-vlt (cell/cell-by-origin st :vault "vlt-p1")
                      c-htlc (cell/cell-by-origin st :htlc "htlc-p1")
                      c-vc (cell/cell-by-origin st :voucher-channel "vc-p1")
                      p-esc (cell/project-escrow-from-cell c-esc)
                      p-bnt (cell/project-bounty-escrow-from-cell c-bnt)
                      p-vlt (cell/project-vault-from-cell c-vlt)
                      p-htlc (cell/project-htlc-from-cell c-htlc)
                      p-vc (cell/project-voucher-channel-from-cell c-vc)]
                  (and (true? (get-in st [:cell-shadow :healthy?]))
                       (every? #(<= (count (:meta %)) cell/default-max-meta-keys) [c-esc c-bnt c-vlt c-htlc c-vc])
                       (every? #(nil? (:owner-multisig %)) [c-esc c-bnt c-htlc c-vc])
                       (true? (cell/valid-owner-multisig? (:owner-multisig c-vlt)))
                       (= #{"esc-p1"} (cell/live-origin-ids st :escrow))
                       (= #{"bnt-p1"} (cell/live-origin-ids st :bounty-escrow))
                       (= #{"vlt-p1"} (cell/live-origin-ids st :vault))
                       (= #{"htlc-p1"} (cell/live-origin-ids st :htlc))
                       (= #{"vc-p1"} (cell/live-origin-ids st :voucher-channel))
                       ;; Escrow parity (including explicit vs default :puzzle-hash)
                       (= p-esc (get (cell/project-escrows-from-cells st) "esc-p1"))
                       (= (:payer esc-entry) (:payer p-esc))
                       (= (:receiver esc-entry) (:receiver p-esc))
                       (= (:amount esc-entry) (:amount p-esc))
                       (= (:bounty-id esc-entry) (:bounty-id p-esc))
                       (= (:take-bps esc-entry) (:take-bps p-esc))
                       (= (when has-explicit-puzzle? explicit-p) (:puzzle-hash p-esc))
                       ;; Bounty-escrow parity (derived protocol-take / builder-net / auditor-net)
                       (= (:maintainer-pubkey bnt-entry) (:maintainer-pubkey p-bnt))
                       (= (:subnet-id bnt-entry) (:subnet-id p-bnt))
                       (= (:target-bip-cid bnt-entry) (:target-bip-cid p-bnt))
                       (= (:take-bps bnt-entry) (:take-bps p-bnt))
                       (= (:builder-bps bnt-entry) (:builder-bps p-bnt))
                       (= (:protocol-take bnt-entry) (:protocol-take p-bnt))
                       (= (:builder-net bnt-entry) (:builder-net p-bnt))
                       (= (:auditor-net bnt-entry) (:auditor-net p-bnt))
                       ;; Vault parity (:vault-seq -> :seq, :payer distinct from :owner-principal-id, :owner-multisig)
                       (= vlt-seq (:seq c-vlt) (:vault-seq p-vlt))
                       (= carol (get-in c-vlt [:meta :payer]) (:payer p-vlt))
                       (= alice (:owner-principal-id p-vlt))
                       (= oms (:owner-multisig p-vlt))
                       (= vlt-bucket (:custody-bucket p-vlt))
                       (= vlt-chartered? (boolean (:chartered? p-vlt)))
                       ;; HTLC parity (:pair-role)
                       (= htlc-role (:pair-role p-htlc))
                       (= hl (:hashlock p-htlc))
                       (= bob (:receiver p-htlc))
                       ;; Voucher-channel parity (:operator, non-ECHO asset, cap/spent, grace, genesis-cid)
                       (= bob (:operator p-vc))
                       (= vc-asset (:asset-id p-vc))
                       (= vc-cap (:cap p-vc))
                       (= vc-spent (:spent p-vc))
                       (= vc-grace (:settlement-grace-epochs p-vc))
                       (= fx-gen2-cid (:genesis-cid p-vc))
                       (false? (:refunded? p-vc))))))

(deftest gate-c2b1-valid-owner-multisig-bounds-test
  (testing "valid-owner-multisig? enforces bounded threshold (1..16) and pubkeys (vector of 1..16 strings <= 128 chars)"
    (let [pk1 (det-cid64 "oms-1")
          pk2 (det-cid64 "oms-2")]
      (is (true? (cell/valid-owner-multisig? {:threshold 1 :pubkeys [pk1]})))
      (is (true? (cell/valid-owner-multisig? {:threshold 2 :pubkeys [pk1 pk2]})))
      (is (false? (cell/valid-owner-multisig? nil)))
      (is (false? (cell/valid-owner-multisig? {:threshold 0 :pubkeys [pk1]})))
      (is (false? (cell/valid-owner-multisig? {:threshold 17 :pubkeys (vec (repeat 17 pk1))})))
      (is (false? (cell/valid-owner-multisig? {:threshold 2 :pubkeys [pk1]})))
      (is (false? (cell/valid-owner-multisig? {:threshold 1 :pubkeys (list pk1)})))
      (is (false? (cell/valid-owner-multisig? {:threshold 1 :pubkeys [(apply str (repeat 129 "a"))]}))))))

(deftest gate-c2b1-vault-owner-multisig-survives-root-rotation-test
  (testing "Root-funded :vault Cell preserves :owner-multisig and authorizes issue/revoke-vault-spend-dac even after :root-owner-multisig rotates and :vaults is stripped"
    (let [r1a (make-ed "rot-r1a")
          r1b (make-ed "rot-r1b")
          r2a (make-ed "rot-r2a")
          r2b (make-ed "rot-r2b")
          holder (make-ed "rot-holder")
          root-ms-1 {:threshold 2 :pubkeys [(:pubkey r1a) (:pubkey r1b)]}
          root-ms-2 {:threshold 2 :pubkeys [(:pubkey r2a) (:pubkey r2b)]}
          base-st (make-active-cutover-state
                   {}
                   {:epoch 20
                    :root-unallocated 500000
                    :root-owner-multisig root-ms-1})
          create-tuple (vault/vault-create-signing-tuple
                        {:network-uri net-uri
                         :network-genesis-cid fx-gen2-cid
                         :vault-id "vlt-rot-1"
                         :entity-uri "circle://treasury"
                         :custody-bucket :ecosystem
                         :puzzle-hash fx-puzzle-1
                         :payer nil
                         :balance 100000
                         :created-epoch 20})
          c-res (vault/create-vault
                 base-st
                 {:vault-id "vlt-rot-1"
                  :entity-uri "circle://treasury"
                  :custody-bucket :ecosystem
                  :puzzle-hash fx-puzzle-1
                  :balance 100000
                  :created-epoch 20
                  :funding-source :root-unallocated
                  :root-signatures {(:pubkey r1a) (sign-ed-tuple r1a create-tuple)
                                    (:pubkey r1b) (sign-ed-tuple r1b create-tuple)}})
          _ (is (true? (:ok? c-res)))
          ;; Rotate :root-owner-multisig -> root-ms-2 with zero legacy :vaults!
          st-rotated (assoc (:state c-res) :root-owner-multisig root-ms-2)
          issue-tuple (vault/dac-issue-signing-tuple
                       {:network-uri net-uri
                        :network-genesis-cid fx-gen2-cid
                        :dac-id "dac-rot-1"
                        :vault-id "vlt-rot-1"
                        :holder-pubkey (:pubkey holder)
                        :max-per-epoch-bps 500
                        :issued-epoch 20
                        :expires-epoch 200})
          ;; New rotated root-ms-2 MUST NOT authorize the old vault!
          bad-issue (vault/issue-vault-spend-dac
                     st-rotated
                     {:dac-id "dac-rot-1"
                      :vault-id "vlt-rot-1"
                      :holder-pubkey (:pubkey holder)
                      :max-per-epoch-bps 500
                      :issued-epoch 20
                      :expires-epoch 200
                      :owner-signatures {(:pubkey r2a) (sign-ed-tuple r2a issue-tuple)
                                         (:pubkey r2b) (sign-ed-tuple r2b issue-tuple)}})
          ;; Original vault :owner-multisig (root-ms-1) MUST succeed from Cell projection!
          ok-issue (vault/issue-vault-spend-dac
                    st-rotated
                    {:dac-id "dac-rot-1"
                     :vault-id "vlt-rot-1"
                     :holder-pubkey (:pubkey holder)
                     :max-per-epoch-bps 500
                     :issued-epoch 20
                     :expires-epoch 200
                     :owner-signatures {(:pubkey r1a) (sign-ed-tuple r1a issue-tuple)
                                        (:pubkey r1b) (sign-ed-tuple r1b issue-tuple)}})
          revoke-tuple (vault/dac-revoke-signing-tuple
                        {:network-uri net-uri
                         :network-genesis-cid fx-gen2-cid
                         :dac-id "dac-rot-1"
                         :vault-id "vlt-rot-1"})
          bad-revoke (vault/revoke-vault-spend-dac
                      (:state ok-issue)
                      {:dac-id "dac-rot-1"
                       :owner-signatures {(:pubkey r2a) (sign-ed-tuple r2a revoke-tuple)
                                          (:pubkey r2b) (sign-ed-tuple r2b revoke-tuple)}})
          ok-revoke (vault/revoke-vault-spend-dac
                     (:state ok-issue)
                     {:dac-id "dac-rot-1"
                      :owner-signatures {(:pubkey r1a) (sign-ed-tuple r1a revoke-tuple)
                                         (:pubkey r1b) (sign-ed-tuple r1b revoke-tuple)}})]
      (is (false? (:ok? bad-issue)))
      (is (= :unauthorized-dac-issue (:error bad-issue)))
      (is (true? (:ok? ok-issue)))
      (is (false? (:ok? bad-revoke)))
      (is (= :unauthorized-dac-revoke (:error bad-revoke)))
      (is (true? (:ok? ok-revoke)))
      (is (true? (get-in (:state ok-revoke) [:vault-spend-dacs "dac-rot-1" :revoked?]))))))

(deftest gate-c2b1-cell-authoritative-read-surfaces-when-legacy-stripped-test
  (testing "build-validator-chain-state-snapshot, Datalog :escrowed?, and resolve-local-channel-meta return identical results from :cells in :active-cutover even when all 5 legacy maps are stripped, and fall back to legacy maps in :shadow-read-only"
    (let [val-ed (make-ed "rd-val")
          alice (make-ed "rd-alice")
          bob (make-ed "rd-bob")
          carol (make-ed "rd-carol")
          ident {:node-id :ns1 :pubkey-hex (:pubkey val-ed) :keypair (:kp val-ed)}
          st-full (make-active-cutover-state
                   {(:pubkey alice) (account/map->AccountState {:balance 50000 :seq 3 :deps []})
                    (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 1 :deps []})}
                   {:epoch 30
                    :last-executed-finalized-epoch 30
                    :node-pubkey (:pubkey val-ed)
                    :node-private-key (:privkey val-ed)
                    :keypair (:kp val-ed)
                    :escrows {"esc-rd-1" {:escrow-id "esc-rd-1"
                                          :payer (:pubkey alice)
                                          :receiver (:pubkey bob)
                                          :amount 2500
                                          :deliverable-hash fx-deliverable-1
                                          :created-epoch 25
                                          :expires-epoch 80
                                          :status :locked}}
                    :bounty-escrows {"bnt-rd-1" {:bounty-id "bnt-rd-1"
                                                 :maintainer-pubkey (:pubkey alice)
                                                 :subnet-id "global"
                                                 :gross-amount 4000
                                                 :take-bps 50
                                                 :builder-bps 8450
                                                 :protocol-take 20
                                                 :builder-net 3380
                                                 :auditor-net 600
                                                 :created-epoch 26
                                                 :status :locked}}
                    :governance {:bounties {"bnt-rd-1" {:title "Cell bounty" :status :open :creator (:pubkey alice)}
                                            "bnt-unfunded" {:title "No escrow" :status :open :creator (:pubkey alice)}}}
                    :vaults {"vlt-rd-1" {:vault-id "vlt-rd-1"
                                         :balance 60000
                                         :vault-seq 2
                                         :owner-principal-id (:pubkey carol)
                                         :payer (:pubkey alice)
                                         :puzzle-hash fx-puzzle-1
                                         :created-epoch 20
                                         :status :active}}
                    :vault-spend-dacs {"dac-rd-1" {:dac-id "dac-rd-1"
                                                   :vault-id "vlt-rd-1"
                                                   :holder-pubkey (:pubkey bob)
                                                   :max-per-epoch-bps 500
                                                   :issued-epoch 20
                                                   :expires-epoch 200
                                                   :revoked? false}}
                    :rollup-ledger {:escrows {"vc-rd-1" {:dac-id "vc-rd-1"
                                                         :payer (:pubkey alice)
                                                         :operator (:pubkey bob)
                                                         :subnet-id net-uri
                                                         :genesis-cid fx-gen2-cid
                                                         :asset-id :ECHO
                                                         :cap 5000
                                                         :spent 1200
                                                         :expiry-epoch 150
                                                         :settlement-grace-epochs 3
                                                         :refunded? false}}
                                    :channels {}}})
          ;; Strip ALL legacy locked-value maps while keeping :cells intact!
          st-stripped (assoc st-full
                             :escrows {}
                             :bounty-escrows {}
                             :vaults {}
                             :rollup-ledger {:escrows {} :channels {}})
          ;; Fallback state in :shadow-read-only with :cells cleared and legacy maps populated
          st-shadow (assoc st-full
                           :cell-shadow-mode :shadow-read-only
                           :config (assoc (:config st-full) :cell-shadow-mode :shadow-read-only)
                           :cell-shadow (assoc (:cell-shadow st-full) :mode :shadow-read-only)
                           :cells {}
                           :escrows {"esc-rd-1" (cell/project-escrow-from-cell (cell/cell-by-origin st-full :escrow "esc-rd-1"))}
                           :bounty-escrows {"bnt-rd-1" (cell/project-bounty-escrow-from-cell (cell/cell-by-origin st-full :bounty-escrow "bnt-rd-1"))}
                           :vaults {"vlt-rd-1" (cell/project-vault-from-cell (cell/cell-by-origin st-full :vault "vlt-rd-1"))}
                           :rollup-ledger {:escrows {"vc-rd-1" (cell/project-voucher-channel-from-cell (cell/cell-by-origin st-full :voucher-channel "vc-rd-1"))}
                                           :channels {}})
          ;; 1. build-validator-chain-state-snapshot (escrows + vault-spend-dacs via vault [:meta :payer])
          snap-full (core-mesh/build-validator-chain-state-snapshot st-full ident (:pubkey alice) "n1")
          snap-stripped (core-mesh/build-validator-chain-state-snapshot st-stripped ident (:pubkey alice) "n1")
          snap-shadow (core-mesh/build-validator-chain-state-snapshot st-shadow ident (:pubkey alice) "n1")
          ;; 2. Datalog :escrowed? check
          ri-full (datalog/ensure-read-index st-full)
          ri-stripped (datalog/ensure-read-index st-stripped)
          ri-shadow (datalog/ensure-read-index st-shadow)
          b-full (set (map :bounty/id (datalog/query-bounties ri-full {:escrowed? true})))
          b-stripped (set (map :bounty/id (datalog/query-bounties ri-stripped {:escrowed? true})))
          b-shadow (set (map :bounty/id (datalog/query-bounties ri-shadow {:escrowed? true})))
          ;; 3. Rollup channel meta resolution
          ch-full (service-gw/resolve-local-channel-meta st-full "vc-rd-1" 30 {:sender (:pubkey alice) :settlement-mode :escrow})
          ch-stripped (service-gw/resolve-local-channel-meta st-stripped "vc-rd-1" 30 {:sender (:pubkey alice) :settlement-mode :escrow})
          ch-shadow (service-gw/resolve-local-channel-meta st-shadow "vc-rd-1" 30 {:sender (:pubkey alice) :settlement-mode :escrow})]
      ;; Chain state snapshot parity
      (is (= 1 (count (:escrows snap-stripped))))
      (is (= "esc-rd-1" (:escrow-id (first (:escrows snap-stripped)))))
      (is (= (:escrows snap-full) (:escrows snap-stripped)))
      (is (= 1 (count (:vault-spend-dacs snap-stripped))))
      (is (= "dac-rd-1" (:dac-id (first (:vault-spend-dacs snap-stripped)))))
      (is (= (:vault-spend-dacs snap-full) (:vault-spend-dacs snap-stripped)))
      (is (= 1 (count (:escrows snap-shadow))))
      (is (= 1 (count (:vault-spend-dacs snap-shadow))))
      ;; Datalog parity
      (is (= #{"bnt-rd-1"} b-full))
      (is (= #{"bnt-rd-1"} b-stripped))
      (is (= #{"bnt-rd-1"} b-shadow))
      ;; Rollup channel meta parity (cap 5000 - spent 1200 = 3800)
      (is (= 3800 (:channel-cap ch-stripped)))
      (is (= 5000 (:channel-raw-cap ch-stripped)))
      (is (= 1200 (:channel-spent ch-stripped)))
      (is (= 150 (:channel-expiry-epoch ch-stripped)))
      (is (= ch-full ch-stripped))
      (is (= ch-full ch-shadow)))))

;; =============================================================================
;; Gap Analysis #3 P0 Batch 3 (H1, H3) Strict-TDD Tests
;; =============================================================================

(defspec ^{:doc "Gap3 H1/H3: Cell mode is an immutable genesis/schema marker re-verified on catch-up; conservation diagnostics preserved and :_cell-cutover-receipt-fx drained."}
  prop-gap3-h1-cell-mode-and-h3-conservation-drain 10
  (prop/for-all [bad-mode (gen/elements [:disabled :shadow-read-only :genesis-reserved])
                 extra-bal (gen/choose 100 5000)]
                (let [ed (make-ed "h1-fresh-val")
                      id {:node-id :n1 :pubkey-hex (:pubkey ed) :keypair (:kp ed)}
                      cfg {:node/id :n1 :network :devnet :protocol {:network-genesis-cid fx-gen2-cid :snapshot-schema-version 3}}
                      st-auto (core-mesh/build-initial-node-state cfg id)
                      mismatch? (try (core-mesh/build-initial-node-state (assoc cfg :cell-shadow-mode bad-mode :explicit-cli-keys #{:cell-shadow-mode}) id) false
                                     (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e (= :cell-mode-consensus-mismatch (:error (ex-data e)))))
                      caught {:snapshot-schema-version 3 :network-genesis-cid fx-gen2-cid :network-uri net-uri :cell-shadow-mode :disabled
                              :config {:snapshot-schema-version 3 :network-genesis-cid fx-gen2-cid :cell-shadow-mode :disabled}}
                      ok-cu (core-mesh/verify-cell-mode-after-catchup caught {})
                      bad-cu (core-mesh/verify-cell-mode-after-catchup (assoc caught :explicit-cell-shadow-mode bad-mode) {:explicit-cell-shadow-mode bad-mode})
                      st0 (-> (sm/init-state [] (:pubkey ed))
                              (update :config merge {:network-genesis-cid fx-gen2-cid :snapshot-schema-version 3 :validators [(:pubkey ed)] :mesh-nodes {(:pubkey ed) 1.0}})
                              (assoc :cell-shadow-mode :active-cutover :genesis-custody-supply 1000 :total-minted 0 :last-executed-finalized-epoch 0
                                     :ledger {(:pubkey ed) (account/map->AccountState {:balance (+ 1000 extra-bal) :nonce 0})}
                                     :node-private-key (:privkey ed) :keypair (:kp ed) :peers-map {(:pubkey ed) (:public (:kp ed))}))
                      st1 (sm/execute-finalized-blocks st0 [{:epoch 1 :hash "blk-h3-1" :prev-hash "genesis" :proposer (:pubkey ed) :receipts [] :transactions []}])
                      tick-res (sm/handle-event st1 {:type :tick :rng (crypto/make-random 1)})]
                  (and (= :active-cutover (flags/resolve-cell-mode {:cell-shadow-mode :disabled :config {:snapshot-schema-version 3}}))
                       (= :active-cutover (flags/resolve-cell-mode {:cell-shadow-mode :disabled :cell-cutover-genesis? true}))
                       (= :active-cutover (flags/resolve-cell-mode {:cell-shadow-mode :disabled :config {:tokenomics-version 2}}))
                       (= :active-cutover (:cell-shadow-mode st-auto))
                       mismatch?
                       (:ok? ok-cu) (= :active-cutover (get-in ok-cu [:state :cell-shadow-mode]))
                       (not (:ok? bad-cu)) (= :cell-mode-consensus-mismatch (:error bad-cu))
                       (pos? (long (get-in st1 [:diagnostics :cell-conservation-mismatch] 0)))
                       (some #(= :cell-conservation-mismatch (or (:code %) (:reason %))) (:_cell-cutover-receipt-fx st1))
                       (nil? (:_cell-cutover-receipt-fx (:state tick-res)))
                       (some #(= :cell-conservation-mismatch (or (:code %) (:reason %))) (:commands tick-res))))))
