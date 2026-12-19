(ns bitecho.bip049-wave2a-wiring-and-flags-test
  "BIP-049 Wave 2A Strict-TDD Generative & Scenario Suite:
   1. Wave 1A + Wave 1B review flags:
      - Axiom 1A M1/L1: `evaluate-subnet-payment-admission` settles via `rollup/settle-rollup-voucher`; `W4_MS` quorum floor >= 2.
      - Lumen 1A L1/L2: block pre-activation `:enforce` delay, distinct `:invalid-escrow-cap`, lowercase `:genesis-cid`.
      - Axiom 1B M1/L1/L2/L3 + Lumen 1B L1/L2/L3 + Nexus 1B L1: exact `(= ev-gen cur-gen)` stream fence,
        storage `:blobs` GC + enum validation + idempotent `:delta` retry, manifest split delegation + enum + lowercase token compare.
   2. Wave 2A live wiring:
      - `state_machine/step`: `:lock-rollup-escrow`, `:rollup-subnet-charges` (feeding `B_t` burn for `:ECHO`),
        `:refund-rollup-escrow`, `:transition-physics-receipt-policy`.
      - `core/subnet/apply-subnet-event`: activation-gated `:physics-receipt-policy` (`:legacy-receipt-shimmed` vs
        `:missing-physics-receipt` vs `:physics-receipt-admitted`)."
  (:require [bitecho.config :as config]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.economy.rollup :as rollup]
            [bitecho.physics.receipt :as receipt]
            [bitecho.physics.storage :as pstorage]
            [bitecho.physics.stream :as pstream]
            [bitecho.state-machine :as sm]
            [bitecho.subnet.manifest :as manifest]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private p-payer "echp1payer0000000000000000000000000000000000000000000000000000")
(def ^:private p-op "echp1oper00000000000000000000000000000000000000000000000000000")
(def ^:private p-treasury "echp1treas0000000000000000000000000000000000000000000000000000")
(def ^:private p-s1 "echp1steward10000000000000000000000000000000000000000000000000")
(def ^:private p-s2 "echp1steward20000000000000000000000000000000000000000000000000")
(def ^:private p-s3 "echp1steward30000000000000000000000000000000000000000000000000")
(def ^:private cid-a (apply str (repeat 64 "a")))
(def ^:private cid-A (apply str (repeat 64 "A")))
(def ^:private w4-ctx {:w4-ms-members [p-s1 p-s2 p-s3] :threshold 2})
(def ^:private default-split {:burn-bps 2500 :operator-bps 5000 :subnet-bps 2500 :treasury-principal p-treasury})

(defn- utf8-bytes [s]
  #?(:clj (.getBytes ^String s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- make-chunk [s]
  (let [bs (utf8-bytes s)]
    {:bytes bs :cid (str/lower-case (crypto/sha256-hex bs))}))

(deftest wave1a-flags-quorum-floor-pre-activation-delay-and-escrow-cap-test
  (testing "Axiom 1A L1: quorum-authorized? enforces >= 2 floor even if caller passes threshold 0 or 1"
    (let [p0 (receipt/init-physics-receipt-policy)
          [p1 fx1] (receipt/transition-physics-receipt-policy
                    p0
                    {:type :arm-enforce :current-epoch 10 :activation-epoch 20 :verified-signers [p-s1]}
                    {:w4-ms-members [p-s1 p-s2 p-s3] :threshold 1})
          [p2 fx2] (receipt/transition-physics-receipt-policy
                    p0
                    {:type :arm-enforce :current-epoch 10 :activation-epoch 20 :verified-signers []}
                    {:w4-ms-members [p-s1 p-s2 p-s3] :threshold 0})]
      (is (= :shadow (:mode p1)))
      (is (= :unauthorized-policy-ratchet (:reason (first fx1))))
      (is (= :shadow (:mode p2)))
      (is (= :unauthorized-policy-ratchet (:reason (first fx2))))))

  (testing "Lumen 1A L1: armed pre-activation :enforce rejects delaying :activation-epoch"
    (let [p0 (receipt/init-physics-receipt-policy)
          [p1 _] (receipt/transition-physics-receipt-policy
                  p0
                  {:type :arm-enforce :current-epoch 10 :activation-epoch 50 :verified-signers [p-s1 p-s2]}
                  w4-ctx)
          [p2 fx2] (receipt/transition-physics-receipt-policy
                    p1
                    {:type :arm-enforce :current-epoch 15 :activation-epoch 100 :verified-signers [p-s1 p-s2]}
                    w4-ctx)]
      (is (= :enforce (:mode p1)))
      (is (= 50 (:activation-epoch p2)))
      (is (= :policy-downgrade-rejected (:reason (first fx2))))))

  (testing "Lumen 1A L2: distinct :invalid-escrow-cap vs :rollup-amount-exceeds-safe-int and lowercase genesis-cid"
    (let [l0 (rollup/init-rollup-ledger)
          r-zero (rollup/lock-dac-escrow l0 {:dac-id "d0" :payer p-payer :operator p-op
                                             :subnet-id "s/1" :genesis-cid cid-a :asset-id :ECHO
                                             :cap 0 :expiry-epoch 100})
          r-neg (rollup/lock-dac-escrow l0 {:dac-id "d1" :payer p-payer :operator p-op
                                            :subnet-id "s/1" :genesis-cid cid-a :asset-id :ECHO
                                            :cap -5 :expiry-epoch 100})
          r-big (rollup/lock-dac-escrow l0 {:dac-id "d2" :payer p-payer :operator p-op
                                            :subnet-id "s/1" :genesis-cid cid-a :asset-id :ECHO
                                            :cap (inc receipt/max-safe-integer) :expiry-epoch 100})
          r-upper (rollup/lock-dac-escrow l0 {:dac-id "d3" :payer p-payer :operator p-op
                                              :subnet-id "s/1" :genesis-cid cid-A :asset-id :ECHO
                                              :cap 500 :expiry-epoch 100})]
      (is (= :invalid-escrow-cap (:error r-zero)))
      (is (= :invalid-escrow-cap (:error r-neg)))
      (is (= :rollup-amount-exceeds-safe-int (:error r-big)))
      (is (true? (:ok? r-upper)))
      (is (= cid-a (get-in (:ledger r-upper) [:escrows "d3" :genesis-cid])))
      (let [settle-ok (rollup/settle-rollup-voucher
                       (:ledger r-upper)
                       {:entity/type :economy/voucher :dac-id "d3" :payer p-payer :operator p-op
                        :subnet-id "s/1" :genesis-cid cid-a :asset-id :ECHO :service :storage
                        :seq 1 :cumulative-amt 200}
                       {:split-policy default-split :current-epoch 102})]
        (is (true? (:ok? settle-ok)))
        (is (= 200 (:delta-amt settle-ok)))))))

(deftest wave1a-axiom-m1-admission-settles-voucher-against-ledger-test
  (testing "Axiom 1A M1: evaluate-subnet-payment-admission settles & verifies voucher via rollup when ledger provided"
    (let [p-enf (first (receipt/transition-physics-receipt-policy
                        (receipt/init-physics-receipt-policy)
                        {:type :arm-enforce :current-epoch 10 :activation-epoch 10 :verified-signers [p-s1 p-s2]}
                        w4-ctx))
          l0 (:ledger (rollup/lock-dac-escrow
                       (rollup/init-rollup-ledger)
                       {:dac-id "dac-1" :payer p-payer :operator p-op
                        :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO
                        :cap 500 :expiry-epoch 100}))
          forged {:entity/type :economy/voucher :dac-id "dac-fake" :payer p-payer :operator p-op
                  :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :service :storage
                  :seq 1 :cumulative-amt 200 :delta-amt 200}
          valid {:entity/type :economy/voucher :dac-id "dac-1" :payer p-payer :operator p-op
                 :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :service :storage
                 :seq 1 :cumulative-amt 200}
          bad-res (receipt/evaluate-subnet-payment-admission
                   p-enf
                   {:subnet-mode :overlay :burn-floor 100 :current-epoch 12
                    :rollup-ledger l0 :split-policy default-split
                    :event {:voucher forged}})
          ok-res (receipt/evaluate-subnet-payment-admission
                  p-enf
                  {:subnet-mode :overlay :burn-floor 100 :current-epoch 12
                   :rollup-ledger l0 :split-policy default-split
                   :event {:voucher valid}})
          replay-res (receipt/evaluate-subnet-payment-admission
                      p-enf
                      {:subnet-mode :overlay :burn-floor 100 :current-epoch 12
                       :rollup-ledger (:ledger ok-res) :split-policy default-split
                       :event {:voucher valid}})]
      (is (false? (:ok? bad-res)))
      (is (= :rollup-unknown-escrow (:error bad-res)))
      (is (true? (:ok? ok-res)))
      (is (= :physics-receipt-admitted (:telemetry ok-res)))
      (is (= 200 (:delta-amt ok-res)))
      (is (map? (:ledger ok-res)))
      (is (false? (:ok? replay-res)))
      (is (= :rollup-voucher-stale (:error replay-res))))))

(deftest wave1b-flags-stream-exact-gen-storage-gc-and-manifest-checks-test
  (testing "Axiom 1B M1 & Lumen 1B L3: stream rejects BOTH stale (< cur) AND future (> cur) AND nil generation"
    (let [res (tc/quick-check
               50
               (prop/for-all [bad-offset (gen/elements [-2 -1 1 2 5 nil])]
                             (let [s0 (pstream/init-stream-state)
                                   o1 (pstream/transition-stream s0 {:type :open :genesis-cid cid-a :stream-id "st-1" :transport :wire})
                                   o2 (pstream/transition-stream (:state o1) {:type :open :genesis-cid cid-a :stream-id "st-1" :transport :wire})
                                   cur-gen (:generation o2)
                                   ev-gen (when (some? bad-offset) (+ cur-gen bad-offset))
                                   send-bad (pstream/transition-stream (:state o2) {:type :send :genesis-cid cid-a :stream-id "st-1"
                                                                                    :generation ev-gen :plaintext-bytes (utf8-bytes "hi")})
                                   close-bad (pstream/transition-stream (:state o2) {:type :close :genesis-cid cid-a :stream-id "st-1"
                                                                                     :generation ev-gen})]
                               (and (= 2 cur-gen)
                                    (false? (:ok? send-bad))
                                    (= :stale-generation-ignored (:error send-bad))
                                    (false? (:ok? close-bad))
                                    (= :stale-generation-ignored (:error close-bad))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Axiom 1B L1/L3 & Lumen 1B L2: storage validates mode/retention enums, idempotent :delta retry, and GCs unpinned :blobs"
    (let [c1 (make-chunk "full-1")
          c2 (make-chunk "delta-2")
          c3 (make-chunk "full-3")
          s0 (pstorage/init-storage-state {:retention-policy :retention/latest})
          bad-mode (pstorage/apply-put s0 {:subnet "s/1" :path "p" :mode :bogus :seq 1 :cid (:cid c1) :bytes (:bytes c1)})
          bad-ret (pstorage/apply-put s0 {:subnet "s/1" :path "p" :mode :full :retention-policy :retention/bogus :seq 1 :cid (:cid c1) :bytes (:bytes c1)})
          p1 (pstorage/apply-put s0 {:subnet "s/1" :path "p" :mode :full :seq 1 :cid (:cid c1) :bytes (:bytes c1)})
          p2 (pstorage/apply-put (:state p1) {:subnet "s/1" :path "p" :mode :delta :seq 2 :cid (:cid c2) :prev-cid (:cid c1) :bytes (:bytes c2)})
          p2-dup (pstorage/apply-put (:state p2) {:subnet "s/1" :path "p" :mode :delta :seq 2 :cid (:cid c2) :prev-cid (:cid c1) :bytes (:bytes c2)})
          p3 (pstorage/apply-put (:state p2-dup) {:subnet "s/1" :path "p" :mode :full :seq 3 :cid (:cid c3) :bytes (:bytes c3)})]
      (is (= :invalid-storage-mode (:error bad-mode)))
      (is (= :invalid-retention-policy (:error bad-ret)))
      (is (true? (:ok? p2-dup)))
      (is (= 2 (count (get-in (:state p2-dup) [:pointer-chains ["s/1" "p"]])))
          "Idempotent :delta retry must not append duplicate chain entries")
      (is (= #{(:cid c3)} (:pinned-cids (:state p3))))
      (is (= #{(:cid c3)} (set (keys (:blobs (:state p3)))))
          "Unpinned blobs must be GC'd from :blobs alongside :pinned-cids")))

  (testing "Axiom 1B L2, Lumen 1B L1 & Nexus 1B L1: manifest validates :consensus enum, lowercase [cid64 :TOKEN], and complete carrier-policy"
    (let [base {:entity/type :entity/subnet
                :schema-version 1
                :subnet/id "s/overlay"
                :subnet/carrier cid-a
                :mode :overlay
                :consensus :none
                :admission {:kind :open}
                :confidentiality {:cipher :none}
                :retention {:default-policy :retention/latest}
                :economy {:asset-id [cid-A :TOKEN]
                          :burn-floor 100
                          :split-bps {:burn-bps 2500 :operator-bps 5000 :subnet-bps 2500}
                          :treasury-principal p-treasury}}
          bad-cons (manifest/validate-manifest (assoc base :consensus :unknown-bft))
          partial-carrier (manifest/validate-manifest base {:genesis-cid cid-a})
          ok-upper-token (manifest/validate-manifest base {:genesis-cid cid-a :asset-id [cid-a :TOKEN] :burn-floor 100})]
      (is (= :invalid-consensus-mode (:error bad-cons)))
      (is (= :incomplete-carrier-policy (:error partial-carrier)))
      (is (true? (:ok? ok-upper-token))))))

(deftest wave2a-state-machine-rollup-and-policy-wiring-test
  (testing "state_machine/handle-event executes :lock-rollup-escrow, :rollup-subnet-charges (feeding B_t burn), :refund-rollup-escrow, and :transition-physics-receipt-policy"
    (let [attacker-t "echp1attkt0000000000000000000000000000000000000000000000000000"
          st0 (sm/init-state []
                             "n1"
                             (merge config/default-config
                                    {:w4-ms-members [p-s1 p-s2 p-s3]
                                     :default-split-policy default-split
                                     :genesis-ledger {p-payer {:balance 1000 :seq 0 :deps []}
                                                      p-op {:balance 0 :seq 0 :deps []}
                                                      p-treasury {:balance 0 :seq 0 :deps []}}}))
          r-lock (sm/handle-event st0 {:type :lock-rollup-escrow
                                       :dac-id "dac-sm-1" :payer p-payer :operator p-op
                                       :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO
                                       :cap 400 :expiry-epoch 10 :settlement-grace-epochs 2})
          st1 (:state r-lock)
          ;; Axiom 2A r2 H1-residual: attacker-supplied :split-policy in event MUST be ignored in favor of (:config state)
          r-settle (sm/handle-event st1 {:type :rollup-subnet-charges
                                         :split-policy {:burn-bps 2500 :operator-bps 0 :subnet-bps 7500
                                                        :treasury-principal attacker-t}
                                         :vouchers [{:entity/type :economy/voucher
                                                     :dac-id "dac-sm-1" :payer p-payer :operator p-op
                                                     :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO
                                                     :service :storage :seq 1 :cumulative-amt 200}]})
          st2 (:state r-settle)
          ;; Axiom 2A r2 H1-residual: spoofed future :current-epoch in refund event MUST be ignored (uses (:epoch state) = 11)
          r-refund-early (sm/handle-event (assoc st2 :epoch 11)
                                          {:type :refund-rollup-escrow :dac-id "dac-sm-1" :current-epoch 999})
          r-refund-ok (sm/handle-event (assoc st2 :epoch 12)
                                       {:type :refund-rollup-escrow :dac-id "dac-sm-1"})
          st3 (:state r-refund-ok)
          r-arm (sm/handle-event st3 {:type :transition-physics-receipt-policy
                                      :policy-event {:type :arm-enforce :activation-epoch 20
                                                     :verified-signers [p-s1 p-s2]}})]
      (is (= 600 (get-in st1 [:ledger p-payer :balance])))
      (is (= 50 (:total-burned st2)) "25% of 200 burned into protocol :total-burned (B_t)")
      (is (= 100 (get-in st2 [:ledger p-op :balance])))
      (is (= 50 (get-in st2 [:ledger p-treasury :balance])))
      (is (= 0 (get-in st2 [:ledger attacker-t :balance] 0))
          "Event-supplied attacker :split-policy must never redirect credits")
      (is (= {:settled-seq 1 :settled-amt 200}
             (rollup/get-channel-anchor (:rollup-ledger st2)
                                        (rollup/channel-key {:payer p-payer :operator p-op :genesis-cid cid-a
                                                             :asset-id :ECHO :dac-id "dac-sm-1" :service :storage}))))
      (is (= :escrow-grace-window-active (:reason (first (:commands r-refund-early))))
          "Spoofed future :current-epoch on refund event must be ignored")
      (is (= 800 (get-in st3 [:ledger p-payer :balance])) "200 unspent escrow refunded to payer")
      (is (= :enforce (get-in (:state r-arm) [:physics-receipt-policy :mode])))
      ;; Axiom 2A H1: event-supplied :w4-ms-members / :threshold MUST be ignored
      (let [attacker-a "echp1attka0000000000000000000000000000000000000000000000000000"
            attacker-b "echp1attkb0000000000000000000000000000000000000000000000000000"
            r-spoof (sm/handle-event st3 {:type :transition-physics-receipt-policy
                                          :w4-ms-members [attacker-a attacker-b]
                                          :threshold 2
                                          :policy-event {:type :arm-enforce :current-epoch 12 :activation-epoch 20
                                                         :verified-signers [attacker-a attacker-b]}})]
        (is (= :shadow (get-in (:state r-spoof) [:physics-receipt-policy :mode])))
        (is (= :unauthorized-policy-ratchet (:reason (first (:commands r-spoof)))))))))

(deftest wave2a-core-subnet-activation-gated-payment-admission-test
  (testing "core/subnet/apply-subnet-event shims raw :burn in :shadow and fails closed with :missing-physics-receipt under :enforce"
    (let [policy {:subnet/id "s/paid"
                  :subnet/mode :overlay
                  :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                  :subnet/economy {:economy/mode :burn-only :economy/burn-floor 100
                                   :economy/split-policy default-split}
                  :subnet/replication {:replication/blobs :pull-on-demand :replication/pointers :gossip-crdt}}
          inst0 (:instance (subnet/init-subnet-instance policy))
          c1 (make-chunk "blob-shadow")
          c2 (make-chunk "blob-enforce-raw")
          c3 (make-chunk "blob-enforce-voucher")
          ;; In :shadow mode, raw :burn >= floor passes with :legacy-receipt-shimmed
          r-shadow (subnet/reduce-subnet inst0 {:type :put-blob :burn 100 :epoch 10 :now-ms 1000 :blob {:blob/cid (:cid c1) :blob/bytes (:bytes c1) :blob/media-type "application/octet-stream"}})
          ;; Arm :enforce at epoch 20 and fund rollup escrow on instance
          p-enf (first (receipt/transition-physics-receipt-policy
                        (receipt/init-physics-receipt-policy)
                        {:type :arm-enforce :current-epoch 20 :activation-epoch 20 :verified-signers [p-s1 p-s2]}
                        w4-ctx))
          l0 (:ledger (rollup/lock-dac-escrow
                       (rollup/init-rollup-ledger)
                       {:dac-id "dac-sub-1" :payer p-payer :operator p-op
                        :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO
                        :cap 500 :expiry-epoch 100}))
          inst-enf (assoc (:state r-shadow)
                          :physics-receipt-policy p-enf
                          :rollup-ledger l0)
          ;; Under active :enforce, raw {:burn 100} fails closed with :missing-physics-receipt
          r-raw-rej (subnet/reduce-subnet inst-enf {:type :put-blob :burn 100 :epoch 20 :now-ms 2000 :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}})
          ;; Escrow-backed :economy/voucher passes with :physics-receipt-admitted
          r-vouch-ok (subnet/reduce-subnet
                      inst-enf
                      {:type :put-blob :epoch 20 :now-ms 3000 :blob {:blob/cid (:cid c3) :blob/bytes (:bytes c3) :blob/media-type "application/octet-stream"}
                       :voucher {:entity/type :economy/voucher
                                 :dac-id "dac-sub-1" :payer p-payer :operator p-op
                                 :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO
                                 :service :storage :seq 1 :cumulative-amt 150}})]
      (is (true? (:applied? r-shadow)))
      (is (= 1 (get-in (:state r-shadow) [:diagnostics :legacy-receipt-shimmed])))
      (is (false? (:applied? r-raw-rej)))
      (is (= :missing-physics-receipt (:error r-raw-rej)))
      (is (= 1 (get-in (:state r-raw-rej) [:diagnostics :missing-physics-receipt])))
      (is (true? (:applied? r-vouch-ok)))
      (is (= 1 (get-in (:state r-vouch-ok) [:diagnostics :physics-receipt-admitted])))
      ;; Axiom 2A H1: event-supplied :physics-receipt-policy {:mode :shadow} and fabricated :rollup-ledger MUST be ignored
      (let [fake-ledger (:ledger (rollup/lock-dac-escrow
                                  (rollup/init-rollup-ledger)
                                  {:dac-id "dac-fake-selfmint" :payer p-payer :operator p-op
                                   :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO
                                   :cap 999999 :expiry-epoch 999}))
            r-spoof-shadow (subnet/reduce-subnet
                            inst-enf
                            {:type :put-blob :burn 100 :epoch 20 :now-ms 4000
                             :physics-receipt-policy {:mode :shadow}
                             :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}})
            r-spoof-ledger (subnet/reduce-subnet
                            inst-enf
                            {:type :put-blob :epoch 20 :now-ms 5000
                             :rollup-ledger fake-ledger
                             :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}
                             :voucher {:entity/type :economy/voucher
                                       :dac-id "dac-fake-selfmint" :payer p-payer :operator p-op
                                       :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO
                                       :service :storage :seq 1 :cumulative-amt 200}})]
        (is (false? (:applied? r-spoof-shadow)))
        (is (= :missing-physics-receipt (:error r-spoof-shadow)))
        (is (false? (:applied? r-spoof-ledger)))
        (is (= :rollup-unknown-escrow (:error r-spoof-ledger)))
        (is (= l0 (:rollup-ledger (:state r-spoof-ledger)))
            "Fabricated event :rollup-ledger must never overwrite real instance ledger"))
      ;; Lumen/Axiom 2A M1: when :current-epoch is pinned on instance, event :epoch 0 MUST NOT bypass :enforce
      (let [inst-pinned (assoc inst-enf :current-epoch 25)
            r-spoof-ep (subnet/reduce-subnet
                        inst-pinned
                        {:type :put-blob :burn 100 :epoch 0 :now-ms 6000
                         :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}})]
        (is (false? (:applied? r-spoof-ep)))
        (is (= :missing-physics-receipt (:error r-spoof-ep)))))))
