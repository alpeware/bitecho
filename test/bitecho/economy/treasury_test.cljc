(ns bitecho.economy.treasury-test
  "Tests for demand-gated treasury minting, 20/80 split, and Genesis Bootstrap custody."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.attestation :as attestation]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.state-machine :as sm]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest constants-test
  (testing "Treasury constants match V2 demand-gated specification"
    (is (and (= 5000 treasury/default-k-bps)
             (= 5000 treasury/max-k-bps)
             (= 20 treasury/streamlet-share-pct)
             (= 80 treasury/mesh-share-pct)))
    (is (= 26280 treasury/default-bootstrap-sunset-epoch))))

(deftest calculate-trailing-revenue-test
  (testing "Calculates average trailing burn over N epochs"
    (is (and (= 2000 (treasury/calculate-trailing-revenue [1000 2000 3000] 3))
             (= 66 (treasury/calculate-trailing-revenue [100 100] 3))
             (= 150 (treasury/calculate-trailing-revenue [100 200])))))

  (testing "Safe boundary handling"
    (is (and (= 0 (treasury/calculate-trailing-revenue [] 5))
             (= 0 (treasury/calculate-trailing-revenue [100 200] 0))
             (= 0 (treasury/calculate-trailing-revenue [100 200] -1))))
    (is (= 0 (treasury/calculate-trailing-revenue nil 5)))))

(deftest calculate-demand-gated-mint-test
  (testing "Demand-gated mint defaults to 50% of trailing revenue"
    (is (and (= 5000 (treasury/calculate-demand-gated-mint 10000))
             (= 50 (treasury/calculate-demand-gated-mint 100))
             (= 0 (treasury/calculate-demand-gated-mint 1)))))

  (testing "Configurable k-bps within [0, 5000]"
    (is (= 2500 (treasury/calculate-demand-gated-mint 10000 2500)))
    (is (= 0 (treasury/calculate-demand-gated-mint 10000 0))))

  (testing "Caps k-bps at 5000 (50%) to guarantee net-deflationary invariant"
    (is (= 5000 (treasury/calculate-demand-gated-mint 10000 8000))))

  (testing "Zero and negative handling"
    (is (= 0 (treasury/calculate-demand-gated-mint 0)))
    (is (= 0 (treasury/calculate-demand-gated-mint -100)))))

(deftest split-mint-test
  (testing "Exact 20/80 split conserving total mint"
    (let [split (treasury/split-mint 100)]
      (is (and (= 20 (:streamlet split))
               (= 80 (:mesh split))
               (= 100 (+ (:streamlet split) (:mesh split)))))))

  (testing "Conserves total mint under integer truncation"
    (doseq [m [1 2 5 11 99 101 105 1007 100000]]
      (let [split (treasury/split-mint m)]
        (is (= m (+ (:streamlet split) (:mesh split))))))))

(deftest distribute-shares-test
  (testing "Equal distribution among recipient collection"
    (let [recipients ["node-1" "node-2" "node-3"]
          shares (treasury/distribute-shares 100 recipients)]
      (is (and (= 33 (get shares "node-1"))
               (= 33 (get shares "node-2"))
               (= 33 (get shares "node-3"))))))

  (testing "Proportional distribution among weighted recipients"
    (let [weights {"node-1" 10.0 "node-2" 30.0}
          shares (treasury/distribute-shares 100 weights)]
      (is (= 25 (get shares "node-1")))
      (is (= 75 (get shares "node-2")))))

  (testing "Safe handling of empty or zero-weight recipients"
    (is (= {} (treasury/distribute-shares 100 [])))
    (is (= {} (treasury/distribute-shares 100 {"node-1" 0.0})))))

(deftest process-bootstrap-custody-test
  (let [custody-kp (crypto/generate-keypair)
        custody-pub (:public custody-kp)
        custody-priv (:private custody-kp)
        allocations [{:receiver "partner-1" :amount 200}
                     {:receiver "partner-2" :amount 300}]
        ctx {:custody-pubkey custody-pub
             :custody-privkey custody-priv
             :custody-balance 1000
             :allocations allocations
             :start-seq 10
             :start-deps ["hash-0"]}
        res (treasury/process-bootstrap-custody ctx)]
    (testing "Draws down custody balance without creating new supply"
      (is (and (= 500 (:remaining-balance res))
               (= 2 (count (:commands res)))
               (= 12 (:seq res)))))

    (testing "Fails closed: skips allocations exceeding available custody balance without partial-filling"
      (let [over-ctx (assoc ctx :custody-balance 400)
            over-res (treasury/process-bootstrap-custody over-ctx)]
        (is (and (= 200 (:remaining-balance over-res))
                 (= 1 (count (:commands over-res)))
                 (= 200 (reduce + (map :amount (:commands over-res))))
                 (= 11 (:seq over-res))))
        (is (= ["hash-0"] (:deps (first (:commands over-res)))))))

    (testing "Reports :skipped-allocations for over-budget or invalid allocations"
      (let [over-ctx (assoc ctx :custody-balance 400)
            over-res (treasury/process-bootstrap-custody over-ctx)
            invalid-ctx (assoc ctx :allocations [{:receiver "p1" :amount -100}
                                                 {:receiver "p2" :amount 200}])
            invalid-res (treasury/process-bootstrap-custody invalid-ctx)]
        (is (and (= [] (:skipped-allocations res))
                 (= [{:receiver "partner-2" :amount 300 :reason :insufficient-custody-balance}]
                    (:skipped-allocations over-res))
                 (= [{:receiver "p1" :amount -100 :reason :invalid-amount}]
                    (:skipped-allocations invalid-res))))))))

(deftest process-treasury-epoch-test
  (let [treasury-kp (crypto/generate-keypair)
        t-pub (:public treasury-kp)
        t-priv (:private treasury-kp)
        custody-kp (crypto/generate-keypair)
        c-pub (:public custody-kp)
        c-priv (:private custody-kp)
        ctx {:treasury-pubkey t-pub
             :treasury-privkey t-priv
             :trailing-burns [10000 20000 30000]
             :n-epochs 3
             :validators ["val-1" "val-2"]
             :mesh-nodes {"mesh-1" (attestation/calculate-node-weight 100 2000 1000)
                          "mesh-2" (attestation/calculate-node-weight 100 1000 1000)}
             :custody-pubkey c-pub
             :custody-privkey c-priv
             :custody-balance 50000
             :custody-allocations [{:receiver "grantee-1" :amount 500}]
             :start-seq 0
             :start-deps ["genesis"]}
        res (treasury/process-treasury-epoch ctx)]
    (testing "Demand-gated mint matches 50% of trailing revenue"
      (is (and (= 20000 (:r-trailing res))
               (= 10000 (:epoch-mint res))
               (= 2000 (:m-streamlet res))
               (= 8000 (:m-mesh res))))
      (is (= 10000 (+ (:m-streamlet res) (:m-mesh res)))))

    (testing "Commands include signed custody transfers"
      (is (and (= 1 (count (:commands res)))
               (= 1 (count (:custody-commands res)))
               (= 49500 (:remaining-custody-balance res)))))

    (testing "Carries forward :carry-dust into epoch mint pool M_t"
      (let [ctx-with-dust (assoc ctx :carry-dust 7 :trailing-burns [1000] :n-epochs 1)
            res-dust (treasury/process-treasury-epoch ctx-with-dust)]
        ;; Trailing burn 1000 with 50% discount -> demand-gate 500.
        ;; carry-dust 7 -> m-t = 507.
        (is (and (= 500 (:demand-gate res-dust))
                 (= 507 (:m-t res-dust))
                 (= 507 (:epoch-mint res-dust))))))

    (testing "Conservation identity holds and active pools have zero unclaimed-mint"
      (is (= 0 (:unclaimed-mint res)))
      (is (= (:epoch-mint res) (+ (:actual-minted res) (:mint-dust res) (or (:unclaimed-mint res) 0)))))

    (testing "Empty validator pool produces zero streamlet-dust and allocates full streamlet share to unclaimed-mint"
      (let [ctx-no-val (assoc ctx :validators [])
            res-no-val (treasury/process-treasury-epoch ctx-no-val)]
        (is (and (= {} (:streamlet-shares res-no-val))
                 (= 2000 (:m-streamlet res-no-val))
                 (= 2000 (:unclaimed-mint res-no-val))))
        ;; mesh-nodes 8000 divided 2/3 (5333) and 1/3 (2666) sums to 7999 with 1 rounding dust
        (is (and (= 7999 (:actual-minted res-no-val))
                 (= 1 (:mint-dust res-no-val))
                 (= (:epoch-mint res-no-val)
                    (+ (:actual-minted res-no-val) (:mint-dust res-no-val) (or (:unclaimed-mint res-no-val) 0)))))))

    (testing "Empty validator and mesh pools produce zero mint-dust and entire emission is unclaimed-mint"
      (let [ctx-empty (assoc ctx :validators [] :mesh-nodes {})
            res-empty (treasury/process-treasury-epoch ctx-empty)]
        (is (and (= 0 (:actual-minted res-empty))
                 (= 0 (:mint-dust res-empty))
                 (= (:epoch-mint res-empty) (:unclaimed-mint res-empty))))
        (is (= (:epoch-mint res-empty)
               (+ (:actual-minted res-empty) (:mint-dust res-empty) (or (:unclaimed-mint res-empty) 0))))))))

(defspec ^{:doc "Property: In every epoch M_t <= 0.5 * R_trailing and M_streamlet + M_mesh == M_t"}
  prop-epoch-mint-and-split-invariants 50
  (prop/for-all [r-trailing (gen/choose 0 1000000)
                 k-bps (gen/choose 0 10000)]
                (let [m-t (treasury/calculate-demand-gated-mint r-trailing k-bps)
                      split (treasury/split-mint m-t)]
                  (and (<= m-t (quot r-trailing 2))
                       (<= m-t (* 0.5 (double r-trailing)))
                       (= m-t (+ (:streamlet split) (:mesh split)))
                       (>= (:streamlet split) 0)
                       (>= (:mesh split) 0)))))

(defspec ^{:doc "Property: Over multi-cycle horizon T = 5 * N, cumulative demand-gated mint <= 0.5 * cumulative burns"}
  prop-multi-cycle-net-deflationary 50
  (prop/for-all [n (gen/choose 3 10)
                 burns (gen/vector (gen/choose 0 5000) 25)]
                (let [t-horizon (count burns)
          ;; Simulate sliding window trailing burns across horizon
                      mints (loop [step 0
                                   history []
                                   acc-mints []]
                              (if (= step t-horizon)
                                acc-mints
                                (let [current-burn (nth burns step)
                                      new-history (vec (take-last n (conj history current-burn)))
                                      r-trailing (treasury/calculate-trailing-revenue new-history n)
                                      m-t (treasury/calculate-demand-gated-mint r-trailing)]
                                  (recur (inc step) new-history (conj acc-mints m-t)))))
                      total-burns (reduce + burns)
                      total-mints (reduce + mints)]
                  (<= total-mints (Math/ceil (* 0.5 (double total-burns)))))))

(defspec ^{:doc "Property: Bootstrap custody distributions only debit custody balance and never increase M_t"}
  prop-bootstrap-custody-invariants 50
  (prop/for-all [custody-bal (gen/choose 1000 50000)
                 alloc-amt (gen/choose 10 2000)
                 r-trailing (gen/choose 100 10000)]
                (let [custody-kp (crypto/generate-keypair)
                      ctx {:custody-pubkey (:public custody-kp)
                           :custody-privkey (:private custody-kp)
                           :custody-balance custody-bal
                           :allocations [{:receiver "partner-x" :amount alloc-amt}]
                           :start-seq 1
                           :start-deps ["dep-0"]}
                      res (treasury/process-bootstrap-custody ctx)
                      m-t-before (treasury/calculate-demand-gated-mint r-trailing)
                      drawn-amt (reduce + (map :amount (:commands res)))
                      m-t-after (treasury/calculate-demand-gated-mint r-trailing)]
                  (and (= m-t-before m-t-after)
                       (= (:remaining-balance res) (- custody-bal drawn-amt))
                       (<= drawn-amt alloc-amt)
                       (<= drawn-amt custody-bal)))))

(deftest default-genesis-ledger-test
  (testing "default-genesis-ledger builds exact 45% Genesis custody ledger (18,900,000,000 ECHO total)"
    (let [custody-keys {:bootstrap "custody-bootstrap-pub"
                        :team "custody-team-pub"
                        :partners "custody-partners-pub"
                        :ecosystem "custody-ecosystem-pub"}
          ledger (treasury/default-genesis-ledger custody-keys)]
      (is (and (= 4 (count ledger))
               (= 4200000000 (:balance (get ledger "custody-bootstrap-pub")))
               (= 6300000000 (:balance (get ledger "custody-team-pub")))
               (= 4200000000 (:balance (get ledger "custody-partners-pub")))
               (= 4200000000 (:balance (get ledger "custody-ecosystem-pub")))
               (= 18900000000 (reduce + (map :balance (vals ledger))))
               (every? record? (vals ledger))
               (every? #(= 0 (:seq %)) (vals ledger))))
      (is (every? #(= [] (:deps %)) (vals ledger)))))

  (testing "Handles byte-array pubkeys and subsets of custody keys"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          custody-keys {:bootstrap (:public kp)
                        :team "team-hex"}
          ledger (treasury/default-genesis-ledger custody-keys)]
      (is (and (= 2 (count ledger))
               (= 4200000000 (:balance (get ledger pub-hex)))
               (= 6300000000 (:balance (get ledger "team-hex")))))
      (is (= 10500000000 (reduce + (map :balance (vals ledger))))))))

(defspec ^{:doc "Property: default-genesis-ledger conserves 45% 18.9B total when all 4 roles are provided"}
  prop-default-genesis-ledger-invariants 50
  (prop/for-all [b-suffix (gen/choose 1 1000)
                 t-suffix (gen/choose 1001 2000)
                 p-suffix (gen/choose 2001 3000)
                 e-suffix (gen/choose 3001 4000)]
                (let [custody-keys {:bootstrap (str "bootstrap-" b-suffix)
                                    :team (str "team-" t-suffix)
                                    :partners (str "partners-" p-suffix)
                                    :ecosystem (str "ecosystem-" e-suffix)}
                      ledger (treasury/default-genesis-ledger custody-keys)]
                  (and (= 4 (count ledger))
                       (= 18900000000 (reduce + (map :balance (vals ledger))))
                       (= 4200000000 (:balance (get ledger (str "bootstrap-" b-suffix))))
                       (= 6300000000 (:balance (get ledger (str "team-" t-suffix))))
                       (= 4200000000 (:balance (get ledger (str "partners-" p-suffix))))
                       (= 4200000000 (:balance (get ledger (str "ecosystem-" e-suffix))))
                       (every? #(and (= 0 (:seq %)) (= [] (:deps %))) (vals ledger))))))

(deftest supply-constants-test
  (testing "Canonical v2.1 supply constants match hard cap and split"
    (is (and (= 42000000000 treasury/hard-cap)
             (= 18900000000 treasury/genesis-custody-supply)
             (= 23100000000 treasury/max-conditional-mint-supply)))
    (is (= treasury/hard-cap (+ treasury/genesis-custody-supply treasury/max-conditional-mint-supply)))))

(deftest apply-epoch-mint-test
  (let [t-kp (crypto/generate-keypair)
        t-pub (basalt/bytes->hex (:public t-kp))
        t-priv (:private t-kp)
        base-state {:ledger {}
                    :total-minted 0
                    :minted-epochs #{}
                    :treasury-pubkey t-pub}]
    (testing "Applies valid epoch mint and increments :total-minted by exact distributed sum"
      (let [allocs {"node1" 500 "node2" 300}
            sig (treasury/sign-epoch-mint t-priv 1 allocs)
            res (treasury/apply-epoch-mint base-state {:epoch 1
                                                       :epoch-gate 1000
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig})]
        (is (and (= 800 (:total-minted res))
                 (contains? (:minted-epochs res) 1)
                 (= 500 (:balance (get-in res [:ledger "node1"])))))
        (is (= 300 (:balance (get-in res [:ledger "node2"]))))))

    (testing "Rounding dust: only actual distributed sum is minted, never phantom gate amount"
      (let [allocs {"node1" 499 "node2" 499}
            sig (treasury/sign-epoch-mint t-priv 2 allocs)
            res (treasury/apply-epoch-mint base-state {:epoch 2
                                                       :epoch-gate 1000
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig})]
        (is (= 998 (:total-minted res)))
        (is (= 998 (reduce + 0 (map :balance (vals (:ledger res))))))))

    (testing "apply-epoch-mint persists :mint-dust in state and :epoch-mint-dust per epoch"
      (let [allocs {"node1" 490 "node2" 490}
            sig (treasury/sign-epoch-mint t-priv 7 allocs 20)
            res (treasury/apply-epoch-mint base-state {:epoch 7
                                                       :epoch-gate 1000
                                                       :mint-dust 20
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig})]
        (is (and (= 980 (:total-minted res))
                 (= 20 (:mint-dust res))
                 (= 20 (get-in res [:epoch-mint-dust 7]))))))

    (testing "apply-epoch-mint uses explicit :mint-dust when non-negative integer even if empty pool left gap"
      (let [allocs {"mesh1" 795}
            sig (treasury/sign-epoch-mint t-priv 8 allocs 5)
            res (treasury/apply-epoch-mint base-state {:epoch 8
                                                       :epoch-gate 1000
                                                       :mint-dust 5
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig})]
        (is (and (= 795 (:total-minted res))
                 (= 5 (:mint-dust res))
                 (= 5 (get-in res [:epoch-mint-dust 8]))))))

    (testing "Double-mint of same epoch is rejected in full"
      (let [allocs {"node1" 100}
            sig (treasury/sign-epoch-mint t-priv 1 allocs)
            state-epoch-1 (assoc base-state :minted-epochs #{1} :total-minted 500)
            res (treasury/apply-epoch-mint state-epoch-1 {:epoch 1
                                                          :epoch-gate 1000
                                                          :allocations allocs
                                                          :treasury-pubkey t-pub
                                                          :signature sig})]
        (is (= state-epoch-1 res))))

    (testing "Rejects mint exceeding epoch demand gate M_t"
      (let [allocs {"node1" 600}
            sig (treasury/sign-epoch-mint t-priv 3 allocs)
            res (treasury/apply-epoch-mint base-state {:epoch 3
                                                       :epoch-gate 500
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig})]
        (is (= base-state res))))

    (testing "Rejects mint exceeding max-conditional-mint-supply (23.1B hard cap limit)"
      (let [allocs {"node1" 150}
            sig (treasury/sign-epoch-mint t-priv 4 allocs)
            state-near-cap (assoc base-state :total-minted (- treasury/max-conditional-mint-supply 100))
            res (treasury/apply-epoch-mint state-near-cap {:epoch 4
                                                           :epoch-gate 200
                                                           :allocations allocs
                                                           :treasury-pubkey t-pub
                                                           :signature sig})]
        (is (= state-near-cap res))))

    (testing "Rejects when any allocation amount is negative"
      (let [allocs {"node1" 500 "node2" -50}
            sig (treasury/sign-epoch-mint t-priv 5 allocs)
            res (treasury/apply-epoch-mint base-state {:epoch 5
                                                       :epoch-gate 1000
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig})]
        (is (= base-state res))))

    (testing "Rejects when signature is missing, empty, or nil"
      (let [allocs {"node1" 400}]
        (is (and (= base-state (treasury/apply-epoch-mint base-state {:epoch 6 :epoch-gate 500 :allocations allocs :treasury-pubkey t-pub}))
                 (= base-state (treasury/apply-epoch-mint base-state {:epoch 6 :epoch-gate 500 :allocations allocs :treasury-pubkey t-pub :signature ""}))
                 (= base-state (treasury/apply-epoch-mint base-state {:epoch 6 :epoch-gate 500 :allocations allocs :treasury-pubkey t-pub :signature nil}))))))

    (testing "Rejects when treasury pubkey is missing"
      (let [allocs {"node1" 400}
            sig (treasury/sign-epoch-mint t-priv 6 allocs)
            state-no-pk (dissoc base-state :treasury-pubkey)]
        (is (= state-no-pk (treasury/apply-epoch-mint state-no-pk {:epoch 6 :epoch-gate 500 :allocations allocs :signature sig})))))

    (testing "Rejects valid self-signed mint-ctx when state lacks authoritative :treasury-pubkey"
      (let [allocs {"node1" 400}
            self-kp (crypto/generate-keypair)
            self-pub (basalt/bytes->hex (:public self-kp))
            self-priv (:private self-kp)
            self-sig (treasury/sign-epoch-mint self-priv 6 allocs)
            state-no-pk (dissoc base-state :treasury-pubkey)
            self-ctx {:epoch 6
                      :epoch-gate 500
                      :allocations allocs
                      :treasury-pubkey self-pub
                      :signature self-sig}]
        (is (nil? (:treasury-pubkey state-no-pk)))
        (is (= state-no-pk (treasury/apply-epoch-mint state-no-pk self-ctx)))))

    (testing "Rejects when mint-ctx treasury-pubkey mismatches state treasury-pubkey"
      (let [allocs {"node1" 400}
            other-kp (crypto/generate-keypair)
            other-pub (basalt/bytes->hex (:public other-kp))
            other-sig (treasury/sign-epoch-mint (:private other-kp) 6 allocs)]
        (is (= base-state (treasury/apply-epoch-mint base-state {:epoch 6
                                                                 :epoch-gate 500
                                                                 :allocations allocs
                                                                 :treasury-pubkey other-pub
                                                                 :signature other-sig})))))

    (testing "Rejects when signature is tampered"
      (let [allocs {"node1" 400}
            sig (treasury/sign-epoch-mint t-priv 6 allocs)
            tampered-sig (if (.startsWith ^String sig "ff") (str "00" (subs sig 2)) (str "ff" (subs sig 2)))
            invalid-ctx {:epoch 6
                         :epoch-gate 500
                         :allocations allocs
                         :treasury-pubkey t-pub
                         :signature tampered-sig}
            invalid-res (treasury/apply-epoch-mint base-state invalid-ctx)]
        (is (= base-state invalid-res))))))

(defspec ^{:doc "Property: apply-epoch-mint strictly respects demand gate, hard cap, and never phantom-mints rounding dust"}
  prop-apply-epoch-mint-invariants 50
  (prop/for-all [epoch (gen/choose 1 1000)
                 gate (gen/choose 100 5000)
                 alloc-pct-1 (gen/choose 10 40)
                 alloc-pct-2 (gen/choose 10 40)
                 attempt-overflow? gen/boolean]
                (let [t-kp (crypto/generate-keypair)
                      t-pub (basalt/bytes->hex (:public t-kp))
                      t-priv (:private t-kp)
                      base-state {:ledger {}
                                  :total-minted 0
                                  :minted-epochs #{}
                                  :treasury-pubkey t-pub}
                      amt-1 (quot (* gate alloc-pct-1) 100)
                      amt-2 (quot (* gate alloc-pct-2) 100)
                      allocs (if attempt-overflow?
                               {"n1" (+ gate 100)}
                               {"n1" amt-1 "n2" amt-2})
                      sig (treasury/sign-epoch-mint t-priv epoch allocs)
                      ctx {:epoch epoch
                           :epoch-gate gate
                           :allocations allocs
                           :treasury-pubkey t-pub
                           :signature sig}
                      res (treasury/apply-epoch-mint base-state ctx)]
                  (if attempt-overflow?
                    (= base-state res)
                    (let [actual-sum (+ amt-1 amt-2)]
                      (and (<= (:total-minted res) gate)
                           (<= (:total-minted res) treasury/max-conditional-mint-supply)
                           (= actual-sum (:total-minted res))
                           (= actual-sum (reduce + 0 (map :balance (vals (:ledger res)))))
                           (contains? (:minted-epochs res) epoch)))))))

(deftest extract-trailing-revenues-test
  (testing "extract-trailing-revenues extracts N preceding epochs with zero-padding"
    (let [state {:epoch-burns {0 1000 1 2000}
                 :epoch-settlement-takes {1 500}
                 :config {:treasury-trailing-epochs 3}}
          revs (treasury/extract-trailing-revenues state 2 3)]
      ;; For current-epoch 2 and n 3: preceding epochs are -1 (pad 0), 0 (1000), 1 (2500)
      (is (= [0 1000 2500] revs))
      (is (= 1166 (treasury/calculate-trailing-revenue revs 3)))))

  (testing "Zero-padded initial window prevents single revenue spike from minting above N-epoch gate"
    (let [state {:epoch-burns {0 16800}
                 :epoch-settlement-takes {}
                 :config {:treasury-trailing-epochs 168}}
          revs (treasury/extract-trailing-revenues state 1 168)
          r-trailing (treasury/calculate-trailing-revenue revs 168)
          m-t (treasury/calculate-demand-gated-mint r-trailing)]
      (is (and (= 168 (count revs))
               (= 16800 (last revs))
               (every? zero? (butlast revs))))
      (is (= 100 r-trailing) "Average over 168 epochs with zero-padding is 100, not 16800")
      (is (= 50 m-t) "Mint is capped at 50 ECHO (0.5 * 100), preventing spike exploit"))))

(deftest burn-unspent-bootstrap-custody-test
  (let [custody-pub "custody-bootstrap-pub"
        other-pub "other-node-pub"
        ledger {custody-pub (account/map->AccountState {:balance 50000 :seq 10 :deps ["h1"]})
                other-pub (account/map->AccountState {:balance 2000 :seq 1 :deps ["h0"]})}]
    (testing "Zeroes out unspent bootstrap custody balance in ledger without touching other accounts"
      (let [new-ledger (treasury/burn-unspent-bootstrap-custody ledger custody-pub)]
        (is (and (= 0 (:balance (get new-ledger custody-pub)))
                 (= 10 (:seq (get new-ledger custody-pub)))
                 (= 2000 (:balance (get new-ledger other-pub)))))))

    (testing "Safely handles missing or zero balance custody account"
      (is (= ledger (treasury/burn-unspent-bootstrap-custody ledger "non-existent-pub")))
      (let [zero-ledger (assoc-in ledger [custody-pub :balance] 0)]
        (is (= zero-ledger (treasury/burn-unspent-bootstrap-custody zero-ledger custody-pub)))))))

(deftest process-treasury-epoch-v2-test
  (testing "Caps epoch mint by remaining conditional mint room"
    (let [near-cap (- treasury/max-conditional-mint-supply 300)
          ctx {:trailing-burns [20000 20000]
               :n-epochs 2
               :total-minted near-cap
               :validators ["val1"]
               :mesh-nodes {"mesh1" 1.0}}
          res (treasury/process-treasury-epoch ctx)]
      (is (= 10000 (treasury/calculate-demand-gated-mint (:r-trailing res))))
      (is (= 300 (:epoch-mint res)) "Capped by remaining 300 ECHO to hard cap")
      (is (= 60 (:m-streamlet res)))
      (is (= 240 (:m-mesh res)))))

  (testing "Explicit dust accounting: actual-minted + mint-dust == epoch-mint"
    (let [ctx {:trailing-burns [1000]
               :n-epochs 1
               ;; m-t will be 500. Split: streamlet 100, mesh 400.
               ;; 3 validators share 100 -> 33 each (99 total, 1 dust).
               ;; 3 mesh nodes share 400 -> 133 each (399 total, 1 dust).
               :validators ["v1" "v2" "v3"]
               :mesh-nodes ["m1" "m2" "m3"]}
          res (treasury/process-treasury-epoch ctx)]
      (is (and (= 500 (:epoch-mint res))
               (= 498 (:actual-minted res))
               (= 2 (:mint-dust res))))
      (is (= (:epoch-mint res) (+ (:actual-minted res) (:mint-dust res))))))

  (testing "Reads custody balance directly from :ledger and applies custody transfers to :ledger"
    (let [custody-kp (crypto/generate-keypair)
          c-pub (basalt/bytes->hex (:public custody-kp))
          c-priv (:private custody-kp)
          ledger {c-pub (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
          ctx {:ledger ledger
               :custody-pubkey c-pub
               :custody-privkey c-priv
               :custody-allocations [{:receiver "grantee-1" :amount 2500}]}
          res (treasury/process-treasury-epoch ctx)
          res-ledger (:ledger res)]
      (is (and (= 7500 (:remaining-custody-balance res))
               (= 7500 (:balance (get res-ledger c-pub)))
               (= 2500 (:balance (get res-ledger "grantee-1")))))))

  (testing "Applies bootstrap sunset burn when epoch reaches or exceeds bootstrap-sunset-epoch"
    (let [custody-pub "custody-sunset-pub"
          ledger {custody-pub (account/map->AccountState {:balance 8000 :seq 0 :deps []})}
          ctx {:epoch 100
               :bootstrap-sunset-epoch 100
               :ledger ledger
               :custody-pubkey custody-pub}
          res (treasury/process-treasury-epoch ctx)]
      (is (= 0 (:balance (get (:ledger res) custody-pub))))
      (is (= 0 (:remaining-custody-balance res))))))

(defspec ^{:doc "Property: Rounding dust and hard cap are strictly conserved: actual-minted + mint-dust == epoch-mint and total-minted + actual-minted <= max-conditional-mint-supply"}
  prop-dust-and-cap-conservation 50
  (prop/for-all [burns (gen/vector (gen/choose 0 10000) 1 10)
                 minted-so-far (gen/choose (- treasury/max-conditional-mint-supply 10000)
                                           treasury/max-conditional-mint-supply)]
                (let [ctx {:trailing-burns burns
                           :n-epochs (count burns)
                           :total-minted minted-so-far
                           :validators ["val1" "val2" "val3"]
                           :mesh-nodes {"m1" 1.0 "m2" 2.0}}
                      res (treasury/process-treasury-epoch ctx)
                      actual-minted (:actual-minted res)
                      mint-dust (:mint-dust res)
                      unclaimed-mint (or (:unclaimed-mint res) 0)
                      epoch-mint (:epoch-mint res)]
                  (and (= epoch-mint (+ actual-minted mint-dust unclaimed-mint))
                       (<= (+ minted-so-far actual-minted) treasury/max-conditional-mint-supply)
                       (>= mint-dust 0)
                       (>= actual-minted 0)))))

(defspec ^{:doc "Property: process-bootstrap-custody fails closed: allocations exceeding rem-balance are skipped, never partial-filled"}
  prop-fail-closed-custody 50
  (prop/for-all [custody-bal (gen/choose 100 1000)
                 alloc-amts (gen/vector (gen/choose 50 600) 1 5)]
                (let [custody-kp (crypto/generate-keypair)
                      allocs (mapv (fn [i amt] {:receiver (str "rcv-" i) :amount amt})
                                   (range (count alloc-amts))
                                   alloc-amts)
                      ctx {:custody-pubkey (:public custody-kp)
                           :custody-privkey (:private custody-kp)
                           :custody-balance custody-bal
                           :allocations allocs
                           :start-seq 0
                           :start-deps []}
                      res (treasury/process-bootstrap-custody ctx)
                      executed-amts (mapv :amount (:commands res))]
                  (and (>= (:remaining-balance res) 0)
                       (= (:remaining-balance res) (- custody-bal (reduce + 0 executed-amts)))
                       ;; Every executed command matches its requested allocation exactly (no partials)
                       (every? (fn [cmd] (some #(= (:amount cmd) (:amount %)) allocs)) (:commands res))))))

(defspec ^{:doc "Property: apply-epoch-mint strictly updates :mint-dust and records in [:epoch-mint-dust epoch]"}
  prop-apply-mint-dust-invariants 50
  (prop/for-all [gate (gen/choose 100 2000)
                 alloc-pct (gen/choose 10 90)
                 prior-dust (gen/choose 0 500)]
                (let [t-kp (crypto/generate-keypair)
                      t-pub (basalt/bytes->hex (:public t-kp))
                      t-priv (:private t-kp)
                      amt (quot (* gate alloc-pct) 100)
                      dust (- gate amt)
                      allocs {"node1" amt}
                      sig (treasury/sign-epoch-mint t-priv 1 allocs)
                      base-state {:ledger {}
                                  :total-minted 0
                                  :minted-epochs #{}
                                  :mint-dust prior-dust
                                  :treasury-pubkey t-pub}
                      res (treasury/apply-epoch-mint base-state {:epoch 1
                                                                 :epoch-gate gate
                                                                 :allocations allocs
                                                                 :treasury-pubkey t-pub
                                                                 :signature sig})]
                  (and (= dust (:mint-dust res))
                       (= dust (get-in res [:epoch-mint-dust 1]))
                       (= amt (:total-minted res))))))

(defspec ^{:doc "Property: Active-pool mint dust and unclaimed mint conservation identity (+ actual-minted mint-dust unclaimed-mint) == epoch-mint"}
  prop-active-pool-mint-dust-conservation 50
  (prop/for-all [burns (gen/vector (gen/choose 0 10000) 1 10)
                 has-validators? gen/boolean
                 has-mesh? gen/boolean]
                (let [ctx {:trailing-burns burns
                           :n-epochs (count burns)
                           :validators (if has-validators? ["v1" "v2" "v3"] [])
                           :mesh-nodes (if has-mesh? {"m1" 1.0 "m2" 2.0} {})}
                      res (treasury/process-treasury-epoch ctx)
                      actual-minted (:actual-minted res)
                      mint-dust (:mint-dust res)
                      unclaimed-mint (or (:unclaimed-mint res) 0)
                      epoch-mint (:epoch-mint res)]
                  (and (= epoch-mint (+ actual-minted mint-dust unclaimed-mint))
                       (>= mint-dust 0)
                       (>= actual-minted 0)
                       (>= unclaimed-mint 0)
                       (if (and (not has-validators?) (not has-mesh?))
                         (and (= 0 actual-minted)
                              (= 0 mint-dust)
                              (= epoch-mint unclaimed-mint))
                         true)
                       (if (and has-validators? has-mesh?)
                         (= 0 unclaimed-mint)
                         true)))))

(deftest test-sign-and-verify-mint-signature-with-mint-dust
  (let [t-kp (crypto/generate-keypair)
        t-pub (basalt/bytes->hex (:public t-kp))
        t-priv (:private t-kp)
        allocs {"node1" 500 "node2" 500}
        sig-3 (treasury/sign-epoch-mint t-priv 1 allocs)
        sig-4 (treasury/sign-epoch-mint t-priv 1 allocs 15)]
    (testing "3-arity and 4-arity signatures produce distinct outputs"
      (is (not= sig-3 sig-4)))
    (testing "verify-mint-signature 4-arity verifies 3-arity signature"
      (is (true? (treasury/verify-mint-signature t-pub sig-3 1 allocs)))
      (is (false? (treasury/verify-mint-signature t-pub sig-4 1 allocs))))
    (testing "verify-mint-signature 5-arity verifies 4-arity signature with matching mint-dust"
      (is (and (true? (treasury/verify-mint-signature t-pub sig-4 1 allocs 15))
               (false? (treasury/verify-mint-signature t-pub sig-4 1 allocs 16))
               (false? (treasury/verify-mint-signature t-pub sig-3 1 allocs 15)))))))

(deftest test-apply-epoch-mint-mint-dust-binding-and-unclaimed-mint
  (let [t-kp (crypto/generate-keypair)
        t-pub (basalt/bytes->hex (:public t-kp))
        t-priv (:private t-kp)
        allocs {"node1" 400 "node2" 400}
        base-state {:ledger {} :total-minted 0 :minted-epochs #{} :mint-dust 0 :treasury-pubkey t-pub}]
    (testing "Rejects when mint-dust is provided but signed without mint-dust (3-arity)"
      (let [sig-3 (treasury/sign-epoch-mint t-priv 1 allocs)
            res (treasury/apply-epoch-mint base-state {:epoch 1
                                                       :epoch-gate 1000
                                                       :mint-dust 200
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig-3})]
        (is (= base-state res) "Rejected: 3-arity signature cannot authorize explicit mint-dust")))

    (testing "Rejects when mint-dust in mint-ctx is tampered"
      (let [sig-4 (treasury/sign-epoch-mint t-priv 1 allocs 200)
            res (treasury/apply-epoch-mint base-state {:epoch 1
                                                       :epoch-gate 1000
                                                       :mint-dust 201
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig-4})]
        (is (= base-state res) "Rejected: tampered mint-dust breaks signature")))

    (testing "Rejects when mint-dust is negative or non-integer"
      (let [sig-4 (treasury/sign-epoch-mint t-priv 1 allocs 200)]
        (is (= base-state (treasury/apply-epoch-mint base-state {:epoch 1
                                                                 :epoch-gate 1000
                                                                 :mint-dust -5
                                                                 :allocations allocs
                                                                 :treasury-pubkey t-pub
                                                                 :signature sig-4})))
        (is (= base-state (treasury/apply-epoch-mint base-state {:epoch 1
                                                                 :epoch-gate 1000
                                                                 :mint-dust "200"
                                                                 :allocations allocs
                                                                 :treasury-pubkey t-pub
                                                                 :signature sig-4})))))

    (testing "Accepts 4-arity signed mint-dust matching mint-ctx"
      (let [sig-4 (treasury/sign-epoch-mint t-priv 1 allocs 200)
            res (treasury/apply-epoch-mint base-state {:epoch 1
                                                       :epoch-gate 1000
                                                       :mint-dust 200
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig-4})]
        (is (and (= 800 (:total-minted res))
                 (= 200 (:mint-dust res))
                 (= 200 (get-in res [:epoch-mint-dust 1]))))))

    (testing "Accepts 3-arity signature when mint-dust is nil, computing fallback dust"
      (let [sig-3 (treasury/sign-epoch-mint t-priv 1 allocs)
            res (treasury/apply-epoch-mint base-state {:epoch 1
                                                       :epoch-gate 1000
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig-3})]
        (is (= 800 (:total-minted res)))
        (is (= 200 (:mint-dust res)))))

    (testing "Persists :unclaimed-mint in state and :epoch-unclaimed-mint per epoch"
      (let [sig-4 (treasury/sign-epoch-mint t-priv 2 allocs 100)
            res (treasury/apply-epoch-mint base-state {:epoch 2
                                                       :epoch-gate 1000
                                                       :mint-dust 100
                                                       :unclaimed-mint 100
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig-4})]
        (is (and (= 800 (:total-minted res))
                 (= 100 (:unclaimed-mint res))
                 (= 100 (get-in res [:epoch-unclaimed-mint 2]))))))

    (testing "Rejects when (+ actual-minted dust unclaimed) exceeds epoch-gate"
      (let [sig-4 (treasury/sign-epoch-mint t-priv 3 allocs 200)
            res (treasury/apply-epoch-mint base-state {:epoch 3
                                                       :epoch-gate 1000
                                                       :mint-dust 200
                                                       :unclaimed-mint 100
                                                       :allocations allocs
                                                       :treasury-pubkey t-pub
                                                       :signature sig-4})]
        (is (= base-state res) "Rejected: (+ 800 200 100) = 1100 > 1000 epoch-gate")))))

(defspec ^{:doc "Property: apply-epoch-mint rejects when :mint-dust in mint-ctx is tampered"}
  prop-apply-epoch-mint-mint-dust-signature-tampering 50
  (prop/for-all [amt (gen/choose 100 1000)
                 dust (gen/choose 1 500)
                 delta (gen/choose 1 50)]
                (let [t-kp (crypto/generate-keypair)
                      t-pub (basalt/bytes->hex (:public t-kp))
                      t-priv (:private t-kp)
                      allocs {"node1" amt}
                      sig (treasury/sign-epoch-mint t-priv 1 allocs dust)
                      base-state {:ledger {} :total-minted 0 :minted-epochs #{} :treasury-pubkey t-pub}
                      tampered-dust (+ dust delta)
                      res (treasury/apply-epoch-mint base-state {:epoch 1
                                                                 :epoch-gate (+ amt tampered-dust)
                                                                 :mint-dust tampered-dust
                                                                 :allocations allocs
                                                                 :treasury-pubkey t-pub
                                                                 :signature sig})]
                  (= base-state res))))

(defspec ^{:doc "Property: apply-epoch-mint accurately persists :unclaimed-mint in state and :epoch-unclaimed-mint"}
  prop-apply-epoch-mint-unclaimed-mint-persistence 50
  (prop/for-all [amt (gen/choose 100 1000)
                 dust (gen/choose 0 200)
                 unclaimed (gen/choose 0 500)]
                (let [t-kp (crypto/generate-keypair)
                      t-pub (basalt/bytes->hex (:public t-kp))
                      t-priv (:private t-kp)
                      allocs {"node1" amt}
                      sig (treasury/sign-epoch-mint t-priv 1 allocs dust)
                      base-state {:ledger {} :total-minted 0 :minted-epochs #{} :unclaimed-mint 50 :treasury-pubkey t-pub}
                      gate (+ amt dust unclaimed)
                      res (treasury/apply-epoch-mint base-state {:epoch 1
                                                                 :epoch-gate gate
                                                                 :mint-dust dust
                                                                 :unclaimed-mint unclaimed
                                                                 :allocations allocs
                                                                 :treasury-pubkey t-pub
                                                                 :signature sig})]
                  (and (= (+ 50 unclaimed) (:unclaimed-mint res))
                       (= unclaimed (get-in res [:epoch-unclaimed-mint 1]))
                       (= amt (:total-minted res))))))

(defspec ^{:doc "Property: evaluate-treasury-sla accurately evaluates demand gate, supply cap, redundant infra, quorum, finality skew, and mint convergence invariants"}
  prop-treasury-sla-invariants 50
  (prop/for-all [num-validators (gen/choose 1 5)
                 base-epoch (gen/choose 10 100)
                 epoch-skew (gen/choose 0 4)
                 failed-count (gen/elements [0 0 0 1 5])
                 k-bps (gen/elements [1000 3000 5000 5500 8000])
                 minted-total (gen/elements [1000000 23100000000 24000000000])]
                (let [node-ids (mapv #(keyword (str "node" %)) (range 1 (inc num-validators)))
                      snaps (into {}
                                  (map-indexed
                                   (fn [idx nid]
                                     (let [ep (if (zero? idx) (+ base-epoch epoch-skew) base-epoch)
                                           m-val (if (and (pos? epoch-skew) (zero? idx)) (+ minted-total 1000) minted-total)]
                                       [nid {:statusz {:epoch ep
                                                       :finalized_epoch ep
                                                       :minted m-val
                                                       :failed_receipts (if (zero? idx) failed-count 0)
                                                       :supply 18900000000
                                                       :k_bps k-bps}
                                             :fin-epoch ep
                                             :minted m-val
                                             :failed-rcpts (if (zero? idx) failed-count 0)
                                             :k-bps k-bps}]))
                                   node-ids))
                      sla-res (treasury/evaluate-treasury-sla snaps {:k-bps k-bps :min-validators 3})
                      expected-redundant? (>= num-validators 3)
                      expected-quorum? (>= num-validators (+ (quot (* 2 num-validators) 3) 1))
                      actual-epoch-skew (if (> num-validators 1) epoch-skew 0)
                      expected-finality? (<= actual-epoch-skew 2)
                      expected-zero-failed? (zero? failed-count)
                      expected-demand-gate? (<= k-bps treasury/max-k-bps)
                      actual-max-minted (if (and (pos? epoch-skew) (pos? num-validators)) (+ minted-total 1000) minted-total)
                      expected-supply-cap? (<= actual-max-minted treasury/max-conditional-mint-supply)
                      actual-minted-skew (if (> num-validators 1) (if (pos? epoch-skew) 1000 0) 0)
                      expected-mint-converged? (if (zero? actual-epoch-skew) (zero? actual-minted-skew) true)
                      expected-healthy? (and expected-redundant?
                                             expected-quorum?
                                             expected-finality?
                                             expected-zero-failed?
                                             expected-demand-gate?
                                             expected-supply-cap?
                                             expected-mint-converged?)]
                  (and
                   (= expected-demand-gate? (:demand-gate-compliant? sla-res))
                   (= expected-supply-cap? (:supply-cap-compliant? sla-res))
                   (= expected-redundant? (:redundant-infra? sla-res))
                   (= expected-quorum? (:quorum-met? sla-res))
                   (= expected-finality? (:finality-healthy? sla-res))
                   (= expected-zero-failed? (:zero-failed-receipts? sla-res))
                   (= expected-healthy? (:sla-healthy? sla-res))))))

(deftest test-evaluate-treasury-sla-telemetry-k-bps
  (testing "evaluate-treasury-sla extracts k_bps from statusz telemetry and marks source :telemetry"
    (let [snaps {:node1 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0 k_bps=3000"}
                 :node2 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0 k_bps=3000"}
                 :node3 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0 k_bps=3000"}}
          res (treasury/evaluate-treasury-sla snaps)]
      (is (and (= 3000 (:demand-gate-k-bps res))
               (= :telemetry (:k-bps-source res))
               (true? (:demand-gate-compliant? res))))
      (is (true? (:sla-healthy? res)))))

  (testing "evaluate-treasury-sla fails closed when telemetry k_bps exceeds 5000 bps"
    (let [snaps {:node1 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0 k_bps=5500"}
                 :node2 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0 k_bps=5000"}
                 :node3 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0 k_bps=5000"}}
          res (treasury/evaluate-treasury-sla snaps)]
      (is (and (= 5500 (:demand-gate-k-bps res))
               (= :telemetry (:k-bps-source res))
               (false? (:demand-gate-compliant? res))))
      (is (false? (:sla-healthy? res)))))

  (testing "evaluate-treasury-sla falls back to configured default when k_bps telemetry absent"
    (let [snaps {:node1 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0"}
                 :node2 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0"}
                 :node3 {:statusz "role=validator epoch=10 finalized_epoch=10 minted=0 supply=1000 failed_receipts=0"}}
          res (treasury/evaluate-treasury-sla snaps)]
      (is (and (= treasury/default-k-bps (:demand-gate-k-bps res))
               (= :configured-default (:k-bps-source res))
               (true? (:demand-gate-compliant? res))))
      (is (true? (:sla-healthy? res))))))

;; =============================================================================
;; Graduated from bip058_h2_h4_treasury_and_refund_test.cljc,
;; bip058_w1_burn_and_recycle_test.cljc, and
;; bip058_w2_active_duty_and_fee_controller_test.cljc (BIP-071 Wave 1)
;; =============================================================================

(defn- make-bme-keypair [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "bip058|" label)))
        kp (crypto/pure-ed25519-keypair seed)]
    {:pubkey (basalt/bytes->hex (:public kp))
     :priv (:private kp)}))

(defspec ^{:doc "calculate-demand-gated-mint is overflow-safe and exact up to 4.2e15 sub-unit scale."}
  prop-demand-gated-mint-overflow-safe-exact 80
  (prop/for-all [r (gen/choose 0 4200000000000000)
                 k (gen/choose 0 10000)]
                (let [eff-k (min treasury/max-k-bps k)
                      out (treasury/calculate-demand-gated-mint r k)
                      expected (+ (* (quot r 10000) eff-k)
                                  (quot (* (rem r 10000) eff-k) 10000))]
                  (and (>= out 0) (<= out r) (= out expected)))))

(defspec ^{:doc "distribute-shares is permutation-invariant, integer-valued, dust-bounded, and overflow-safe."}
  prop-distribute-shares-conservation-and-order-invariance 80
  (prop/for-all [amt (gen/choose 0 1000000000000)
                 weights (gen/map (gen/elements ["n1" "n2" "n3" "n4" "n5" "n6"])
                                  (gen/choose 0 1000000000)
                                  {:min-elements 1 :max-elements 6})]
                (let [rev-weights (into (array-map) (reverse (seq weights)))
                      s1 (treasury/distribute-shares amt weights)
                      s2 (treasury/distribute-shares amt rev-weights)
                      sum-s1 (reduce + 0 (vals s1))
                      pos-n (count (filter pos? (vals weights)))]
                  (and (= s1 s2)
                       (every? integer? (vals s1))
                       (<= sum-s1 amt)
                       (if (pos? pos-n) (< (- amt sum-s1) pos-n) (zero? sum-s1))))))

(defspec ^{:doc "ech->sub-units and sub-units->ech-floor round-trip exactly across [0, hard-cap] within JS MAX_SAFE_INTEGER."}
  prop-sub-unit-roundtrip-and-safe-sum 100
  (prop/for-all [a (gen/choose 0 treasury/hard-cap)
                 b (gen/choose 0 treasury/hard-cap)]
                (let [sa (treasury/ech->sub-units a)
                      sb (treasury/ech->sub-units b)]
                  (and (>= sa 0)
                       (<= sa treasury/hard-cap-sub-units)
                       (<= (+ sa sb) treasury/js-max-safe-integer)
                       (= a (treasury/sub-units->ech-floor sa))
                       (= b (treasury/sub-units->ech-floor sb))))))

(defspec ^{:doc "recycle-floor-k-bps is bounded in [base, 9900], strictly < 10000, and monotonically non-increasing in S_circ."}
  prop-recycle-floor-k-bps-monotonic-and-capped 100
  (prop/for-all [s1 (gen/choose 0 treasury/hard-cap)
                 s2 (gen/choose 0 treasury/hard-cap)
                 base-k (gen/choose 0 9900)
                 req-max-k (gen/choose 0 15000)]
                (let [[lo hi] (if (<= s1 s2) [s1 s2] [s2 s1])
                      opts {:base-k-bps base-k :recycle-max-k-bps req-max-k}
                      k-lo (treasury/recycle-floor-k-bps lo opts)
                      k-hi (treasury/recycle-floor-k-bps hi opts)
                      eff-max (max base-k (min treasury/recycle-max-k-bps req-max-k))]
                  (and (>= k-lo base-k)
                       (<= k-lo treasury/recycle-max-k-bps)
                       (<= k-lo eff-max)
                       (< k-lo 10000)
                       (>= k-hi base-k)
                       (<= k-hi treasury/recycle-max-k-bps)
                       (>= k-lo k-hi)))))

(defspec ^{:doc "total-supply-ech >= circulating-supply-ech >= 0 and S_circ ignores custody & locked escrow balances."}
  prop-circulating-supply-excludes-custody-and-escrows 80
  (prop/for-all [cust-bal (gen/choose 0 18900000000)
                 user-bal (gen/choose 0 10000000000)
                 esc-locked (gen/choose 0 5000000000)
                 esc-released (gen/choose 0 5000000000)]
                (let [st {:ledger {"cust-1" {:balance cust-bal} "user-1" {:balance user-bal}}
                          :cells {"e1" {:amount esc-locked :status :live}
                                  "e2" {:amount esc-released :status :spent}}
                          :custody-pubkeys #{"CUST-1"}}
                      tot (treasury/total-supply-ech st)
                      circ (treasury/circulating-supply-ech st)]
                  (and (= tot (+ cust-bal user-bal esc-locked))
                       (= circ user-bal)
                       (>= circ 0)
                       (<= circ tot)))))

(defspec ^{:doc "Repeated burn-and-recycle epochs NEVER breach 42B hard cap and preserve exact mint accounting."}
  prop-burn-and-recycle-never-breaches-hard-cap 80
  (prop/for-all [init-supply (gen/choose 0 treasury/hard-cap)
                 custody-frac (gen/choose 0 100)
                 trailing-burn (gen/choose 0 5000000000)]
                (let [cust-bal (quot (* init-supply custody-frac) 100)
                      circ-bal (- init-supply cust-bal)
                      ledger {"cust" (account/map->AccountState {:balance cust-bal :seq 0 :deps []})
                              "user" (account/map->AccountState {:balance circ-bal :seq 0 :deps []})}
                      res (treasury/process-treasury-epoch
                           {:emission-mode :burn-and-recycle
                            :trailing-burns [trailing-burn]
                            :n-epochs 1
                            :ledger ledger
                            :custody-pubkeys #{"cust"}
                            :validators ["v1"]
                            :mesh-nodes ["m1"]})
                      next-supply (+ init-supply (:actual-minted res))]
                  (and (<= (:effective-k-bps res) treasury/recycle-max-k-bps)
                       (<= next-supply treasury/hard-cap)
                       (<= (:actual-minted res) (:epoch-mint res))
                       (= (:epoch-mint res) (+ (:actual-minted res) (:mint-dust res) (:unclaimed-mint res)))))))

(defspec ^{:doc "integer-sqrt satisfies exact floor bounds r^2 <= n < (r+1)^2 up to 4.2e15 sub-unit scale."}
  prop-integer-sqrt-exact-bounds 100
  (prop/for-all [n (gen/one-of [(gen/choose 0 1000)
                                (gen/choose 1000000 1000000000000)
                                (gen/choose 4199999000000000 treasury/hard-cap-sub-units)])]
                (let [r (treasury/integer-sqrt n)
                      r1 (inc r)]
                  #?(:clj (let [bn (bigint n) br (bigint r) br1 (bigint r1)]
                            (and (<= (* br br) bn) (< bn (* br1 br1))))
                     :cljs (let [bn (js/BigInt (js/Math.trunc n))
                                 br (js/BigInt (js/Math.trunc r))
                                 br1 (js/BigInt (js/Math.trunc r1))]
                             (and (boolean (js* "(~{} * ~{}) <= ~{}" br br bn))
                                  (boolean (js* "~{} < (~{} * ~{})" bn br1 br1))))))))

(defspec ^{:doc "Active-duty distribution is permutation-invariant, enforces share <= 33%, excludes zero work, and conserves M when active >= 4."}
  prop-active-duty-distribution-conservation-cap-and-permutation 80
  (prop/for-all [amt (gen/one-of [(gen/choose 0 50000) (gen/choose 1000000 1000000000000)])
                 works (gen/vector (gen/choose 0 100000000000) 1 8)]
                (let [entries (map-indexed (fn [idx w] [(str "node-" idx) w]) works)
                      r1 (treasury/distribute-active-duty-shares amt (into (array-map) entries))
                      r2 (treasury/distribute-active-duty-shares amt (into (array-map) (reverse entries)))
                      active-cnt (count (filter pos? works))
                      cap (quot (* amt treasury/active-duty-s-max-bps) 10000)
                      total-alloc (reduce + 0 (vals r1))]
                  (and (= r1 r2)
                       (every? integer? (vals r1))
                       (every? pos? (vals r1))
                       (every? #(<= % cap) (vals r1))
                       (<= total-alloc amt)
                       (if (zero? active-cnt)
                         (empty? r1)
                         (if (>= (* active-cnt cap) amt)
                           (= total-alloc amt)
                           (= total-alloc (* active-cnt cap))))))))

(defspec ^{:doc "EIP-1559 controller obeys exact deadband hold, bounded relative step <= max-step-bps, and [min..max] clamping."}
  prop-eip1559-controller-deadband-step-and-bounds 80
  (prop/for-all [cur-scale (gen/choose treasury/min-fee-scale-bps treasury/max-fee-scale-bps)
                 target (gen/choose 1000 1000000000)
                 actual (gen/choose 0 2000000000)]
                (let [res (treasury/step-fee-scale-controller {:fee-scale-bps cur-scale :target-burn target :actual-burn actual})
                      low-th (quot (* target 9000) 10000)
                      high-th (quot (* target 11000) 10000)
                      next-sc (:fee-scale-bps res)
                      max-delta (max 1 (quot (* cur-scale treasury/default-fee-max-step-bps) 10000))]
                  (and (>= next-sc treasury/min-fee-scale-bps)
                       (<= next-sc treasury/max-fee-scale-bps)
                       (cond
                         (and (>= actual low-th) (<= actual high-th))
                         (and (= :hold (:action res)) (= next-sc cur-scale) (= 0 (:delta-bps res)))
                         (> actual high-th)
                         (and (= :lower (:action res)) (<= next-sc cur-scale) (<= (- cur-scale next-sc) max-delta))
                         :else
                         (and (= :raise (:action res)) (>= next-sc cur-scale) (<= (- next-sc cur-scale) max-delta)))))))

(defspec ^{:doc "burn/scale-burn-amount is overflow-safe up to 4.2e15 sub-unit scale and preserves >= min-floor."}
  prop-scale-burn-amount-bounds-and-conservation 80
  (prop/for-all [[base-amt scale-bps]
                 (gen/one-of
                  [(gen/tuple (gen/choose 0 5000) (gen/choose 0 200000))
                   (gen/tuple (gen/choose 100000 90000000000000) (gen/choose 0 200000))
                   (gen/tuple (gen/choose 4199999000000000 treasury/hard-cap-sub-units) (gen/choose 0 20000))])]
                (let [out (burn/scale-burn-amount base-amt scale-bps 1)
                      clamped-sc (max burn/min-fee-scale-bps (min burn/max-fee-scale-bps scale-bps))
                      expected #?(:clj (max 1N (quot (* (bigint base-amt) (bigint clamped-sc)) 10000N))
                                  :cljs (let [bb (js/BigInt (js/Math.trunc base-amt))
                                              bs (js/BigInt (js/Math.trunc clamped-sc))
                                              tenk (js/BigInt 10000)
                                              q (js/Number (js* "(~{} * ~{}) / ~{}" bb bs tenk))]
                                          (max 1 q)))]
                  (if (zero? base-amt)
                    (zero? out)
                    (and (integer? out) (>= out 1) (= out (long expected)))))))

(deftest tokenomics-v3-burn-and-recycle-and-active-duty-test
  (testing "Overflow-safe mint/distribute-shares & cross-subnet :refund-rollup-escrow exemption"
    (is (and (= 2100000000000000 (treasury/calculate-demand-gated-mint 4200000000000000 5000))
             (= 1050000000000000 (treasury/calculate-demand-gated-mint 4200000000000000 2500))
             (= 420000000000 (treasury/calculate-demand-gated-mint 4200000000000000 1))))
    (let [s (treasury/split-mint 4200000000000000 20)
          s-a (treasury/distribute-shares 100000000000000 {"node-a" 1000000000000 "node-b" 3000000000000})
          s-b (treasury/distribute-shares 100000000000000 (array-map "node-b" 3000000000000 "node-a" 1000000000000))]
      (is (and (= [840000000000000 3360000000000000] [(:streamlet s) (:mesh s)])
               (= s-a s-b)
               (= {"node-a" 25000000000000 "node-b" 75000000000000} s-a)))
      (is (= {"node-1" 25 "node-2" 75} (treasury/distribute-shares 100 {"node-1" 10.0 "node-2" 30.0}))))
    (let [payer (:principal-id (bech32m/principal->bech32m "1111111111111111111111111111111111111111111111111111111111111111"))
          op (:principal-id (bech32m/principal->bech32m "2222222222222222222222222222222222222222222222222222222222222222"))
          cid-a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          root-state (assoc (sm/init-state [] "n1" (merge config/default-config
                                                          {:subnet-id "devnet.bitecho.org"
                                                           :genesis-ledger {payer {:balance 1000 :seq 0 :deps []}
                                                                            op {:balance 0 :seq 0 :deps []}}}))
                            :subnet-id "devnet.bitecho.org" :epoch 10)
          st-locked (:state (sm/handle-event root-state {:type :lock-rollup-escrow :subnet-id "bitecho.org/dev" :genesis-cid cid-a :dac-id "dac-child-refund-001" :payer payer :operator op :asset-id :ECHO :cap 400 :expiry-epoch 15 :settlement-grace-epochs 2}))
          st-refunded (:state (sm/handle-event (assoc st-locked :epoch 20) {:type :refund-rollup-escrow :subnet-id "bitecho.org/dev" :dac-id "dac-child-refund-001"}))
          r-bcast (sm/handle-event root-state {:type :broadcast :subnet-id "bitecho.org/dev"})]
      (is (and (= 600 (get-in st-locked [:ledger payer :balance]))
               (zero? (get-in st-locked [:diagnostics :subnet-mismatch-dropped] 0))
               (zero? (get-in st-refunded [:diagnostics :subnet-mismatch-dropped] 0))
               (= 1000 (get-in st-refunded [:ledger payer :balance]))))
      (is (= 1 (get-in r-bcast [:state :diagnostics :subnet-mismatch-dropped])))))

  (testing "Sub-unit constants, recycle-floor k(S_circ) pinned vectors, S_circ custody exclusion & burn-and-recycle mint"
    (is (and (= [42000000000 100000 9007199254740991 4200000000000000]
                [treasury/hard-cap treasury/sub-units-per-ech treasury/js-max-safe-integer treasury/hard-cap-sub-units])
             (<= (* 2 treasury/hard-cap-sub-units) treasury/js-max-safe-integer)
             (= [0 0 100000 1] [(treasury/ech->sub-units -50) (treasury/sub-units->ech-floor -100000) (treasury/ech->sub-units 1) (treasury/sub-units->ech-floor 199999)])
             (= [5000 9900 3000000000 3000000000]
                [treasury/recycle-base-k-bps treasury/recycle-max-k-bps treasury/default-recycle-floor-ech treasury/default-recycle-glide-band-ech])
             (= [5000 5000 5765 7450 9134 9900 9900 9900 9900]
                (mapv #(treasury/recycle-floor-k-bps % {}) [18900000000 6000000000 5250000000 4500000000 3750000000 3000000000 1000000000 0 -100]))
             (and (= 9900 (treasury/recycle-floor-k-bps 0 {:recycle-max-k-bps 10000}))
                  (= 9900 (treasury/recycle-floor-k-bps 0 {:recycle-max-k-bps 15000}))
                  (= 9900 (treasury/recycle-floor-k-bps 6000000000 {:base-k-bps 10000 :recycle-max-k-bps 10000})))))
    (let [sc-state {:ledger {"AABBCC01" (account/map->AccountState {:balance 4200000000 :seq 0 :deps []})
                             "DDEEFF02" (account/map->AccountState {:balance 6300000000 :seq 0 :deps []})
                             "11223344" (account/map->AccountState {:balance 3500000000 :seq 1 :deps []})
                             "55667788" (account/map->AccountState {:balance 1000000000 :seq 2 :deps []})}
                    :cells {"esc-1" {:cell-id "esc-1" :amount 500000000 :status :live}
                            "esc-2" {:cell-id "esc-2" :amount 250000000 :status :spent}}
                    :custody-pubkeys #{"aabbcc01" "DDEEFF02"}}
          treasury-kp (make-bme-keypair "treasury-auth")
          val-1 (make-bme-keypair "val-1")
          mesh-1 (make-bme-keypair "mesh-1")
          cust-1 (make-bme-keypair "cust-1")
          ledger {(:pubkey cust-1) (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                  (:pubkey val-1) (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})}
          res (treasury/process-treasury-epoch {:emission-mode :burn-and-recycle :trailing-burns [1000000] :n-epochs 1 :total-minted 25000000000 :ledger ledger :custody-pubkeys #{(:pubkey cust-1)} :validators [(:pubkey val-1)] :mesh-nodes [(:pubkey mesh-1)]})
          st1 (treasury/apply-epoch-mint {:treasury-pubkey (:pubkey treasury-kp) :config {:emission-mode :burn-and-recycle} :ledger ledger :total-minted 25000000000 :minted-epochs #{}}
                                         {:epoch 42 :allocations (:all-mint-shares res) :epoch-gate (:epoch-mint res) :mint-dust (:mint-dust res) :signature (treasury/sign-epoch-mint (:priv treasury-kp) 42 (:all-mint-shares res) (:mint-dust res))})
          st-near {:treasury-pubkey (:pubkey treasury-kp) :config {:emission-mode :burn-and-recycle}
                   :ledger {(:pubkey val-1) (account/map->AccountState {:balance 41999500000 :seq 0 :deps []})}
                   :cells {"e-cap" {:cell-id "e-cap" :amount 400000 :status :live}} :total-minted 0 :minted-epochs #{}}
          st-rej (treasury/apply-epoch-mint st-near {:epoch 43 :allocations {(:pubkey mesh-1) 100001} :epoch-gate 200000 :mint-dust 0 :signature (treasury/sign-epoch-mint (:priv treasury-kp) 43 {(:pubkey mesh-1) 100001} 0)})
          st-ok (treasury/apply-epoch-mint st-near {:epoch 44 :allocations {(:pubkey mesh-1) 100000} :epoch-gate 200000 :mint-dust 0 :signature (treasury/sign-epoch-mint (:priv treasury-kp) 44 {(:pubkey mesh-1) 100000} 0)})
          res-legacy (treasury/process-treasury-epoch {:trailing-burns [1000000] :n-epochs 1 :k-bps 9900 :total-minted 23100000000 :validators [(:pubkey val-1)] :mesh-nodes [(:pubkey mesh-1)]})
          snaps (vec (repeat 3 {:fin-epoch 10 :minted 25000000000 :supply 15000000000 :failed-rcpts 0 :k-bps 9900}))]
      (is (and (= [15500000000 4500000000 4500000000 0 7450]
                  [(treasury/total-supply-ech sc-state) (treasury/circulating-supply-ech sc-state)
                   (treasury/circulating-supply-ech 15500000000 10500000000 500000000)
                   (treasury/circulating-supply-ech 1000 2000 500)
                   (treasury/recycle-floor-k-bps (treasury/circulating-supply-ech sc-state) {})])
               (= [:burn-and-recycle 14500000000 4500000000 7450 27500000000 745000 745000]
                  [(:emission-mode res) (:total-supply-ech res) (:circulating-supply-ech res) (:effective-k-bps res) (:conditional-reserve-ech res) (:epoch-mint res) (:actual-minted res)])
               (and (contains? (:minted-epochs st1) 42)
                    (= (+ 25000000000 745000) (:total-minted st1))
                    (= (+ 14500000000 745000) (treasury/total-supply-ech st1))
                    (= st-near st-rej)
                    (contains? (:minted-epochs st-ok) 44)
                    (= treasury/hard-cap (treasury/total-supply-ech st-ok))
                    (= [0 500000] [(:epoch-mint res-legacy) (:demand-gate res-legacy)])
                    (true? (:sla-healthy? (treasury/evaluate-treasury-sla snaps {:emission-mode :burn-and-recycle}))))
               (false? (:sla-healthy? (treasury/evaluate-treasury-sla snaps)))))))

  (testing "integer-sqrt, concave active-duty 33% cap, EIP-1559 controller & burn/effective-signaling-burn-floor"
    (is (= [0 0 0 1 1 1 2 2 3 3 4 9 10 64807406 64807406 64807406 64807407]
           (mapv treasury/integer-sqrt [nil -100 0 1 2 3 4 8 9 15 16 99 100 treasury/hard-cap-sub-units 4199999872462836 4200000002063648 4200000002063649])))
    (is (= [3300 10000 100 100000 500 1250 1000 168 8760]
           [treasury/active-duty-s-max-bps treasury/default-fee-scale-bps treasury/min-fee-scale-bps treasury/max-fee-scale-bps treasury/default-fee-target-annual-bps treasury/default-fee-max-step-bps treasury/default-fee-deadband-bps treasury/default-trailing-burn-epochs treasury/default-epochs-per-year]))
    (let [r-whale (treasury/distribute-active-duty-shares 10000 {"whale" 100000000 "n1" 100 "n2" 100 "n3" 100 "passive-zero" 0 "passive-neg" -50})
          r-tie1 (treasury/distribute-active-duty-shares 10 (array-map "dd" 1 "bb" 1 "cc" 1 "aa" 1))
          r-tie2 (treasury/distribute-active-duty-shares 10 (array-map "aa" 1 "cc" 1 "dd" 1 "bb" 1))
          r-big (treasury/distribute-active-duty-shares 4000000000000000 {"a" treasury/hard-cap-sub-units "b" 400000000000000 "c" 100000000000000 "d" 25000000000000})]
      (is (and (= {"whale" 3300 "n1" 2234 "n2" 2233 "n3" 2233} r-whale)
               (= {"w1" 3300 "w2" 3300 "w3" 3300 "tiny" 100} (treasury/distribute-active-duty-shares 10000 {"w1" 100000000 "w2" 100000000 "w3" 100000000 "tiny" 1}))
               (= r-tie1 r-tie2 {"aa" 3 "bb" 3 "cc" 2 "dd" 2})
               (= {"solo" 3300} (treasury/distribute-active-duty-shares 10000 {"solo" 10000} {:s-max-bps 9000}))
               (= {"a" 3300 "b" 3300} (treasury/distribute-active-duty-shares 10000 {"a" 10000 "b" 10000}))
               (= {"a" 3300 "b" 3300 "c" 3300} (treasury/distribute-active-duty-shares 10000 {"a" 10000 "b" 10000 "c" 10000}))
               (every? #(<= % (* (quot 4000000000000000 10000) treasury/active-duty-s-max-bps)) (vals r-big))))
      (is (= 4000000000000000 (reduce + 0 (vals r-big)))))
    (is (= [9589041 2876712 0] (mapv treasury/target-window-burn [10000000000 3000000000 0])))
    (let [step #(treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn % :fee-scale-bps 10000})
          shocks (reduce (fn [st actual] (merge st (treasury/step-fee-scale-controller (assoc st :target-burn 1000000 :actual-burn actual))))
                         {:fee-scale-bps 10000 :direction-flips 0}
                         (concat (repeat 5 5000000) (repeat 4 1000000) (repeat 4 200000)))
          above-6b (treasury/evaluate-burn-and-recycle-controllers {:circulating-supply-ech 8900000000 :actual-burn 20000000 :fee-scale-bps 10000})
          below-6b (treasury/evaluate-burn-and-recycle-controllers {:circulating-supply-ech 4500000000 :actual-burn 10000000 :fee-scale-bps 10000})]
      (is (and (and (= :hold (:action (step 9000)) (:action (step 10000)) (:action (step 11000)))
                    (= [10125 9875 11250 8750] (mapv #(:fee-scale-bps (step %)) [8999 11001 0 50000]))
                    (< (:fee-scale-bps shocks) 10000)
                    (= 1 (:direction-flips shocks)))
               (= [:eip1559-fee-scale :recycle-floor-k-bps :lower 5000 false]
                  [(:primary-controller above-6b) (:backstop-controller above-6b) (:action above-6b) (:effective-k-bps above-6b) (:backstop-active? above-6b)])
               (= [7450 true] [(:effective-k-bps below-6b) (:backstop-active? below-6b)]))))
    (let [treasury-kp (make-bme-keypair "w2-treasury")
          cust-kp (make-bme-keypair "w2-custody")
          v0 (make-bme-keypair "w2-v0-whale")
          v1 (make-bme-keypair "w2-v1")
          v2 (make-bme-keypair "w2-v2")
          v3 (make-bme-keypair "w2-v3")
          passive-kp (make-bme-keypair "w2-passive")
          ledger {(:pubkey cust-kp) (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                  (:pubkey v0) (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})
                  (:pubkey passive-kp) (account/map->AccountState {:balance 0 :seq 0 :deps []})}
          res (treasury/process-treasury-epoch
               {:emission-mode :burn-and-recycle :active-duty-only? true :fee-controller-enabled? true :fee-scale-bps 10000
                :trailing-burns [10000000] :n-epochs 1 :window-epochs 1 :ledger ledger :custody-pubkeys #{(:pubkey cust-kp)}
                :validators [(:pubkey v0) (:pubkey v1) (:pubkey v2) (:pubkey v3) (:pubkey passive-kp)]
                :validator-attested-work {(:pubkey v0) 100000000 (:pubkey v1) 100 (:pubkey v2) 100 (:pubkey v3) 100 (:pubkey passive-kp) 0}
                :mesh-nodes {(:pubkey v0) 100000000 (:pubkey v1) 100 (:pubkey v2) 100 (:pubkey v3) 100}})
          st1 (treasury/apply-epoch-mint {:treasury-pubkey (:pubkey treasury-kp) :config {:emission-mode :burn-and-recycle} :ledger ledger :minted-epochs #{}}
                                         {:epoch 7 :allocations (:all-mint-shares res) :epoch-gate (:epoch-mint res) :mint-dust (:mint-dust res) :signature (treasury/sign-epoch-mint (:priv treasury-kp) 7 (:all-mint-shares res) (:mint-dust res))})]
      (is (and (= 7450 (:effective-k-bps res))
               (true? (:active-duty-only? res))
               (= 3300 (:validator-stake-saturation-bps res))
               (<= (get (:streamlet-shares res) (:pubkey v0) 0) (quot (* (:m-streamlet res) 3300) 10000))
               (<= (get (:mesh-shares res) (:pubkey v0) 0) (quot (* (:m-mesh res) 3300) 10000))
               (nil? (get (:all-mint-shares res) (:pubkey passive-kp)))
               (= (:epoch-mint res) (:actual-minted res))
               (= :lower (get-in res [:fee-controller :action]))
               (< (:fee-scale-bps res) 10000)
               (contains? (:minted-epochs st1) 7)))
      (is (<= (treasury/total-supply-ech st1) treasury/hard-cap)))
    (is (= [100 100 1 2 17 150 0]
           (mapv burn/effective-signaling-burn-floor
                 [{}
                  {:config {:fee-scale-bps 176}}
                  {:config {:fee-controller-enabled? true :fee-scale-bps 176}}
                  {:config {:fee-controller-enabled? true :fee-scale-bps 176 :min-scaled-burn-floor 2}}
                  {:config {:fee-controller-enabled? true :min-signaling-burn 1000 :fee-scale-bps 176}}
                  {:config {:fee-controller-enabled? true :fee-scale-bps 15000}}
                  {:config {:economy-enabled? false :fee-controller-enabled? true :fee-scale-bps 15000}}])))))
