(ns bitecho.d59-burn-receipt-catchup-test
  "Strict-TDD generative and scenario tests for Validator Quorum Ledger Catch-Up
   (closing the restart/gap-jump burn-receipt balance divergence bug observed 2026-11-30)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.light-node.core :as light-core]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-validator-identities
  [n prefix]
  (mapv (fn [i]
          (let [kp (crypto/generate-keypair (str prefix "-" i))
                pub-bytes (:public-key kp)
                priv-bytes (:private-key kp)
                pub-hex (basalt/bytes->hex pub-bytes)]
            {:id (str prefix "-" i)
             :pubkey-bytes pub-bytes
             :privkey-bytes priv-bytes
             :pubkey-hex pub-hex}))
        (range n)))

(defn- make-validator-state
  [validators ledger finalized-epoch block-hash]
  {:validators (mapv :pubkey-hex validators)
   :ledger ledger
   :last-executed-finalized-epoch finalized-epoch
   :latest-finalized-block-hash block-hash
   :finalized-blocks #{block-hash}
   :blocks {block-hash {:hash block-hash :epoch finalized-epoch :parent-hash "genesis"}}
   :epoch finalized-epoch
   :epoch-burns {finalized-epoch 3600}
   :needs-ledger-reconcile? true})

(deftest test-staggered-validator-restarts-burn-drift-and-quorum-heal
  (testing "Reproduces 2026-11-30 3-vs-1-vs-1-vs-1 Axiom balance split (RED without reconcile) and proves quorum self-healing (GREEN with reconcile)"
    (let [vals6 (make-validator-identities 6 "val-d59")
          [v-node1 v-node2 v-node3 v-ns1 v-ns2 v-ns3] vals6
          axiom-kp (crypto/generate-keypair "axiom-d59")
          axiom-pk (basalt/bytes->hex (:public-key axiom-kp))
          deps ["9ca351bb56f8c7209a47f30fc6065ef8411741f2a4b7ff9d5d7005c7af345471"]
          mk-ledger (fn [bal]
                      {axiom-pk (account/map->AccountState {:balance bal :seq 9 :deps deps})})
          ;; Exact 2026-11-30 incident balances at finalized_epoch=157276:
          ;; node1/2/3 = 49,131,150; ns1 = +11,000; ns3 = +1,200; ns2 = +500
          st-node1 (make-validator-state vals6 (mk-ledger 49131150) 157276 "blk-157276")
          st-node2 (make-validator-state vals6 (mk-ledger 49131150) 157276 "blk-157276")
          st-node3 (make-validator-state vals6 (mk-ledger 49131150) 157276 "blk-157276")
          st-ns1-drifted (make-validator-state vals6 (mk-ledger 49142150) 157276 "blk-157276")
          st-ns2-drifted (make-validator-state vals6 (mk-ledger 49131650) 157276 "blk-157276")
          st-ns3-drifted (make-validator-state vals6 (mk-ledger 49132350) 157276 "blk-157276")
          ;; 1. Prove the bug: without reconciliation on restart, light-node sees validator-state-disagreement
          snaps-before (mapv (fn [[v st]]
                               (core-mesh/build-validator-chain-state-snapshot st v axiom-pk "n-before"))
                             [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3]
                              [v-ns1 st-ns1-drifted] [v-ns2 st-ns2-drifted] [v-ns3 st-ns3-drifted]])
          sel-before (light-core/verify-chain-state-quorum
                      snaps-before {:trusted-validators (mapv :pubkey-hex vals6)
                                    :expected-nonce "n-before"
                                    :expected-pubkey axiom-pk})]
      (is (false? (:ok? sel-before)))
      (is (= "validator-state-disagreement" (:error sel-before)))

      ;; 2. Axiom M1/M2: prove that on the ALREADY-SPLIT 3-vs-1-vs-1-vs-1 Nov-30 fleet state,
      ;;    reconcile-quorum-ledger-sync FAILS CLOSED (:ledger-quorum-sync-disagreement) until
      ;;    one-time repair restores >=4/6 agreeing peers!
      (let [split-resps (mapv (fn [[v st]] (core-mesh/build-signed-ledger-sync-response st v "sync-split"))
                              [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3]
                               [v-ns2 st-ns2-drifted] [v-ns3 st-ns3-drifted]])
            [st-ns1-still-split effs-split] (core-mesh/reconcile-quorum-ledger-sync st-ns1-drifted split-resps "sync-split")]
        (is (= 49142150 (get-in st-ns1-still-split [:ledger axiom-pk :balance])))
        (is (some #(= :ledger-quorum-sync-disagreement (:reason %)) effs-split)))

      ;; 3. Prove post-repair & steady-state prevention: once one-time repair aligns ns2 to the
      ;;    canonical node1/2/3 ledger (4/6 agreeing), ns1 and ns3 self-heal sequentially to 6/6!
      (let [st-ns2-repaired (make-validator-state vals6 (mk-ledger 49131150) 157276 "blk-157276")
            quorum-peers [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3] [v-ns2 st-ns2-repaired]]
            resps-ns1 (mapv (fn [[v st]] (core-mesh/build-signed-ledger-sync-response st v "sync-ns1"))
                            quorum-peers)
            [st-ns1-healed effs-ns1] (core-mesh/reconcile-quorum-ledger-sync st-ns1-drifted resps-ns1 "sync-ns1")
            resps-ns3 (mapv (fn [[v st]] (core-mesh/build-signed-ledger-sync-response st v "sync-ns3"))
                            [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3] [v-ns1 st-ns1-healed]])
            [st-ns3-healed effs-ns3] (core-mesh/reconcile-quorum-ledger-sync st-ns3-drifted resps-ns3 "sync-ns3")
            snaps-after (mapv (fn [[v st]]
                                (core-mesh/build-validator-chain-state-snapshot st v axiom-pk "n-after"))
                              [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3]
                               [v-ns1 st-ns1-healed] [v-ns2 st-ns2-repaired] [v-ns3 st-ns3-healed]])
            sel-after (light-core/verify-chain-state-quorum
                       snaps-after {:trusted-validators (mapv :pubkey-hex vals6)
                                    :expected-nonce "n-after"
                                    :expected-pubkey axiom-pk})]
        (is (= 49131150 (get-in st-ns1-healed [:ledger axiom-pk :balance])))
        (is (= 49131150 (get-in st-ns3-healed [:ledger axiom-pk :balance])))
        (is (false? (:needs-ledger-reconcile? st-ns1-healed)))
        (is (some #(= :ledger-quorum-reconciled (:reason %)) effs-ns1))
        (is (some #(= :ledger-quorum-reconciled (:reason %)) effs-ns3))
        (is (true? (:ok? sel-after)))
        (is (= 6 (:quorum-count sel-after)))
        (is (= 49131150 (get-in sel-after [:snapshot :balance])))))))

(deftest test-ledger-sync-v4-staleness-lag-bound-and-req-fin-window
  (testing "Axiom v3 M1/L1 + v5 M2/L2: accepts empty-tick +1/+2 lag, rejects below req-fin, pins :ledger-quorum-sync-stale-lag on lag > 2, and refuses ahead-validator epoch burns"
    (let [vals6 (make-validator-identities 6 "lag-d59")
          acct-pk "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          drifted-ledger {acct-pk (account/map->AccountState {:balance 50000 :seq 1 :deps []})}
          quorum-ledger {acct-pk (account/map->AccountState {:balance 48800 :seq 1 :deps []})}
          peer-24 (make-validator-state vals6 quorum-ledger 24 "blk-24")
          peer-23 (make-validator-state vals6 quorum-ledger 23 "blk-23")
          resps-24 (mapv #(core-mesh/build-signed-ledger-sync-response peer-24 % "n-lag") (take 4 vals6))
          resps-23 (mapv #(core-mesh/build-signed-ledger-sync-response peer-23 % "n-lag") (take 4 vals6))
          ;; 1. Positive (empty epoch-25 tick): req-fin=24, local-fin=25 (lag=1 <= 2), no burn at epoch 25 -> accepts & heals
          st-lag1 (assoc (make-validator-state vals6 drifted-ledger 25 "blk-25")
                         :epoch-burns {24 3600}
                         :ledger-sync {:phase :syncing :generation 1 :nonce "n-lag" :request-finalized-epoch 24})
          [st-healed effs-healed] (core-mesh/reconcile-quorum-ledger-sync st-lag1 resps-24 "n-lag")
          ;; 2. Negative (below req-fin): req-fin=24, local-fin=25, peers at 23 < req-fin -> rejects fail-closed
          [st-below effs-below] (core-mesh/reconcile-quorum-ledger-sync st-lag1 resps-23 "n-lag")
          ;; 3. Negative (lag > max-lag=2, Axiom L2): req-fin=24, local-fin=28 (lag=4 > 2), peers at 24 -> pins :ledger-quorum-sync-stale-lag
          st-lag4 (assoc (make-validator-state vals6 drifted-ledger 28 "blk-28")
                         :epoch-burns {24 3600}
                         :ledger-sync {:phase :syncing :generation 1 :nonce "n-lag" :request-finalized-epoch 24})
          [st-stale effs-stale] (core-mesh/reconcile-quorum-ledger-sync st-lag4 resps-24 "n-lag")
          ;; 4. Negative (Axiom M2 ahead-validator burn refusal): req-fin=24, local advances to fin=25 executing
          ;;    a 1,200 burn (48,800, :epoch-burns {24 3600, 25 1200}), peers still at fin=24 (50,000) -> REFUSE adoption!
          peer-24-preburn (make-validator-state vals6 drifted-ledger 24 "blk-24")
          resps-24-preburn (mapv #(core-mesh/build-signed-ledger-sync-response peer-24-preburn % "n-ahead") (take 4 vals6))
          st-ahead-burn (assoc (make-validator-state vals6 quorum-ledger 25 "blk-25")
                               :epoch-burns {24 3600 25 1200}
                               :ledger-sync {:phase :syncing :generation 1 :nonce "n-ahead" :request-finalized-epoch 24})
          [st-ahead-refused effs-ahead] (core-mesh/reconcile-quorum-ledger-sync st-ahead-burn resps-24-preburn "n-ahead")
          ;; 5. Negative (Axiom L8 lag-0 ahead-burn refusal): req-fin=24, local-fin=24 (lag=0),
          ;;    local recorded an in-progress burn at epoch 25 > median-epoch 24 -> REFUSE adoption!
          st-lag0-ahead-burn (assoc (make-validator-state vals6 quorum-ledger 24 "blk-24")
                                    :epoch 25
                                    :epoch-burns {24 3600 25 1200}
                                    :ledger-sync {:phase :syncing :generation 1 :nonce "n-ahead" :request-finalized-epoch 24})
          [st-lag0-refused effs-lag0] (core-mesh/reconcile-quorum-ledger-sync st-lag0-ahead-burn resps-24-preburn "n-ahead")]
      (is (= 48800 (get-in st-healed [:ledger acct-pk :balance])))
      (is (false? (:needs-ledger-reconcile? st-healed)))
      (is (some #(= :ledger-quorum-reconciled (:reason %)) effs-healed))

      (is (= 50000 (get-in st-below [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-below)))
      (is (some #(= :ledger-quorum-sync-unmet (:reason %)) effs-below))

      (is (= 50000 (get-in st-stale [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-stale)))
      (is (= :idle (get-in st-stale [:ledger-sync :phase])))
      (is (some #(= :ledger-quorum-sync-stale-lag (:reason %)) effs-stale))

      (is (= 48800 (get-in st-ahead-refused [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-ahead-refused)))
      (is (= :idle (get-in st-ahead-refused [:ledger-sync :phase])))
      (is (some #(= :ledger-quorum-sync-ahead-burns (:reason %)) effs-ahead))

      (is (= 48800 (get-in st-lag0-refused [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-lag0-refused)))
      (is (= :idle (get-in st-lag0-refused [:ledger-sync :phase])))
      (is (some #(= :ledger-quorum-sync-ahead-burns (:reason %)) effs-lag0)))))

(deftest test-ledger-sync-v5-ignores-validator-reward-timing-diffs
  (testing "Live-fleet v5/v6 (Lumen seq 144 / Axiom L5): 4/6 non-validator quorum heals drifted user accounts and preserves ALL 6 local validator reward accounts"
    (let [vals6 (make-validator-identities 6 "rew-d59")
          acct-pk "302a300506032b6570032100cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          mk-val-rewards (fn [offset]
                           (into {}
                                 (map-indexed (fn [i v]
                                                [(:pubkey-hex v)
                                                 (account/map->AccountState {:balance (+ 1000000 (* 100 i) offset)
                                                                             :seq 0
                                                                             :deps []})])
                                              vals6)))
          ;; 4 peers agree on user account (49130650) while each peer has distinct validator reward balances!
          peer-resps (mapv (fn [idx]
                             (let [v (nth vals6 idx)
                                   l (assoc (mk-val-rewards (+ 17 (* idx 13)))
                                            acct-pk (account/map->AccountState {:balance 49130650 :seq 9 :deps []}))
                                   st (make-validator-state vals6 l 158085 "blk-158085")]
                               (core-mesh/build-signed-ledger-sync-response st v "n-v5")))
                           (range 4))
          local-rewards (mk-val-rewards 999)
          local-st (make-validator-state vals6
                                         (assoc local-rewards
                                                acct-pk (account/map->AccountState {:balance 49141650 :seq 9 :deps []}))
                                         158085 "blk-158085")
          [healed effs] (core-mesh/reconcile-quorum-ledger-sync local-st peer-resps "n-v5")]
      (is (= 49130650 (get-in healed [:ledger acct-pk :balance])))
      (doseq [[i v] (map-indexed vector vals6)]
        (is (= (+ 1000000 (* 100 i) 999)
               (get-in healed [:ledger (:pubkey-hex v) :balance]))))
      (is (false? (:needs-ledger-reconcile? healed)))
      (is (some #(= :ledger-quorum-reconciled (:reason %)) effs)))))

(defspec ^{:doc "Canonical ledger SHA-256 digest is deterministic across record vs plain map and insertion order."}
  prop-canonical-ledger-hash-deterministic 40
  (prop/for-all [entries (gen/map (gen/fmap #(str "acct-" %) gen/small-integer)
                                  (gen/tuple gen/nat gen/nat)
                                  {:min-elements 1 :max-elements 8})]
                (let [m1 (into {} (map (fn [[k [b s]]] [k (account/map->AccountState {:balance b :seq s :deps []})]) entries))
                      m2 (into {} (reverse (map (fn [[k [b s]]] [k {:balance b :seq s :deps []}]) entries)))]
                  (= (core-mesh/canonical-ledger-hash m1)
                     (core-mesh/canonical-ledger-hash m2)))))

(defspec ^{:doc "Quorum ledger reconciler fails closed under under-quorum, forged sigs, tampered ledger, wrong nonce, Sybils, and stale-epoch rollbacks."}
  prop-reconcile-quorum-ledger-sync-fail-closed-under-byzantine-faults 30
  (prop/for-all [drift-amt (gen/choose 100 50000)
                 fault-mode (gen/elements [:under-quorum :forged-sig :tampered-ledger
                                           :wrong-nonce :sybil-validator :stale-epoch-rollback])]
                (let [vals6 (make-validator-identities 6 "byz")
                      sybil (first (make-validator-identities 1 "sybil"))
                      acct-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      local-ledger {acct-pk (account/map->AccountState {:balance (+ 100000 drift-amt) :seq 5 :deps []})}
                      peer-ledger {acct-pk (account/map->AccountState {:balance 100000 :seq 5 :deps []})}
                      local-st (make-validator-state vals6 local-ledger 500 "blk-500")
                      peer-st (make-validator-state vals6 peer-ledger 505 "blk-505")
                      stale-st (make-validator-state vals6 peer-ledger 490 "blk-490")
                      good-resps (mapv #(core-mesh/build-signed-ledger-sync-response peer-st % "nonce-1")
                                       (take 4 vals6))
                      bad-resps (case fault-mode
                                  :under-quorum (vec (take 3 good-resps))
                                  :forged-sig (mapv #(assoc % :signature "00") good-resps)
                                  :tampered-ledger (mapv #(assoc-in % [:ledger acct-pk :balance] 999999999) good-resps)
                                  :wrong-nonce (mapv #(core-mesh/build-signed-ledger-sync-response peer-st % "wrong-nonce")
                                                     (take 4 vals6))
                                  :sybil-validator (conj (vec (take 3 good-resps))
                                                         (core-mesh/build-signed-ledger-sync-response peer-st sybil "nonce-1"))
                                  :stale-epoch-rollback (mapv #(core-mesh/build-signed-ledger-sync-response stale-st % "nonce-1")
                                                              (take 4 vals6)))
                      [st' effs] (core-mesh/reconcile-quorum-ledger-sync local-st bad-resps "nonce-1")]
                  (and (= (core-mesh/canonical-ledger-hash (:ledger local-st))
                          (core-mesh/canonical-ledger-hash (:ledger st')))
                       (some #(= :diagnose (:effect %)) effs)))))

(defspec ^{:doc "Model-based command-sequence test for single-authority generation-tagged ledger sync lifecycle and stale-generation counting."}
  prop-ledger-sync-shell-lifecycle-model-commands 50
  (prop/for-all [cmds (gen/vector
                       (gen/one-of
                        [(gen/fmap (fn [n] {:cmd :start :nonce (str "n-" n)}) gen/nat)
                         (gen/fmap (fn [[g pk]] {:cmd :resp :gen g :pk (str "v-" pk)})
                                   (gen/tuple (gen/choose 0 5) (gen/choose 0 5)))
                         (gen/fmap (fn [g] {:cmd :complete :gen g}) (gen/choose 0 5))
                         (gen/fmap (fn [g] {:cmd :err :gen g}) (gen/choose 0 5))])
                       1 30)]
                (let [final
                      (reduce
                       (fn [{:keys [st prev-gen ok?]} c]
                         (let [[st' effs]
                               (case (:cmd c)
                                 :start (core-mesh/transition-ledger-sync st {:type :start-sync :nonce (:nonce c)})
                                 :resp (core-mesh/transition-ledger-sync st {:type :response
                                                                             :generation (:gen c)
                                                                             :response {:validator-pubkey (:pk c)}})
                                 :complete (core-mesh/transition-ledger-sync st {:type :complete-sync :generation (:gen c)})
                                 :err (core-mesh/transition-ledger-sync st {:type :sync-error
                                                                            :generation (:gen c)
                                                                            :error "timeout"}))
                               gen-mono? (>= (:generation st') prev-gen)
                               stale? (and (not= :start (:cmd c))
                                           (or (not= :syncing (:phase st))
                                               (not= (:gen c) (:generation st))))
                               stale-counted? (if stale?
                                                (and (> (:dropped st') (:dropped st))
                                                     (some #(= :diagnose (:effect %)) effs))
                                                true)]
                           {:st st' :prev-gen (:generation st') :ok? (and ok? gen-mono? stale-counted?)}))
                       {:st (core-mesh/init-ledger-sync-state) :prev-gen 0 :ok? true}
                       cmds)]
                  (:ok? final))))
