(ns bitecho.economy.burn-and-accountability-test
  "Canonical burn receipt catchup, accountability, Spend-DAC COSE closeout, and broadcast burn enforcement test suite (graduated from D59, D60, D62, D84)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cbor :as cbor]
            [bitecho.config :as config]
            [bitecho.contagion.core :as contagion]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.murmur.core :as murmur]
            [bitecho.state-machine :as sm]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]
            [fressian.core :as fcore])
  #?(:clj (:import [java.security KeyPairGenerator Signature]
                   [java.security.spec ECGenParameterSpec]
                   [java.util Base64 Date])))

;; =============================================================================
;; Graduated from d59_burn_receipt_catchup_test.cljc
;; =============================================================================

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
          sel-before (hub-sync/verify-chain-state-quorum
                      snaps-before {:trusted-validators (mapv :pubkey-hex vals6)
                                    :expected-nonce "n-before"
                                    :expected-pubkey axiom-pk})]
      (is (false? (:ok? sel-before)))
      (is (= "validator-state-disagreement" (:error sel-before)))

      ;; 2. Axiom M1/M2: prove that on the ALREADY-SPLIT 3-vs-1-vs-1-vs-1 Nov-30 fleet state,
      ;;    reconcile-quorum-ledger-sync FAILS CLOSED (:ledger-quorum-sync-disagreement) until
      ;;    one-time repair restores >=4/6 agreeing peers!
      (let [split-resps (mapv (fn [[v st]] (murmur/build-signed-ledger-sync-response st v "sync-split"))
                              [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3]
                               [v-ns2 st-ns2-drifted] [v-ns3 st-ns3-drifted]])
            [st-ns1-still-split effs-split] (sm/reconcile-quorum-ledger-sync st-ns1-drifted split-resps "sync-split")]
        (is (= 49142150 (get-in st-ns1-still-split [:ledger axiom-pk :balance])))
        (is (some #(= :ledger-quorum-sync-disagreement (:reason %)) effs-split)))

      ;; 3. Prove post-repair & steady-state prevention: once one-time repair aligns ns2 to the
      ;;    canonical node1/2/3 ledger (4/6 agreeing), ns1 and ns3 self-heal sequentially to 6/6!
      (let [st-ns2-repaired (make-validator-state vals6 (mk-ledger 49131150) 157276 "blk-157276")
            quorum-peers [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3] [v-ns2 st-ns2-repaired]]
            resps-ns1 (mapv (fn [[v st]] (murmur/build-signed-ledger-sync-response st v "sync-ns1"))
                            quorum-peers)
            [st-ns1-healed effs-ns1] (sm/reconcile-quorum-ledger-sync st-ns1-drifted resps-ns1 "sync-ns1")
            resps-ns3 (mapv (fn [[v st]] (murmur/build-signed-ledger-sync-response st v "sync-ns3"))
                            [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3] [v-ns1 st-ns1-healed]])
            [st-ns3-healed effs-ns3] (sm/reconcile-quorum-ledger-sync st-ns3-drifted resps-ns3 "sync-ns3")
            snaps-after (mapv (fn [[v st]]
                                (core-mesh/build-validator-chain-state-snapshot st v axiom-pk "n-after"))
                              [[v-node1 st-node1] [v-node2 st-node2] [v-node3 st-node3]
                               [v-ns1 st-ns1-healed] [v-ns2 st-ns2-repaired] [v-ns3 st-ns3-healed]])
            sel-after (hub-sync/verify-chain-state-quorum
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
        (is (= 49131150 (-> sel-after :snapshot :balance)))))))

(deftest test-ledger-sync-v4-staleness-lag-bound-and-req-fin-window
  (testing "Axiom v3 M1/L1 + v5 M2/L2: accepts empty-tick +1/+2 lag, rejects below req-fin, pins :ledger-quorum-sync-stale-lag on lag > 2, and refuses ahead-validator epoch burns"
    (let [vals6 (make-validator-identities 6 "lag-d59")
          acct-pk "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          drifted-ledger {acct-pk (account/map->AccountState {:balance 50000 :seq 1 :deps []})}
          quorum-ledger {acct-pk (account/map->AccountState {:balance 48800 :seq 1 :deps []})}
          peer-24 (make-validator-state vals6 quorum-ledger 24 "blk-24")
          peer-23 (make-validator-state vals6 quorum-ledger 23 "blk-23")
          resps-24 (mapv #(murmur/build-signed-ledger-sync-response peer-24 % "n-lag") (take 4 vals6))
          resps-23 (mapv #(murmur/build-signed-ledger-sync-response peer-23 % "n-lag") (take 4 vals6))
          ;; 1. Positive (empty epoch-25 tick): req-fin=24, local-fin=25 (lag=1 <= 2), no burn at epoch 25 -> accepts & heals
          st-lag1 (assoc (make-validator-state vals6 drifted-ledger 25 "blk-25")
                         :epoch-burns {24 3600}
                         :ledger-sync {:phase :syncing :generation 1 :nonce "n-lag" :request-finalized-epoch 24})
          [st-healed effs-healed] (sm/reconcile-quorum-ledger-sync st-lag1 resps-24 "n-lag")
          ;; 2. Negative (below req-fin): req-fin=24, local-fin=25, peers at 23 < req-fin -> rejects fail-closed
          [st-below effs-below] (sm/reconcile-quorum-ledger-sync st-lag1 resps-23 "n-lag")
          ;; 3. Negative (lag > max-lag=2, Axiom L2): req-fin=24, local-fin=28 (lag=4 > 2), peers at 24 -> pins :ledger-quorum-sync-stale-lag
          st-lag4 (assoc (make-validator-state vals6 drifted-ledger 28 "blk-28")
                         :epoch-burns {24 3600}
                         :ledger-sync {:phase :syncing :generation 1 :nonce "n-lag" :request-finalized-epoch 24})
          [st-stale effs-stale] (sm/reconcile-quorum-ledger-sync st-lag4 resps-24 "n-lag")
          ;; 4. Negative (Axiom M2 ahead-validator burn refusal): req-fin=24, local advances to fin=25 executing
          ;;    a 1,200 burn (48,800, :epoch-burns {24 3600, 25 1200}), peers still at fin=24 (50,000) -> REFUSE adoption!
          peer-24-preburn (make-validator-state vals6 drifted-ledger 24 "blk-24")
          resps-24-preburn (mapv #(murmur/build-signed-ledger-sync-response peer-24-preburn % "n-ahead") (take 4 vals6))
          st-ahead-burn (assoc (make-validator-state vals6 quorum-ledger 25 "blk-25")
                               :epoch-burns {24 3600 25 1200}
                               :ledger-sync {:phase :syncing :generation 1 :nonce "n-ahead" :request-finalized-epoch 24})
          [st-ahead-refused effs-ahead] (sm/reconcile-quorum-ledger-sync st-ahead-burn resps-24-preburn "n-ahead")
          ;; 5. Negative (Axiom L8 lag-0 ahead-burn refusal): req-fin=24, local-fin=24 (lag=0),
          ;;    local recorded an in-progress burn at epoch 25 > median-epoch 24 -> REFUSE adoption!
          st-lag0-ahead-burn (assoc (make-validator-state vals6 quorum-ledger 24 "blk-24")
                                    :epoch 25
                                    :epoch-burns {24 3600 25 1200}
                                    :ledger-sync {:phase :syncing :generation 1 :nonce "n-ahead" :request-finalized-epoch 24})
          [st-lag0-refused effs-lag0] (sm/reconcile-quorum-ledger-sync st-lag0-ahead-burn resps-24-preburn "n-ahead")]
      (is (= 48800 (get-in st-healed [:ledger acct-pk :balance])))
      (is (false? (:needs-ledger-reconcile? st-healed)))
      (is (some #(= :ledger-quorum-reconciled (:reason %)) effs-healed))

      (is (= 50000 (get-in st-below [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-below)))
      (is (some #(= :ledger-quorum-sync-unmet (:reason %)) effs-below))

      (is (= 50000 (get-in st-stale [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-stale)))
      (is (= :idle (-> st-stale :ledger-sync :phase)))
      (is (some #(= :ledger-quorum-sync-stale-lag (:reason %)) effs-stale))

      (is (= 48800 (get-in st-ahead-refused [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-ahead-refused)))
      (is (= :idle (-> st-ahead-refused :ledger-sync :phase)))
      (is (some #(= :ledger-quorum-sync-ahead-burns (:reason %)) effs-ahead))

      (is (= 48800 (get-in st-lag0-refused [:ledger acct-pk :balance])))
      (is (true? (:needs-ledger-reconcile? st-lag0-refused)))
      (is (= :idle (-> st-lag0-refused :ledger-sync :phase)))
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
                               (murmur/build-signed-ledger-sync-response st v "n-v5")))
                           (range 4))
          local-rewards (mk-val-rewards 999)
          local-st (make-validator-state vals6
                                         (assoc local-rewards
                                                acct-pk (account/map->AccountState {:balance 49141650 :seq 9 :deps []}))
                                         158085 "blk-158085")
          [healed effs] (sm/reconcile-quorum-ledger-sync local-st peer-resps "n-v5")]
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
                  (= (contagion/canonical-ledger-hash m1)
                     (contagion/canonical-ledger-hash m2)))))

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
                      good-resps (mapv #(murmur/build-signed-ledger-sync-response peer-st % "nonce-1")
                                       (take 4 vals6))
                      bad-resps (case fault-mode
                                  :under-quorum (vec (take 3 good-resps))
                                  :forged-sig (mapv #(assoc % :signature "00") good-resps)
                                  :tampered-ledger (mapv #(assoc-in % [:ledger acct-pk :balance] 999999999) good-resps)
                                  :wrong-nonce (mapv #(murmur/build-signed-ledger-sync-response peer-st % "wrong-nonce")
                                                     (take 4 vals6))
                                  :sybil-validator (conj (vec (take 3 good-resps))
                                                         (murmur/build-signed-ledger-sync-response peer-st sybil "nonce-1"))
                                  :stale-epoch-rollback (mapv #(murmur/build-signed-ledger-sync-response stale-st % "nonce-1")
                                                              (take 4 vals6)))
                      [st' effs] (sm/reconcile-quorum-ledger-sync local-st bad-resps "nonce-1")]
                  (and (= (contagion/canonical-ledger-hash (:ledger local-st))
                          (contagion/canonical-ledger-hash (:ledger st')))
                       (some #(= :fx/diagnose (:fx/type %)) effs)))))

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
                                                     (some #(= :fx/diagnose (:fx/type %)) effs))
                                                true)]
                           {:st st' :prev-gen (:generation st') :ok? (and ok? gen-mono? stale-counted?)}))
                       {:st (core-mesh/init-ledger-sync-state) :prev-gen 0 :ok? true}
                       cmds)]
                  (:ok? final))))

;; =============================================================================
;; Graduated from d60_bip028_phase4_accountability_test.cljc
;; =============================================================================

(defspec ^{:doc "BIP-028 Phase 4: Off-heap ArrayBuffer accounting conserves bytes, clamps runtime baseline, computes exact unattributed_ab_pct, and fires Rule 5 diagnostic when > 5%."}
  prop-offheap-attribution-conservation-and-pct 50
  (prop/for-all [ab (gen/choose 0 50000000)
                 hot (gen/choose 0 5000000)
                 relay (gen/choose 0 1000000)
                 dc-q (gen/choose 0 1000000)
                 scratch (gen/choose 0 8000000)
                 st-ab (gen/choose 0 5000000)
                 dc-sess (gen/choose 0 5000000)
                 tls-ab (gen/choose 0 500000)
                 baseline (gen/choose 0 500000)
                 pending-gc (gen/choose 0 10000000)]
                (let [acct (state-root/compute-memory-accounting
                            {:rss-bytes (+ ab 100000000)
                             :heap-total-bytes 50000000
                             :external-bytes (+ ab 5000000)
                             :array-buffers-bytes ab}
                            {:hot-blob-cache-bytes hot
                             :relay-queue-bytes relay
                             :datachannel-queue-bytes dc-q
                             :snapshot-scratch-ab-bytes scratch
                             :state-machine-ab-bytes st-ab
                             :datachannel-session-ab-bytes dc-sess
                             :tls-http-static-ab-bytes tls-ab
                             :node-runtime-baseline-ab-bytes baseline
                             :v8-pending-gc-ab-bytes pending-gc})
                      clamped-base (min baseline ab)
                      expected-attr (+ hot relay dc-q scratch st-ab dc-sess tls-ab clamped-base)
                      expected-unattr (max 0 (- ab expected-attr pending-gc))
                      expected-pct (if (pos? ab)
                                     (/ (Math/round (* 10000.0 (/ (double expected-unattr) (double ab)))) 100.0)
                                     0.0)
                      has-high-diag? (boolean (some #(= :offheap-attribution-gap-high (:reason %)) (:effects acct)))]
                  (and (= expected-attr (:attributed-array-buffers-bytes acct))
                       (= expected-unattr (:unattributed-array-buffers-bytes acct))
                       (= pending-gc (:v8-pending-gc-ab-bytes acct))
                       (= expected-pct (:unattributed-ab-pct acct))
                       (<= 0.0 (:unattributed-ab-pct acct) 100.0)
                       (= (> expected-pct 5.0) has-high-diag?)))))

(defspec ^{:doc "BIP-028 Phase 4 §2.1: Single-flight scratch buffer guard prevents overlapping re-encodes from mutating in-flight writeFile views (zero torn writes) and counts stale releases."}
  prop-single-flight-scratch-guard-prevents-torn-writes 50
  (prop/for-all [cmds (gen/vector
                       (gen/one-of
                        [(gen/fmap (fn [v] {:cmd :acquire :payload v}) (gen/choose 1 999))
                         (gen/fmap (fn [g] {:cmd :release :gen g}) (gen/choose 0 8))])
                       1 40)]
                (let [w (fressian/make-reusable-writer 1024)
                      final
                      (reduce
                       (fn [{:keys [guard prev-gen active-bytes ok?]} c]
                         (case (:cmd c)
                           :acquire
                           (let [[guard' res effs] (state-root/transition-scratch-buffer-guard
                                                    guard {:type :acquire-scratch})
                                 gen-mono? (>= (:generation guard') prev-gen)]
                             (if (:acquired? res)
                               ;; Guard granted exclusive ownership -> safe to encode into reusable writer
                               (let [view (fressian/encode-with-writer! w {:v (:payload c)})
                                     snap-hex (fcore/bytes->hex view)]
                                 {:guard guard'
                                  :prev-gen (:generation guard')
                                  :active-bytes {:view view :expected-hex snap-hex :gen (:generation guard')}
                                  :ok? (and ok? gen-mono? (not (:in-flight? guard)))})
                               ;; Guard rejected overlap -> MUST emit :snapshot-scratch-busy-fallback AND active view MUST NOT be mutated!
                               (let [diag-ok? (some #(= :snapshot-scratch-busy-fallback (:reason %)) effs)
                                     untorn? (if active-bytes
                                               (= (:expected-hex active-bytes)
                                                  (fcore/bytes->hex (:view active-bytes)))
                                               true)]
                                 {:guard guard'
                                  :prev-gen (:generation guard')
                                  :active-bytes active-bytes
                                  :ok? (and ok? gen-mono? (:in-flight? guard) diag-ok? untorn?)})))

                           :release
                           (let [[guard' _ effs] (state-root/transition-scratch-buffer-guard
                                                  guard {:type :release-scratch :generation (:gen c)})
                                 matching? (and (:in-flight? guard) (= (:gen c) (:generation guard)))
                                 stale-counted? (if matching?
                                                  (not (:in-flight? guard'))
                                                  (and (> (:stale-releases guard') (:stale-releases guard))
                                                       (some #(= :fx/diagnose (:fx/type %)) effs)))
                                 untorn? (if (and matching? active-bytes)
                                           (= (:expected-hex active-bytes)
                                              (fcore/bytes->hex (:view active-bytes)))
                                           true)]
                             {:guard guard'
                              :prev-gen (:generation guard')
                              :active-bytes (if matching? nil active-bytes)
                              :ok? (and ok? stale-counted? untorn?)})))
                       {:guard (state-root/init-scratch-buffer-guard)
                        :prev-gen 0
                        :active-bytes nil
                        :ok? true}
                       cmds)]
                  (:ok? final))))

(deftest test-chunked-encode-reusable-writer-matches-standard-and-avoids-chunks
  (testing "BIP-028 Phase 4: init-chunked-encode with :reusable-writer writes directly into scratch buffer, avoids :chunks allocation, and matches encode byte-for-byte"
    (let [w (fressian/make-reusable-writer 4096)
          payload {:epoch 160951
                   :ledger {"alice" {:balance 49130650 :seq 9 :deps ["abc"]}
                            "bob" {:balance 815800 :seq 3 :deps []}}
                   :blocks {"b1" {:epoch 160951 :parent-hash "b0" :txs [1 2 3]}}}
          run-enc (fn [p]
                    (loop [st (fressian/init-chunked-encode p {:max-items-per-step 4
                                                               :reusable-writer w})]
                      (if (:done? st)
                        st
                        (recur (fressian/encode-step st)))))
          run-std (fn [p]
                    (loop [st (fressian/init-chunked-encode p {:max-items-per-step 4})]
                      (if (:done? st)
                        (fressian/finalize-chunked-encode st)
                        (recur (fressian/encode-step st)))))
          st1 (run-enc payload)
          b1 (fressian/finalize-chunked-encode st1)
          h1 (fressian/bytes->hex b1)
          d1 (fressian/decode b1)
          #?@(:cljs [buf1 (.-buffer b1)])
          st2 (run-enc (assoc payload :epoch 160952))
          b2 (fressian/finalize-chunked-encode st2)
          h2 (fressian/bytes->hex b2)
          d2 (fressian/decode b2)
          #?@(:cljs [buf2 (.-buffer b2)])]
      (is (empty? (:chunks st1)))
      (is (= h1 (fressian/bytes->hex (run-std payload))))
      (is (= h2 (fressian/bytes->hex (run-std (assoc payload :epoch 160952)))))
      (is (= payload d1))
      (is (= (assoc payload :epoch 160952) d2))
      #?(:cljs (is (identical? buf1 buf2))))))

(deftest test-light-node-render-status-exposes-memory-and-offheap-attribution
  (testing "BIP-028 Phase 4: light-node ctl status exposes identical memory + off_heap_attribution contract with unattributed_ab_pct"
    (let [mem-wire {:rss_bytes 94000000
                    :heap_used_bytes 14000000
                    :heap_total_bytes 24000000
                    :external_bytes 5000000
                    :array_buffers_bytes 220000}
          acct (state-root/compute-memory-accounting
                {:rss-bytes 94000000
                 :heap-total-bytes 24000000
                 :external-bytes 5000000
                 :array-buffers-bytes 220000}
                {:node-runtime-baseline-ab-bytes 216000})
          oha {:node-runtime-baseline-ab-bytes 216000
               :array-buffers-bytes 220000
               :external-bytes 5000000
               :attributed-array-buffers-bytes (:attributed-array-buffers-bytes acct)
               :unattributed-array-buffers-bytes (:unattributed-array-buffers-bytes acct)
               :unattributed-ab-pct (:unattributed-ab-pct acct)
               :v8-pending-gc-ab-bytes 0}
          rendered (status-core/render-status
                    {:pubkey "302a3005" :epoch 10}
                    {:memory mem-wire
                     :off-heap-attribution oha})
          out-mem (get rendered "memory")
          out-oha (get rendered "off_heap_attribution")]
      (is (map? out-mem))
      (is (= 220000 (get out-mem "array_buffers_bytes")))
      (is (map? out-oha))
      (is (= 216000 (get out-oha "attributed_array_buffers_bytes")))
      (is (= 4000 (get out-oha "unattributed_array_buffers_bytes")))
      (is (<= (get out-oha "unattributed_ab_pct") 5.0)))))

(defspec ^{:doc "BIP-028 Phase 4 (Axiom L4): Post-GC anchor v8-pending-gc-ab-bytes never masks a real retained leak surviving GC."}
  prop-v8-pending-gc-never-masks-live-leak 50
  (prop/for-all [attr (gen/choose 100000 5000000)
                 leak (gen/choose 500000 10000000)
                 transient-burst (gen/choose 0 2000000)]
                (let [;; After a periodic GC, `leak` survived GC -> post-GC anchor = attr + leak!
                      post-gc-ab (+ attr leak)
                      anchor {:last-post-gc-ab post-gc-ab :last-post-gc-attr attr}
                      ;; Right at anchor: pending-gc MUST be 0 and 100% of `leak` is unattributed!
                      pending-at-anchor (state-root/compute-v8-pending-gc-ab-bytes post-gc-ab attr anchor)
                      acct-at-anchor (state-root/compute-memory-accounting
                                      {:rss-bytes (+ post-gc-ab 50000000)
                                       :heap-total-bytes 20000000
                                       :external-bytes (+ post-gc-ab 1000000)
                                       :array-buffers-bytes post-gc-ab}
                                      {:state-machine-ab-bytes attr
                                       :v8-pending-gc-ab-bytes pending-at-anchor})
                      ;; Mid-interval transient burst above post-GC anchor is attributed to pending-gc,
                      ;; while the surviving `leak` STILL stays 100% unattributed!
                      mid-ab (+ post-gc-ab transient-burst)
                      pending-mid (state-root/compute-v8-pending-gc-ab-bytes mid-ab attr anchor)
                      acct-mid (state-root/compute-memory-accounting
                                {:rss-bytes (+ mid-ab 50000000)
                                 :heap-total-bytes 20000000
                                 :external-bytes (+ mid-ab 1000000)
                                 :array-buffers-bytes mid-ab}
                                {:state-machine-ab-bytes attr
                                 :v8-pending-gc-ab-bytes pending-mid})
                      ;; Without anchor (--expose-gc unavailable): fail-closed 0
                      pending-no-anchor (state-root/compute-v8-pending-gc-ab-bytes mid-ab attr nil)]
                  (and (= 0 pending-at-anchor)
                       (= leak (:unattributed-array-buffers-bytes acct-at-anchor))
                       (= transient-burst pending-mid)
                       (= leak (:unattributed-array-buffers-bytes acct-mid))
                       (= 0 pending-no-anchor)))))

(deftest test-attribution-gap-hysteresis
  (testing "BIP-028 Phase 4 (Axiom L1): hysteresis triggers at >5.0%, suppresses spam while high, resets at <=3.0%"
    (let [s1 (state-root/evaluate-attribution-gap-hysteresis false 4.9)
          s2 (state-root/evaluate-attribution-gap-hysteresis (:high? s1) 5.1)
          s3 (state-root/evaluate-attribution-gap-hysteresis (:high? s2) 6.5)
          s4 (state-root/evaluate-attribution-gap-hysteresis (:high? s3) 3.5)
          s5 (state-root/evaluate-attribution-gap-hysteresis (:high? s4) 3.0)
          s6 (state-root/evaluate-attribution-gap-hysteresis (:high? s5) 5.2)]
      (is (= {:high? false :emit-diag? false} s1))
      (is (= {:high? true :emit-diag? true} s2))
      (is (= {:high? true :emit-diag? false} s3))
      (is (= {:high? true :emit-diag? false} s4))
      (is (= {:high? false :emit-diag? false} s5))
      (is (= {:high? true :emit-diag? true} s6)))))

;; =============================================================================
;; Graduated from d62_bip031_spend_dac_cose_closeout_test.cljc
;; =============================================================================

(def ^:private candidate-ops
  [:transfer :bounty-post :relay-burn :artifact-put :subnet-join :directory-register :capability-invoke :burn-for-credit])

(defn- base64url-encode
  [bs]
  #?(:clj (-> (.encodeToString (Base64/getUrlEncoder) ^bytes bs)
              (str/replace "=" ""))
     :cljs (-> (.toString (js/Buffer.from bs) "base64")
               (str/replace #"\+" "-")
               (str/replace #"/" "_")
               (str/replace #"=+$" ""))))

(defn- make-ec2-p256-keypair
  []
  #?(:clj (let [kpg (doto (KeyPairGenerator/getInstance "EC")
                      (.initialize (ECGenParameterSpec. "secp256r1")))
                kp (.generateKeyPair kpg)
                spki (.getEncoded (.getPublic kp))
                priv (.getPrivate kp)]
            {:spki-bytes spki
             :spki-hex (basalt/bytes->hex spki)
             :sign-fn (fn [msg-bytes]
                        (let [s (Signature/getInstance "SHA256withECDSA")]
                          (.initSign s priv)
                          (.update s ^bytes msg-bytes)
                          (.sign s)))})
     :cljs (let [nc (js/require "node:crypto")
                 kp (.generateKeyPairSync nc "ec" #js {:namedCurve "prime256v1"})
                 pub (.-publicKey kp)
                 priv (.-privateKey kp)
                 spki-buf (.export pub #js {:type "spki" :format "der"})
                 spki (js/Uint8Array. spki-buf)]
             {:spki-bytes spki
              :spki-hex (basalt/bytes->hex spki)
              :sign-fn (fn [msg-bytes]
                         (let [sig-buf (.sign nc "sha256" (js/Buffer.from msg-bytes) priv)]
                           (js/Uint8Array. sig-buf)))})))

(deftest prop-allowed-ops-fail-closed
  (testing "BIP-031 §2: `:allowed-ops` binds into issuer signature, fails closed (including #{}), and preserves legacy nil"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          recip-kp (crypto/generate-keypair)
          issuer-pk (basalt/bytes->hex (or (:public-key issuer-kp) (:pubkey issuer-kp)))
          holder-pk (basalt/bytes->hex (or (:public-key holder-kp) (:pubkey holder-kp)))
          recip-pk (basalt/bytes->hex (or (:public-key recip-kp) (:pubkey recip-kp)))
          issuer-sk (or (:private-key issuer-kp) (:privkey issuer-kp))
          holder-sk (or (:private-key holder-kp) (:privkey holder-kp))
          res (tc/quick-check
               50
               (prop/for-all [mode (gen/elements [:legacy-nil :empty-set :faucet-default :subset])
                              sub-ops (gen/set (gen/elements candidate-ops) {:min-elements 1 :max-elements 4})
                              op (gen/elements candidate-ops)]
                             (let [allowed-ops (case mode
                                                 :legacy-nil nil
                                                 :empty-set #{}
                                                 :faucet-default spend-dac/default-faucet-allowed-ops
                                                 :subset sub-ops)
                                   dac (spend-dac/issue-spend-dac
                                        issuer-pk issuer-sk
                                        (cond-> {:holder holder-pk
                                                 :cap 10000
                                                 :issued-epoch 1
                                                 :expiry-epoch 100}
                                          (some? allowed-ops) (assoc :allowed-ops allowed-ops)))
                                   ;; Legacy nil MUST keep exact 7-element signing payload
                                   payload (spend-dac/canonical-spend-dac-signing-payload dac)
                                   payload-len-ok? (if (nil? allowed-ops)
                                                     (= 7 (count payload))
                                                     (= 8 (count payload)))
                                   sig-ok? (spend-dac/verify-spend-dac-signature dac)
                                   ;; Tampering :allowed-ops MUST invalidate signature
                                   tampered-ok? (if (some? allowed-ops)
                                                  (not (spend-dac/verify-spend-dac-signature
                                                        (assoc dac :allowed-ops (conj allowed-ops :tampered-op))))
                                                  (not (spend-dac/verify-spend-dac-signature
                                                        (assoc dac :allowed-ops #{:transfer}))))
                                   ledger {:epoch 10
                                           :spend-dacs {(:dac-id dac) dac}
                                           :ledger {issuer-pk (account/map->AccountState {:balance 50000 :seq 0 :deps []})}}
                                   intent (spend-dac/sign-spend-dac-intent
                                           holder-sk
                                           {:spend-dac-id (:dac-id dac)
                                            :holder holder-pk
                                            :recipient recip-pk
                                            :op op
                                            :amount 100
                                            :burn-fee 10
                                            :nonce "1"
                                            :epoch 10})
                                   debit (spend-dac/validate-and-apply-spend-dac-debit ledger intent)
                                   should-allow? (or (nil? allowed-ops) (contains? allowed-ops op))]
                               (and payload-len-ok?
                                    sig-ok?
                                    tampered-ok?
                                    (if should-allow?
                                      (true? (:ok? debit))
                                      (and (false? (:ok? debit))
                                           (= :spend-dac-op-not-permitted (:error debit))
                                           (= 1 (get-in debit [:state :diagnostics :spend-dac-rejected]))
                                           (some #(= :spend-dac-op-not-permitted (:reason %)) (:effects debit))))))))]
      (is (:pass? res) (pr-str res))
      (doseq [op [:transfer :bounty-post]] (is (not (contains? spend-dac/default-faucet-allowed-ops op))))
      (doseq [op [:relay-burn :blob-put-chunk :blob-get-chunk :pointer-put :pointer-get]]
        (is (contains? spend-dac/default-faucet-allowed-ops op))))))

(deftest test-ec2-p256-es256-real-verify
  (testing "BIP-031 §3.1: Real EC2 P-256 (ES256) COSE key encodes/parses and verifies SHA256withECDSA assertions"
    (let [ec-kp (make-ec2-p256-keypair)
          cose-bs (faucet/ec2-p256-spki->cose-bytes (:spki-hex ec-kp))
          parsed (faucet/parse-cose-public-key cose-bs)
          assertion-tuple ["bitecho-faucet-assertion-v1" "devnet.bitecho.org" "nonce-p256" "cred-hash-1"]
          msg-bytes (fressian/encode-canonical assertion-tuple)
          valid-sig-hex (basalt/bytes->hex ((:sign-fn ec-kp) msg-bytes))
          bad-sig-hex (basalt/bytes->hex ((:sign-fn ec-kp) (fressian/encode-canonical ["tampered"])))]
      (is (:ok? parsed))
      (is (= :ec2-p256 (:key-type parsed)))
      (is (= (:spki-hex ec-kp) (:spki-hex parsed)))
      (is (true? (faucet/verify-cose-assertion-sig :ec2-p256 (:spki-hex ec-kp) assertion-tuple valid-sig-hex)))
      (is (false? (faucet/verify-cose-assertion-sig :ec2-p256 (:spki-hex ec-kp) assertion-tuple bad-sig-hex)))
      (is (false? (faucet/verify-cose-assertion-sig :unknown-kty (:spki-hex ec-kp) assertion-tuple valid-sig-hex))))))

(deftest test-webauthn-client-data-json-and-bounded-single-use-challenges
  (testing "BIP-031 §3.2 (Axiom F1/F2): W3C clientDataJSON origin fail-closed + single-use consumption + bounded table"
    (let [net "devnet.bitecho.org"
          nonce "nonce-webauthn-1"
          subj "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          expected-cdh (faucet/compute-expected-client-data-hash net nonce subj)
          ch-b64 (base64url-encode expected-cdh)
          good-json (str "{\"type\":\"webauthn.create\",\"challenge\":\"" ch-b64 "\",\"origin\":\"https://bitecho.org\"}")
          bad-origin-json (str "{\"type\":\"webauthn.create\",\"challenge\":\"" ch-b64 "\",\"origin\":\"https://evil.example\"}")
          bad-type-json (str "{\"type\":\"webauthn.bogus\",\"challenge\":\"" ch-b64 "\",\"origin\":\"https://bitecho.org\"}")
          v #(faucet/verify-webauthn-client-data-json %1 expected-cdh %2)
          allowed {:allowed-origins #{"https://bitecho.org"}}
          ok-res (v good-json allowed)]
      (doseq [[j o] [[good-json {}] [good-json {:allowed-origins #{}}] [bad-origin-json allowed] [bad-type-json allowed]]]
        (is (false? (:ok? (v j o)))))
      (is (true? (:ok? (v good-json {:dev-allow-any-origin? true}))))
      (is (true? (:ok? ok-res)))
      (is (= (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes good-json)))
             (basalt/bytes->hex (:client-data-hash ok-res)))))

    ;; Generative bound check: :challenges NEVER exceeds :max-pending-challenges under floods
    (let [res (tc/quick-check
               30
               (prop/for-all [cap (gen/choose 2 16)
                              n-reqs (gen/choose 1 40)]
                             (let [st0 (faucet/init-faucet-state {:max-pending-challenges cap
                                                                  :challenge-ttl-ms 600000})
                                   final-st (reduce (fn [st i]
                                                      (:state (faucet/issue-faucet-challenge
                                                               st
                                                               {:nonce (str "n-" i)}
                                                               (+ 1000 (* i 100)))))
                                                    st0
                                                    (range n-reqs))
                                   evicted (long (get-in final-st [:diagnostics :faucet-challenge-table-evicted] 0))
                                   ;; TTL MUST be clamped to <= 300000 ms (5 minutes)
                                   all-ttl-clamped? (every? (fn [[_ ch]]
                                                              (<= (- (:expires-at ch) (:created-at ch))
                                                                  faucet/default-max-challenge-ttl-ms))
                                                            (:challenges final-st))]
                               (and (<= (count (:challenges final-st)) cap)
                                    all-ttl-clamped?
                                    (if (> n-reqs cap)
                                      (= evicted (- n-reqs cap))
                                      (= evicted 0))))))]
      (is (:pass? res) (pr-str res)))

    ;; Single-use unconditional consumption even on failed claim attempt
    (let [st0 (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"})
          {:keys [state challenge]} (faucet/issue-faucet-challenge st0 {:nonce "once-only"} 1000)
          res (faucet/reduce-faucet-claim state
                                          {:nonce (:nonce challenge)
                                           :claimant-pubkey "not-valid-pubkey"}
                                          1500)]
      (is (false? (:ok? res)))
      (is (nil? (get-in res [:state :challenges "once-only"]))))))

(deftest test-x5c-fail-closed-and-validity-window
  (testing "BIP-031 §3.3: Malformed X.509 DER fails closed (never falls back to unverified leaf SPKI)"
    (let [hw-kp (crypto/generate-keypair)
          hw-spki (basalt/bytes->hex (or (:public-key hw-kp) (:pubkey hw-kp)))
          hw-sk (or (:private-key hw-kp) (:privkey hw-kp))
          bad-root (fressian/utf8->bytes "not-a-valid-x509-der-root")
          bad-leaf (fressian/utf8->bytes "not-a-valid-x509-der-leaf")
          root-fp (faucet/cert-sha256-fingerprint bad-root)
          auth-data (fressian/utf8->bytes "auth-data-bytes")
          cdh (crypto/sha256 (fressian/utf8->bytes "cdh"))
          signed (fressian/concat-bytes auth-data cdh)
          sig (crypto/sign hw-sk signed)
          att-obj (cbor/encode {"fmt" "packed"
                                "authData" (fressian/concat-bytes
                                            (crypto/sha256 (fressian/utf8->bytes "devnet.bitecho.org"))
                                            #?(:clj (byte-array [0x45 0 0 0 1]) :cljs (js/Uint8Array. #js [0x45 0 0 0 1]))
                                            #?(:clj (byte-array 16) :cljs (js/Uint8Array. 16))
                                            #?(:clj (byte-array [0 4]) :cljs (js/Uint8Array. #js [0 4]))
                                            (fressian/utf8->bytes "cred")
                                            (faucet/ed25519-spki->cose-bytes hw-spki))
                                "attStmt" {"alg" -8 "sig" sig "x5c" [bad-leaf bad-root]}})
          res (faucet/verify-hardware-attestation
               spend-dac/default-faucet-attestation-roots
               #{root-fp}
               {:attestation {:attestation-object-hex (basalt/bytes->hex att-obj)
                              :hw-pubkey hw-spki
                              :assertion-sig (basalt/bytes->hex (crypto/sign-canonical hw-sk ["x"]))}
                :network-uri "devnet.bitecho.org"
                :nonce "n1"})]
      (is (false? (:ok? res))))))

(deftest test-mds3-roots-nullifier-persistence-pointer-config-and-redeem
  (testing "BIP-031 §3.4 (Axiom F3 + Simon seq 968): Nullifier export/rehydration, pointer-config calibration, and blinded redeem"
    (let [st0 (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                         :drip-amount-ech 1000000
                                         :faucet-balance 50000000})
          ;; Pointer-addressed calibration config update (no redeploy!)
          st1 (faucet/apply-faucet-pointer-config
               st0
               {:drip-amount-ech 5000
                :epoch-drip-cap-ech 500000
                :challenge-ttl-ms 120000
                :allowed-ops #{:relay-burn :artifact-put}})
          ;; Export & rehydrate nullifiers across simulated restart
          st2 (update st1 :claimed-hw-nullifiers conj "nullifier-abc-123")
          exported (faucet/export-faucet-nullifiers st2)
          fresh-after-restart (faucet/hydrate-faucet-nullifiers (faucet/init-faucet-state) exported)]
      (is (= 5000 (:drip-amount-ech st1)))
      (is (= 500000 (:epoch-drip-cap-ech st1)))
      (is (= 120000 (:challenge-ttl-ms st1)))
      (is (= #{:relay-burn :artifact-put} (:allowed-ops st1)))
      (is (contains? (:claimed-hw-nullifiers fresh-after-restart) "nullifier-abc-123"))
      ;; Default MDS3 attestation roots carry all 5 hardware vendors
      (is (= 5 (count (:roots spend-dac/default-faucet-attestation-roots)))))))

(defspec ^{:doc "H4: Differential test proving exact parity between legacy Spend-DAC debit rules and grant/authorized? (including self-issued issuer == holder)."}
  prop-h4-spend-dac-legacy-vs-authorized-differential 40
  (let [kp-a (crypto/generate-keypair)
        kp-b (crypto/generate-keypair)
        pk-a (basalt/bytes->hex (or (:public kp-a) (:public-key kp-a)))
        sk-a (or (:private kp-a) (:private-key kp-a))
        pk-b (basalt/bytes->hex (or (:public kp-b) (:public-key kp-b)))
        sk-b (or (:private kp-b) (:private-key kp-b))]
    (prop/for-all [self-issued? gen/boolean
                   revoked? gen/boolean
                   cap (gen/choose 100 1000)
                   spent (gen/choose 0 500)
                   amt (gen/choose -5 600)
                   fee (gen/choose -2 100)
                   cur-ep (gen/choose 0 120)
                   exp-ep (gen/choose 1 100)
                   ops-mode (gen/elements [:nil :empty :transfer-only])
                   op (gen/elements [:transfer :burn-for-credit :relay-burn])
                   bal (gen/choose 0 1200)]
                  (let [h-pk (if self-issued? pk-a pk-b)
                        h-sk (if self-issued? sk-a sk-b)
                        allowed (case ops-mode :nil nil :empty #{} :transfer-only #{:transfer})
                        base-dac (spend-dac/issue-spend-dac pk-a sk-a
                                                            (cond-> {:holder h-pk :cap cap :issued-epoch 0 :expiry-epoch exp-ep :spent (min spent cap)}
                                                              (some? allowed) (assoc :allowed-ops allowed)))
                        dac (assoc base-dac :revoked? revoked?)
                        intent (spend-dac/sign-spend-dac-intent h-sk {:spend-dac-id (:dac-id dac) :holder h-pk :recipient pk-b
                                                                      :op op :amount amt :burn-fee fee :nonce "n1" :epoch cur-ep})
                        st {:epoch cur-ep :spend-dacs {(:dac-id dac) dac}
                            :ledger {(:issuer dac) (account/map->AccountState {:balance bal :seq 0 :deps []})}}
                        actual (spend-dac/validate-and-apply-spend-dac-debit st intent)
                        expected-err (cond
                                       revoked? :allowance-revoked
                                       (>= cur-ep exp-ep) :allowance-expired
                                       (and (some? allowed) (not (contains? allowed op))) :spend-dac-op-not-permitted
                                       (or (<= amt 0) (neg? fee)) :invalid-spend-amount
                                       (> (+ (:spent dac) amt fee) cap) :allowance-cap-exceeded
                                       (< bal (+ amt fee)) :issuer-insufficient-liquid-balance
                                       :else nil)]
                    (if expected-err
                      (and (false? (:ok? actual)) (= expected-err (:error actual)))
                      (true? (:ok? actual)))))))

#?(:clj
   (defspec ^{:doc "H6: generate-test-x509-chain-jvm accepts explicit now-ms and never uses implicit (Date.)."}
     prop-h6-faucet-x509-chain-explicit-now-ms 10
     (prop/for-all [now-sec (gen/choose 1700000000 1800000000)]
                   (let [now-ms (* 1000 (long now-sec))
                         chain (faucet/generate-test-x509-chain-jvm now-ms)
                         cf (java.security.cert.CertificateFactory/getInstance "X.509")
                         leaf ^java.security.cert.X509Certificate (.generateCertificate cf (java.io.ByteArrayInputStream. ^bytes (first (:x5c chain))))
                         root ^java.security.cert.X509Certificate (.generateCertificate cf (java.io.ByteArrayInputStream. ^bytes (second (:x5c chain))))]
                     (and (= (Date. now-ms) (.getNotBefore leaf))
                          (= (Date. now-ms) (.getNotBefore root)))))))

;; =============================================================================
;; Graduated from d84_broadcast_burn_enforcement_test.cljc
;; =============================================================================

(defn- make-test-identity
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)
        pub-hex (basalt/bytes->hex (:public-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :privkey-bytes (:private-key kp)}))

(defn- make-signed-broadcast-gossip
  [sender-id subnet-id burn-amt text]
  (let [st0 (-> (hub-pers/init-light-state (:identity sender-id)
                                           {:subnet-id subnet-id
                                            :epoch 10
                                            :economy-enabled? false})
                (assoc :account {:balance 10000 :spendable 10000 :seq 0}))
        res (hub-dispatch/prepare-broadcast-compat st0
                                                   {"subnet_id" subnet-id
                                                    "text" text
                                                    "burn" burn-amt}
                                                   (:privkey-bytes sender-id))]
    (env2-h/upgrade-env (first (:net-envelopes res)) (:privkey-bytes sender-id))))

(deftest test-config-zero-burn-subnet-predicates
  (testing "Canonical zero-burn subnets are recognized while paid subnets are not"
    (doseq [sub ["bitecho.org/welcome-01"
                 "  BITECHO.ORG/WELCOME-01 "
                 "chat/simon-nexus-axiom"
                 "bitecho.org/team"
                 "bitecho.org/dev"
                 "bitecho.org/ops"
                 "bitecho.org/infra"
                 "bitecho.org/observability"]]
      (is (true? (config/zero-burn-subnet? sub))
          (str "Expected zero-burn subnet: " sub)))
    (doseq [sub ["devnet.bitecho.org" "global" "homebrew-cafe" "paid/topic" "" nil]]
      (is (false? (config/zero-burn-subnet? sub))
          (str "Expected non-exempt subnet: " (pr-str sub))))
    (is (true? (config/zero-burn-subnet? "bip020.test/soak" #{"bip020.test/soak"})))))

(deftest test-light-node-broadcast-burn-floor-enforcement
  (let [alice (make-test-identity "d84-bcast-alice")
        anchor (make-test-identity "d84-bcast-anchor")
        priv-a (:privkey-bytes alice)
        pub-a (:pubkey-hex alice)
        anc-pub (:pubkey-hex anchor)
        dac-bcast (hub-econ/create-dac (:privkey-bytes anchor)
                                       {:anchor-pubkey anc-pub
                                        :agent-pubkey pub-a
                                        :issued-epoch 1
                                        :expires-epoch 100
                                        :max-spend-per-epoch 1000
                                        :scopes ["broadcast"]})
        dac-nobcast (hub-econ/create-dac (:privkey-bytes anchor)
                                         {:anchor-pubkey anc-pub
                                          :agent-pubkey pub-a
                                          :issued-epoch 1
                                          :expires-epoch 100
                                          :max-spend-per-epoch 1000
                                          :scopes ["gossip" "offer"]})
        st-paid (-> (hub-pers/init-light-state (:identity alice)
                                               {:subnet-id "homebrew-cafe"
                                                :epoch 10
                                                :trusted-dac-anchors #{anc-pub}})
                    (assoc :account {:balance 1000 :spendable 1000 :seq 0}))]

    (testing "Paid subnet rejects explicit burn below floor (0 and 99) and invalid burn"
      (doseq [bad-burn [0 99]]
        (let [res (hub-dispatch/handle-command st-paid
                                               {"cmd" "broadcast"
                                                "subnet_id" "homebrew-cafe"
                                                "text" "spam"
                                                "burn" bad-burn}
                                               priv-a)
              resp (:response res)
              st1 (:state res)]
          (is (false? (get resp "ok")))
          (is (= "burn-below-floor" (get resp "error")))
          (is (= 100 (get resp "required_floor")))
          (is (= bad-burn (get resp "provided")))
          (is (empty? (:net-envelopes res)))
          (is (= 1000 (-> st1 :account :spendable)))
          (is (= 1 (long (get-in st1 [:diagnostics :burn-below-floor] 0))))
          (is (some #(and (= :fx/diagnose (:fx/type %))
                          (= :burn-below-floor (:reason %)))
                    (:effects res)))))
      (doseq [bad-val [-1 "not-a-number"]]
        (let [res (hub-dispatch/handle-command st-paid
                                               {"cmd" "broadcast"
                                                "subnet_id" "homebrew-cafe"
                                                "text" "bad"
                                                "burn" bad-val}
                                               priv-a)]
          (is (false? (get-in res [:response "ok"])))
          (is (= "invalid-burn" (get-in res [:response "error"])))
          (is (empty? (:net-envelopes res))))))

    (testing "Paid subnet defaults omitted --burn to effective floor (100 ECH)"
      (let [res (hub-dispatch/handle-command st-paid
                                             {"cmd" "broadcast"
                                              "subnet_id" "homebrew-cafe"
                                              "text" "paid default"}
                                             priv-a)
            env (first (:net-envelopes res))]
        (is (true? (get-in res [:response "ok"])))
        (is (= 100 (get-in res [:response "burn"])))
        (is (false? (get-in res [:response "zero_burn"])))
        (is (= 900 (get-in res [:state :account :spendable])))
        (is (= 100 (get-in env [:event :message :burn-amount])))))

    (testing "Designated zero-burn subnets allow omitted and explicit 0 burn"
      (doseq [free-sub ["bitecho.org/welcome-01" "chat/simon-nexus-axiom" "bitecho.org/dev"]]
        (let [res (hub-dispatch/handle-command st-paid
                                               {"cmd" "broadcast"
                                                "subnet_id" free-sub
                                                "text" "free hello"
                                                "burn" 0}
                                               priv-a)]
          (is (true? (get-in res [:response "ok"])) (str "Zero burn failed on " free-sub))
          (is (= 0 (get-in res [:response "burn"])))
          (is (true? (get-in res [:response "zero_burn"])))
          (is (= 1000 (get-in res [:state :account :spendable]))))))

    (testing "Valid broadcast Spend-DAC exempts paid subnet broadcast floor; non-broadcast DAC does not"
      (let [st-valid-dac (assoc st-paid :dac dac-bcast)
            ok-res (hub-dispatch/handle-command st-valid-dac
                                                {"cmd" "broadcast"
                                                 "subnet_id" "homebrew-cafe"
                                                 "text" "dac-sponsored"
                                                 "burn" 0}
                                                priv-a)
            st-wrong-dac (assoc st-paid :dac dac-nobcast)
            bad-res (hub-dispatch/handle-command st-wrong-dac
                                                 {"cmd" "broadcast"
                                                  "subnet_id" "homebrew-cafe"
                                                  "text" "missing scope"
                                                  "burn" 0}
                                                 priv-a)]
        (is (true? (get-in ok-res [:response "ok"])))
        (is (= 0 (get-in ok-res [:response "burn"])))
        (is (true? (get-in ok-res [:response "zero_burn"])))
        (is (false? (get-in bad-res [:response "ok"])))
        (is (= "burn-below-floor" (get-in bad-res [:response "error"])))))))

(deftest test-relay-p2p-broadcast-burn-floor-enforcement
  (let [alice (make-test-identity "d84-relay-alice")
        bob (make-test-identity "d84-relay-bob")
        st0 (relay/init-relay-state {:min-signaling-burn 100
                                     :rotation-registry (env2-h/rot-reg-for alice bob)})]
    (testing "Relay rejects zero-burn/below-floor :p2p-broadcast on paid non-exempt subnets"
      (doseq [paid-sub ["homebrew-cafe" "devnet.bitecho.org" "global"]]
        (let [env-zero (make-signed-broadcast-gossip alice paid-sub 0 "zero spam")
              r0 (relay/reduce-relay st0 {:type :relay-submit :envelope env-zero :now-ms 1000})
              env-low (make-signed-broadcast-gossip alice paid-sub 99 "low spam")
              r99 (relay/reduce-relay st0 {:type :relay-submit :envelope env-low :now-ms 1001})]
          (is (false? (:ok? r0)) (str "Relay admitted 0-burn broadcast on paid subnet " paid-sub))
          (is (= :insufficient-burn (:error r0)))
          (is (= 1 (get-in (:state r0) [:diagnostics :insufficient-burn])))
          (is (= 0 (count (get-in (:state r0) [:broadcasts]))))
          (is (false? (:ok? r99)))
          (is (= :insufficient-burn (:error r99))))))

    (testing "Relay admits >= floor :p2p-broadcast on paid subnet and emits :forward-to-validators"
      (let [env-100 (make-signed-broadcast-gossip alice "homebrew-cafe" 100 "funded broadcast")
            r100 (relay/reduce-relay st0 {:type :relay-submit :envelope env-100 :now-ms 1002})]
        (is (true? (:ok? r100)))
        (is (= 1 (count (get-in (:state r100) [:broadcasts]))))
        (is (some #(= :forward-to-validators (:op %)) (:effects r100)))))

    (testing "Relay still admits 0-burn :p2p-broadcast on designated zero-burn subnets (for admitted speakers) and 0-burn 1:1 P2P envelopes"
      (let [st-admitted (assoc st0 :subnet-policies
                               {"chat/simon-nexus-axiom" {:speak-policy :allowlist :allowlist #{(:pubkey-hex alice)}}
                                "bitecho.org/dev" {:speak-policy :allowlist :allowlist #{(:pubkey-hex alice)}}})]
        (doseq [free-sub ["bitecho.org/welcome-01" "chat/simon-nexus-axiom" "bitecho.org/dev"]]
          (let [env-free (make-signed-broadcast-gossip alice free-sub 0 "welcome hello")
                r-free (relay/reduce-relay st-admitted {:type :relay-submit :envelope env-free :now-ms 1003})]
            (is (true? (:ok? r-free)) (str "Relay rejected 0-burn on exempt subnet " free-sub))
            (is (= 1 (count (get-in (:state r-free) [:broadcasts])))))))
      (let [sealed-inner (fressian/encode-canonical {:bitecho/type :sealed-message
                                                     :type :sealed-message
                                                     :sender (:pubkey-hex alice)
                                                     :recipient (:pubkey-hex bob)
                                                     :text "hi"})
            sealed-env (env2-h/upgrade-env
                        (hub-common/build-gossip-envelope (:pubkey-hex alice) (:privkey-bytes alice) sealed-inner 0 "devnet.bitecho.org")
                        (:privkey-bytes alice))
            r-p2p (relay/reduce-relay st0 {:type :relay-submit :envelope sealed-env :now-ms 1004})]
        (is (true? (:ok? r-p2p)) "1:1 P2P :sealed-message must stay 0-burn relay-admissible")))))

(defonce ^{:private true :doc "Shared identity for generative broadcast burn floor invariant checks."} d84-prop-id
  (make-test-identity "d84-prop-node"))

(defspec ^{:doc "Property: Light-node broadcasts enforce 100 ECH floor on non-exempt paid subnets and permit 0 ECH on designated zero-burn subnets."}
  prop-broadcast-burn-floor-invariant 40
  (prop/for-all [sub (gen/elements ["homebrew-cafe" "devnet.bitecho.org" "bitecho.org/welcome-01" "chat/simon-nexus-axiom"])
                 burn-amt (gen/choose 0 150)]
                (let [st (-> (hub-pers/init-light-state (:identity d84-prop-id) {:subnet-id sub :epoch 10})
                             (assoc :account {:balance 1000 :spendable 1000 :seq 0}))
                      res (hub-dispatch/handle-command st
                                                       {"cmd" "broadcast"
                                                        "subnet_id" sub
                                                        "text" "prop-bcast"
                                                        "burn" burn-amt}
                                                       (:privkey-bytes d84-prop-id))
                      exempt? (config/zero-burn-subnet? sub)]
                  (if (or exempt? (>= burn-amt 100))
                    (and (true? (get-in res [:response "ok"]))
                         (= (- 1000 burn-amt) (get-in res [:state :account :spendable])))
                    (and (false? (get-in res [:response "ok"]))
                         (= "burn-below-floor" (get-in res [:response "error"]))
                         (= 1000 (get-in res [:state :account :spendable])))))))
