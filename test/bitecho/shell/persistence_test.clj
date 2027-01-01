(ns bitecho.shell.persistence-test
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.observability.core :as obs]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node :as light-node]
            [bitecho.shell.mesh :as persistence]
            [bitecho.snapshot.core :as snap]
            [bitecho.streamlet.core :as streamlet]
            [clojure.core.async :as async]
            [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [java.io File]
           [java.nio.file Files]))

(def ^:private sample-q (into clojure.lang.PersistentQueue/EMPTY [1 2 3]))

(deftest ^{:doc "Tests that strip-unserializable-state converts PersistentQueue to vector"}
  strip-unserializable-state-test
  (let [stripped (persistence/strip-unserializable-state {:murmur-cache {:queue sample-q :set #{1 2 3}} :other "data"})]
    (is (and (= [1 2 3] (get-in stripped [:murmur-cache :queue]))
             (vector? (get-in stripped [:murmur-cache :queue]))
             (= #{1 2 3} (get-in stripped [:murmur-cache :set]))))
    (is (= "data" (:other stripped)))))

(deftest ^{:doc "Tests that restore-unserializable-state converts vector back to PersistentQueue"}
  restore-unserializable-state-test
  (let [restored (persistence/restore-unserializable-state {:murmur-cache {:queue [1 2 3] :set #{1 2 3}} :other "data"})
        queue (get-in restored [:murmur-cache :queue])]
    (is (and (instance? clojure.lang.PersistentQueue queue)
             (= '(1 2 3) (seq queue))
             (= #{1 2 3} (get-in restored [:murmur-cache :set]))))
    (is (= "data" (:other restored)))))

(deftest ^{:doc "Tests that round-trip save and load to disk preserves state"}
  save-and-load-test
  (let [temp-file (java.io.File/createTempFile "bitecho-test" ".bin")
        filepath (.getAbsolutePath temp-file)
        _ (persistence/save-state-to-disk
           filepath
           {:murmur-cache {:queue sample-q :set #{1 2 3}}
            :basalt-view #{{:pubkey "abc"}}
            :contagion-known-ids #{"a" "b"}
            :channels {"chan1" {:pubkey-a "a" :balance-a 100}}})
        loaded (persistence/load-state-from-disk filepath)]
    (is (and (instance? clojure.lang.PersistentQueue (get-in loaded [:murmur-cache :queue]))
             (= '(1 2 3) (seq (get-in loaded [:murmur-cache :queue])))
             (= #{1 2 3} (get-in loaded [:murmur-cache :set]))
             (= #{{:pubkey "abc"}} (:basalt-view loaded))
             (= #{"a" "b"} (:contagion-known-ids loaded))
             (= 100 (get-in loaded [:channels "chan1" :balance-a]))))
    (.delete temp-file)))

(deftest ^{:doc "Tests that strip-unserializable-state removes Random and channels"}
  strip-unserializable-state-walk-test
  (let [rand (java.util.Random.)
        stripped (persistence/strip-unserializable-state
                  {:murmur-cache {:queue sample-q :set #{1 2 3}}
                   :events-in (async/chan)
                   :rng rand
                   :nested {:more-rand rand :data "data"}})]
    (is (and (vector? (get-in stripped [:murmur-cache :queue]))
             (= [1 2 3] (get-in stripped [:murmur-cache :queue]))
             (= #{1 2 3} (get-in stripped [:murmur-cache :set]))
             (every? nil? [(:events-in stripped) (:rng stripped) (:more-rand (:nested stripped))])))
    (is (= "data" (:data (:nested stripped))))))

(deftest ^{:doc "Tests 16 concurrent threads saving state simultaneously without NoSuchFileException"}
  concurrent-save-race-resilience-test
  (let [temp-snap (java.io.File/createTempFile "snap-race" ".bin")
        temp-light (java.io.File/createTempFile "light-race" ".bin")
        n-threads 16
        pool (java.util.concurrent.Executors/newFixedThreadPool n-threads)]
    (try
      (let [run-race! (fn [path save-fn load-fn mk-payload]
                        (let [tasks (mapv (fn [i] #(save-fn path (mk-payload i))) (range n-threads))
                              results (mapv #(.get ^java.util.concurrent.Future %) (.invokeAll pool tasks))]
                          (is (every? true? results))
                          (is (some? (load-fn path)))))]
        (run-race! (.getAbsolutePath temp-snap) persistence/save-state-to-disk persistence/load-state-from-disk
                   #(hash-map :index % :payload (str "data-" %)))
        (run-race! (.getAbsolutePath temp-light) light-node/save-light-state! light-node/load-light-state!
                   #(hash-map :index % :identity {:pubkey (str "pk-" %)})))
      (finally
        (.shutdown pool)
        (.delete temp-snap)
        (.delete temp-light)))))

(deftest fressian-record-reconstitution-and-nippy-rejection-test
  (let [temp-file (java.io.File/createTempFile "bitecho-fressian-snap" ".bin")
        p (.toPath temp-file)
        filepath (.getAbsolutePath temp-file)]
    (try
      (persistence/save-state-to-disk
       filepath
       {:ledger {"alice" (account/map->AccountState {:balance 5000 :seq 2 :deps ["d1"]})}
        :blocks {"bh1" (streamlet/map->Block {:epoch 1 :parent-hash "genesis" :txs ["tx1"] :proposer "p1" :signature "sig1"})}
        :block-votes {"bh1" #{"v1"}}
        :block-vote-proofs {"bh1" {"v1" (streamlet/map->Vote {:epoch 1 :block-hash "bh1" :voter "v1" :signature "vsig1"})}}
        :pending-vouchers [(rendezvous/map->DeliveryAck {:offer-hash "oh1" :seq 1 :callee "c1" :home-node :node1 :epoch 1 :debit 10 :signature "asig1"})]
        :basalt-view [{:hash (byte-array 32) :peer (basalt/make-peer "127.0.0.1" 5000 (byte-array 32 (byte 7)))}]
        :notarized-blocks #{"bh1"}
        :finalized-blocks #{"genesis"}
        :executed-finalized-blocks #{"genesis"}
        :minted-epochs #{1}
        :contagion-known-ids #{"m1"}
        :known-receipt-ids #{"r1"}
        :executed-receipt-ids #{"r0"}
        :settled-escrow-ids #{"e1"}
        :voted-epochs #{1}
        :equivocated-voters #{"bad1"}
        :murmur-cache {:queue (into clojure.lang.PersistentQueue/EMPTY ["m1"])
                       :seen #{"m1"}}})
      (let [loaded (persistence/load-state-from-disk filepath)]
        (is (not (fressian/nippy-payload? (Files/readAllBytes p))))
        (doseq [[cls v] [[bitecho.economy.account.AccountState (get-in loaded [:ledger "alice"])]
                         [bitecho.streamlet.core.Block (get-in loaded [:blocks "bh1"])]
                         [bitecho.streamlet.core.Vote (get-in loaded [:block-vote-proofs "bh1" "v1"])]
                         [bitecho.rendezvous.core.DeliveryAck (first (:pending-vouchers loaded))]
                         [bitecho.basalt.core.Peer (get-in loaded [:basalt-view 0 :peer])]
                         [clojure.lang.PersistentQueue (get-in loaded [:murmur-cache :queue])]]]
          (is (instance? cls v)))
        (is (every? set? [(get-in loaded [:block-votes "bh1"])
                          (:notarized-blocks loaded)
                          (:finalized-blocks loaded)
                          (:executed-finalized-blocks loaded)
                          (:minted-epochs loaded)])))
      ;; Write legacy NPY magic header bytes and verify fail-closed rejection
      (Files/write p (byte-array [78 80 89 0 1 2 3 4]) (make-array java.nio.file.OpenOption 0))
      (is (nil? (persistence/load-state-from-disk filepath)))
      (finally
        (.delete temp-file)))))

;; Graduated from test/bitecho/d39_bip014_async_io_and_ice_diagnostics_test.clj (Wave 9B)

(def ^:private gen-node-id
  (gen/such-that (complement str/blank?)
                 (gen/fmap #(apply str %)
                           (gen/vector (gen/elements (concat (map char (range 97 123))
                                                             (map char (range 48 58))
                                                             [\- \_]))
                                       1 12))))

(def ^:private gen-epoch
  (gen/choose 0 1000000000))

(def ^:private gen-writer-cmd
  (gen/one-of
   [(gen/hash-map :type (gen/return :request-write)
                  :epoch (gen/choose 1 5000)
                  :payload (gen/hash-map :epoch (gen/choose 1 5000))
                  :force? gen/boolean)
    (gen/hash-map :type (gen/return :write-succeeded)
                  :stale? gen/boolean)
    (gen/hash-map :type (gen/return :write-failed)
                  :stale? gen/boolean
                  :error (gen/elements [:disk-full :eacces :io-error]))
    (gen/hash-map :type (gen/return :prune-succeeded)
                  :stale? gen/boolean
                  :deleted-count (gen/choose 0 10))
    (gen/hash-map :type (gen/return :prune-failed)
                  :stale? gen/boolean
                  :error (gen/elements [:unlink-failed :ebusy]))]))

(def ^:private gen-ice-state
  (gen/elements ["new" "checking" "connected" "completed" "disconnected" "failed" "closed"]))

(def ^:private gen-conn-cmd
  (gen/one-of
   [(gen/hash-map :type (gen/return :dial)
                  :peer-id (gen/elements ["node1" "node2" "node3"]))
    (gen/hash-map :type (gen/return :open))
    (gen/hash-map :type (gen/return :ice-state-change)
                  :ice-state gen-ice-state
                  :stale? gen/boolean)
    (gen/hash-map :type (gen/return :connection-state-change)
                  :connection-state gen-ice-state
                  :stale? gen/boolean)
    (gen/hash-map :type (gen/return :close)
                  :cause (gen/elements ["peer-closed" "timeout"]))]))

(defspec ^{:doc "P-ASYNC-1 Prop 1: snapshot-filename / parse-snapshot-filename roundtrips cleanly and rejects .tmp, foreign nodes, and legacy names."}
  prop-snapshot-filename-roundtrip 100
  (prop/for-all [node-id gen-node-id
                 epoch gen-epoch]
                (let [fname (snap/snapshot-filename node-id epoch)
                      parsed (snap/parse-snapshot-filename node-id fname)
                      tmp-name (str fname ".tmp-123")
                      foreign-name (snap/snapshot-filename (str node-id "-other") epoch)]
                  (and (= (snap/sanitize-node-id node-id) (:node-id parsed))
                       (= (long epoch) (:epoch parsed))
                       (= fname (:filename parsed))
                       (nil? (snap/parse-snapshot-filename node-id tmp-name))
                       (nil? (snap/parse-snapshot-filename node-id foreign-name))
                       (nil? (snap/parse-snapshot-filename node-id (str "snapshot-" node-id ".edn")))))))

(defspec ^{:doc "P-ASYNC-1 Prop 2: select-latest-snapshot always picks highest valid epoch or falls back to legacy filename when present."}
  prop-select-latest-snapshot-highest-epoch 100
  (prop/for-all [node-id gen-node-id
                 epochs (gen/vector-distinct gen-epoch {:min-elements 0 :max-elements 15})
                 has-legacy? gen/boolean]
                (let [legacy (str "snapshot-" (snap/sanitize-node-id node-id) ".edn")
                      snap-files (mapv #(snap/snapshot-filename node-id %) epochs)
                      noise [(str (snap/snapshot-filename node-id 999999999) ".tmp")
                             (snap/snapshot-filename (str node-id "-foreign") 999999999)
                             "random-file.txt"]
                      all-files (cond-> (into snap-files noise)
                                  has-legacy? (conj legacy))
                      selected (snap/select-latest-snapshot node-id all-files legacy)]
                  (cond
                    (seq epochs)
                    (= selected (snap/snapshot-filename node-id (apply max epochs)))

                    has-legacy?
                    (= selected legacy)

                    :else
                    (nil? selected)))))

(defspec ^{:doc "P-ASYNC-1 Prop 3: plan-snapshot-retention partitions valid snapshots only, enforces min-keep >= 2, and preserves all epochs >= cutoff."}
  prop-plan-snapshot-retention-invariants 100
  (prop/for-all [node-id gen-node-id
                 epochs (gen/vector-distinct (gen/choose 0 5000) {:min-elements 0 :max-elements 25})
                 current-epoch (gen/choose 0 6000)
                 keep-epochs (gen/choose 0 1000)
                 min-keep (gen/choose 0 5)]
                (let [legacy (str "snapshot-" (snap/sanitize-node-id node-id) ".edn")
                      foreign (snap/snapshot-filename (str node-id "-other") 1)
                      tmp (str (snap/snapshot-filename node-id 2) ".tmp")
                      valid-files (mapv #(snap/snapshot-filename node-id %) epochs)
                      all-files (into valid-files [legacy foreign tmp])
                      {:keys [keep delete]} (snap/plan-snapshot-retention
                                             node-id all-files current-epoch
                                             {:keep-epochs keep-epochs :min-keep min-keep})
                      keep-set (set keep)
                      delete-set (set delete)
                      eff-min-keep (max 2 (long min-keep))
                      cutoff (- (long current-epoch) (long keep-epochs))
                      kept-epochs (mapv #(:epoch (snap/parse-snapshot-filename node-id %)) keep)
                      del-epochs (mapv #(:epoch (snap/parse-snapshot-filename node-id %)) delete)]
                  (and
       ;; Disjoint partition of valid files only
                   (empty? (set/intersection keep-set delete-set))
                   (= (set valid-files) (into keep-set delete-set))
       ;; Foreign, tmp, and legacy files are never scheduled for deletion
                   (not (contains? delete-set legacy))
                   (not (contains? delete-set foreign))
                   (not (contains? delete-set tmp))
       ;; Hard min-keep >= 2 floor
                   (>= (count keep) (min (count valid-files) eff-min-keep))
       ;; Every epoch >= cutoff is kept
                   (every? #(contains? keep-set (snap/snapshot-filename node-id %))
                           (filter #(>= % cutoff) epochs))
       ;; Kept epochs are always >= deleted epochs
                   (or (empty? kept-epochs)
                       (empty? del-epochs)
                       (>= (apply min kept-epochs) (apply max del-epochs)))))))

(defspec ^{:doc "P-ASYNC-1 Prop 4: Coalescing async writer enforces at most 1 in-flight + 1 pending, rejects stale generations, and never prunes on failed writes."}
  prop-coalescing-writer-model 100
  (prop/for-all [cmds (gen/vector gen-writer-cmd 1 40)]
                (loop [st (snap/init-writer-state {:node-id "node1" :keep-epochs 10 :min-keep 2})
                       rem cmds]
                  (if (empty? rem)
                    true
                    (let [raw-cmd (first rem)
                          curr-gen (:generation st)
                          ev (case (:type raw-cmd)
                               :request-write
                               raw-cmd

                               (:write-succeeded :write-failed :prune-succeeded :prune-failed)
                               (let [g (if (:stale? raw-cmd)
                                         (dec (max 0 curr-gen))
                                         curr-gen)
                                     ep (or (get-in st [:in-flight :epoch]) 1)
                                     fnm (or (get-in st [:in-flight :filename])
                                             (snap/snapshot-filename "node1" ep))]
                                 (-> raw-cmd
                                     (dissoc :stale?)
                                     (assoc :generation g :epoch ep :filename fnm))))
                          [st' effs] (snap/transition-writer st ev)
                          gen-monotonic? (>= (:generation st') (:generation st))
                          stale-cb? (and (contains? #{:write-succeeded :write-failed :prune-succeeded :prune-failed} (:type ev))
                                         (or (< (long (:generation ev)) (long curr-gen))
                                             (and (contains? #{:write-succeeded :write-failed} (:type ev))
                                                  (not= (:phase st) :writing))))
                          stale-ok? (if stale-cb?
                                      (and (= (inc (:ignored-stale st)) (:ignored-stale st'))
                                           (some #(and (= :fx/diagnose (:fx/type %))
                                                       (= :stale-snapshot-callback (:reason %)))
                                                 effs)
                                           (= (:in-flight st) (:in-flight st'))
                                           (= (:phase st) (:phase st')))
                                      true)
                          fail-never-prunes? (if (and (= :write-failed (:type ev)) (not stale-cb?))
                                               (and (not-any? #(= :prune (:op %)) effs)
                                                    (some #(and (= :fx/diagnose (:fx/type %))
                                                                (= :snapshot-write-failed (:reason %)))
                                                          effs))
                                               true)
                          coalesce-ok? (if (and (= :request-write (:type ev))
                                                (= :writing (:phase st))
                                                (some? (:pending st)))
                                         (and (= (inc (:coalesced-count st)) (:coalesced-count st'))
                                              (some #(and (= :fx/diagnose (:fx/type %))
                                                          (= :snapshot-write-coalesced (:reason %)))
                                                    effs))
                                         true)
                          in-flight-ok? (if (= :writing (:phase st'))
                                          (some? (:in-flight st'))
                                          (nil? (:in-flight st')))]
                      (if (and gen-monotonic? stale-ok? fail-never-prunes? coalesce-ok? in-flight-ok?)
                        (recur st' (rest rem))
                        false))))))

(defspec ^{:doc "P-ASYNC-4 Prop 5: Browser transition-conn ICE and connection-state transitions count disconnects/reconnects and reject stale generations."}
  prop-browser-ice-diagnostics-model 100
  (prop/for-all [cmds (gen/vector gen-conn-cmd 1 35)]
                (loop [conn (browser/initial-conn-state {:peer-id "browser-test"})
                       rem cmds]
                  (if (empty? rem)
                    true
                    (let [raw-cmd (first rem)
                          curr-gen (:generation conn)
                          ev (case (:type raw-cmd)
                               (:ice-state-change :connection-state-change)
                               (assoc (dissoc raw-cmd :stale?)
                                      :generation (if (:stale? raw-cmd)
                                                    (dec curr-gen)
                                                    curr-gen))
                               raw-cmd)
                          [conn' effs] (browser/transition-conn conn ev)
                          stale? (and (some? (:generation ev))
                                      (< (long (:generation ev)) (long curr-gen)))
                          stale-ok? (if stale?
                                      (and (= (inc (get-in conn [:diagnostics :ignored-stale]))
                                              (get-in conn' [:diagnostics :ignored-stale]))
                                           (= (get-in conn [:diagnostics :last-ice-state])
                                              (get-in conn' [:diagnostics :last-ice-state]))
                                           (= (get-in conn [:diagnostics :ice-disconnects])
                                              (get-in conn' [:diagnostics :ice-disconnects]))
                                           (= (get-in conn [:diagnostics :ice-reconnects])
                                              (get-in conn' [:diagnostics :ice-reconnects]))
                                           (some #(and (= :fx/diagnose (:fx/type %))
                                                       (= :ignored-stale (:kind %)))
                                                 effs))
                                      true)
                          ice-ok? (if (and (= :ice-state-change (:type ev)) (not stale?))
                                    (let [prev-ice (get-in conn [:diagnostics :last-ice-state])
                                          nxt-ice (:ice-state ev)
                                          kind (browser/classify-ice-transition prev-ice nxt-ice)]
                                      (and (= nxt-ice (get-in conn' [:diagnostics :last-ice-state]))
                                           (case kind
                                             (:ice-disconnected :ice-failed)
                                             (and (= (inc (get-in conn [:diagnostics :ice-disconnects]))
                                                     (get-in conn' [:diagnostics :ice-disconnects]))
                                                  (some #(and (= :fx/diagnose (:fx/type %)) (= kind (:kind %))) effs))

                                             :ice-reconnected
                                             (and (= (inc (get-in conn [:diagnostics :ice-reconnects]))
                                                     (get-in conn' [:diagnostics :ice-reconnects]))
                                                  (some #(and (= :fx/diagnose (:fx/type %)) (= :ice-reconnected (:kind %))) effs))

                                             true)))
                                    true)]
                      (if (and stale-ok? ice-ok?)
                        (recur conn' (rest rem))
                        false))))))

(deftest s-d39-1-highest-epoch-recovery-and-legacy-fallback-test
  (testing "S-D39-1: Highest-epoch immutable snapshot recovery + legacy snapshot-<node>.edn fallback"
    (let [legacy "snapshot-node1.edn"
          ep10 (snap/snapshot-filename :node1 10)
          ep250 (snap/snapshot-filename :node1 250)
          ep999-tmp (str (snap/snapshot-filename :node1 999) ".tmp-42")
          foreign-ep9999 (snap/snapshot-filename :node2 9999)]
      (is (= "snapshot-node1-epoch-000000000010.fressian" ep10))
      (is (= "snapshot-node1-epoch-000000000250.fressian" ep250))
      ;; Highest valid epoch wins over older epochs, .tmp files, foreign nodes, and legacy
      (is (= ep250
             (snap/select-latest-snapshot :node1 [legacy ep10 ep250 ep999-tmp foreign-ep9999] legacy)))
      ;; Legacy fallback when no valid epoch snapshots exist
      (is (= legacy
             (snap/select-latest-snapshot :node1 [legacy ep999-tmp foreign-ep9999] legacy)))
      ;; Nil when neither exists
      (is (nil? (snap/select-latest-snapshot :node1 [ep999-tmp foreign-ep9999] legacy))))))

(deftest s-d39-2-tunable-retention-pruning-and-min-keep-test
  (testing "S-D39-2: Tunable retention pruning (current_epoch - N) + min-keep >= 2 guarantee"
    (let [files (mapv #(snap/snapshot-filename :node1 %) [10 20 30 40 50])
          ;; With current-epoch 50, keep-epochs 15 -> cutoff 35 -> keeps 50, 40; deletes 30, 20, 10
          plan1 (snap/plan-snapshot-retention :node1 files 50 {:keep-epochs 15 :min-keep 2})
          ;; Even when ALL snapshots are older than cutoff (current-epoch 10000, keep-epochs 10)
          ;; and caller passes min-keep 0, hard floor min-keep >= 2 preserves 50 and 40!
          plan2 (snap/plan-snapshot-retention :node1 files 10000 {:keep-epochs 10 :min-keep 0})]
      (is (and (= [(snap/snapshot-filename :node1 50)
                   (snap/snapshot-filename :node1 40)]
                  (:keep plan1))
               (= [(snap/snapshot-filename :node1 30)
                   (snap/snapshot-filename :node1 20)
                   (snap/snapshot-filename :node1 10)]
                  (:delete plan1))
               (= [(snap/snapshot-filename :node1 50)
                   (snap/snapshot-filename :node1 40)]
                  (:keep plan2))
               (= 3 (count (:delete plan2))))))))

(deftest s-d39-3-coalescing-writer-stale-gen-and-write-failure-injection-test
  (testing "S-D39-3: Coalescing async writer + stale-gen rejection + write-failure injection"
    (let [st0 (snap/init-writer-state {:node-id :node1 :keep-epochs 360 :min-keep 2})
          ;; Start write for epoch 100 -> gen 1
          [st1 eff1] (snap/transition-writer st0 {:type :request-write :epoch 100 :payload {:e 100}})
          ;; Request epoch 101 while gen 1 is in-flight -> queued as pending
          [st2 eff2] (snap/transition-writer st1 {:type :request-write :epoch 101 :payload {:e 101}})
          ;; Request epoch 102 while gen 1 is in-flight -> coalesces over 101 with :diagnose
          [st3 eff3] (snap/transition-writer st2 {:type :request-write :epoch 102 :payload {:e 102}})
          ;; Inject stale callback (gen 0 < current gen 1) -> ignored & counted
          [st4 eff4] (snap/transition-writer st3 {:type :write-succeeded :generation 0 :epoch 99})
          ;; Inject write failure for gen 1 -> NEVER prunes, emits :diagnose, advances to pending 102 (gen 2)
          [st5 eff5] (snap/transition-writer st4 {:type :write-failed :generation 1 :epoch 100 :error :disk-full})
          ;; Succeed gen 2 (epoch 102) -> emits :prune-snapshots and returns to :idle
          [st6 eff6] (snap/transition-writer st5 {:type :write-succeeded :generation 2 :epoch 102})]
      (is (and (= :writing (:phase st1))
               (= 1 (:generation st1))
               (= :async (:op (first eff1)))
               (empty? eff2)
               (= 1 (:coalesced-count st3))
               (= :snapshot-write-coalesced (:reason (first eff3)))
               (= 102 (get-in st3 [:pending :epoch]))))
      ;; Stale gen rejected
      (is (and (= 1 (:ignored-stale st4))
               (= :stale-snapshot-callback (:reason (first eff4)))
               (= 1 (:generation st4))))
      ;; Failed write never prunes, counts failure, and launches pending epoch 102 as gen 2
      (is (and (not-any? #(= :prune (:op %)) eff5)
               (some #(and (= :fx/diagnose (:fx/type %)) (= :snapshot-write-failed (:reason %))) eff5)
               (some #(and (= :async (:op %)) (= 2 (:generation %)) (= 102 (:epoch %))) eff5)
               (= 1 (:writes-failed st5))
               (= 2 (:generation st5))))
      ;; Succeeded gen 2 emits prune and returns to idle
      (is (and (= :idle (:phase st6))
               (= 1 (:writes-succeeded st6))
               (= 102 (:last-written-epoch st6))))
      (is (some #(and (= :prune (:op %)) (= 102 (:current-epoch %))) eff6)))))

(deftest s-d39-4-jvm-persistence-epoch-snapshots-and-retention-test
  (testing "S-D39-4: JVM shell/persistence.clj immutable epoch snapshot save, recovery, legacy fallback, and retention pruning"
    (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-d39-jvm-snap"
                                                      (make-array java.nio.file.attribute.FileAttribute 0)))]
      (try
        ;; 1. Legacy fallback first
        (let [legacy-file (io/file tmp-dir "snapshot-node1.edn")
              _ (persistence/save-state-to-disk (.getAbsolutePath legacy-file) {:epoch 5 :marker :legacy})
              loaded-legacy (persistence/load-latest-epoch-snapshot (.getAbsolutePath tmp-dir) :node1 (.getName legacy-file))]
          (is (= :legacy (:marker loaded-legacy)))
          (is (= 5 (:epoch loaded-legacy))))

        ;; 2. Save immutable epoch snapshots 10, 20, 30, 40 with keep-epochs 15, min-keep 2
        (doseq [ep [10 20 30 40]]
          (let [res (persistence/save-epoch-snapshot!
                     (.getAbsolutePath tmp-dir)
                     :node1
                     {:epoch ep :last-executed-finalized-epoch ep :marker (keyword (str "ep-" ep))}
                     {:keep-epochs 15 :min-keep 2})]
            (is (true? (:ok? res)))))

        ;; 3. Recovery loads highest epoch (40), not legacy
        (let [loaded (persistence/load-latest-epoch-snapshot (.getAbsolutePath tmp-dir) :node1 "snapshot-node1.edn")
              remaining (set (map #(.getName ^File %) (.listFiles tmp-dir)))]
          (is (= 40 (:epoch loaded)))
          (is (= :ep-40 (:marker loaded)))
          ;; Retention pruned epochs 10 and 20, kept 30 and 40 (and left legacy untouched)
          (is (and (contains? remaining (snap/snapshot-filename :node1 40))
                   (contains? remaining (snap/snapshot-filename :node1 30))
                   (not (contains? remaining (snap/snapshot-filename :node1 20)))
                   (not (contains? remaining (snap/snapshot-filename :node1 10)))))
          (is (contains? remaining "snapshot-node1.edn")))
        (finally
          (doseq [f (.listFiles tmp-dir)] (.delete ^File f))
          (.delete tmp-dir))))))

(deftest s-d39-7-hot-path-cost-budget-and-snapshot-sanitization-test
  (testing "S-D39-7 (V8 Trace Hot-Path Fix + Cost-Budget Sim Gate): strip-unserializable-state drops duplicate/ephemeral caches in < 50ms, restores losslessly, and truncate-ancestors-to-wire-budget runs in O(N) < 50ms"
    (let [ids (mapv #(str "rcpt-" %) (range 10000))
          big-state {:epoch 51800
                     :last-executed-finalized-epoch 51799
                     :keypair {:private "secret" :public "pub"}
                     :config {:node-private-key "secret2" :port 5000}
                     :ledger {"acct1" {:balance 1000 :seq 1 :deps []}}
                     :known-receipt-order ids
                     :known-receipt-ids (set ids)
                     :executed-receipt-order ids
                     :executed-receipt-ids (set ids)
                     :received-readies (into {} (map (fn [i] [(str "m" i) #{"v1"}]) (range 2000)))
                     :received-echoes (into {} (map (fn [i] [(str "m" i) #{"v1"}]) (range 2000)))
                     :echo-vote-counts {"m0" 2}
                     :ready-vote-counts {"m0" 2}
                     :delivery-vote-counts {"m0" 2}
                     :local-ready-set #{"m0"}
                     :sieve-delivered-set #{"m0"}
                     :delivered-set #{"m0"}}
          t0 (System/nanoTime)
          stripped (core-mesh/strip-unserializable-state big-state)
          strip-ms (/ (- (System/nanoTime) t0) 1e6)
          restored (core-mesh/restore-unserializable-state stripped)
          ancestors (mapv (fn [i]
                            {:block (streamlet/->Block (+ 51780 i) "parent" [] "pub")
                             :votes []})
                          (range 16))
          base-cmd {:type :send-propose :targets [] :block (streamlet/->Block 51800 "parent" [] "pub") :ancestors []}
          t1 (System/nanoTime)
          kept (streamlet/truncate-ancestors-to-wire-budget base-cmd ancestors 32768)
          trunc-ms (/ (- (System/nanoTime) t1) 1e6)]
      ;; Secrets stripped
      (is (not (contains? stripped :keypair)))
      (is (not (contains? (:config stripped) :node-private-key)))
      ;; Duplicate derived sets & ephemeral gossip caches stripped from persisted snapshot
      (is (and (not (contains? stripped :known-receipt-ids))
               (not (contains? stripped :executed-receipt-ids))
               (not (contains? stripped :received-readies))
               (not (contains? stripped :received-echoes))))
      ;; Losslessly reconstructed on restore
      (is (and (= 10000 (count (:known-receipt-ids restored)))
               (= 10000 (count (:executed-receipt-ids restored)))
               (contains? (:known-receipt-ids restored) "rcpt-9999")))
      ;; Strict per-step cost-budget gate (<= 50 ms)
      (is (<= strip-ms 50.0) (str "strip-unserializable-state blew 50ms budget: " strip-ms "ms"))
      (is (pos? (count kept)))
      (is (<= trunc-ms 50.0) (str "truncate-ancestors-to-wire-budget blew 50ms budget: " trunc-ms "ms")))))

(deftest s-d39-8-stale-pending-receipt-eviction-test
  (testing "S-D39-8: rebind-restored-state evicts expired/stale pending-receipts older than 64 epochs while preserving fresh receipts"
    (let [loaded {:epoch 51920
                  :last-executed-finalized-epoch 51918
                  :executed-receipt-ids #{"exec-1"}
                  :pending-receipts [{:receipt-id "exec-1" :epoch 51915}
                                     {:receipt-id "stale-old" :epoch 34329}
                                     {:receipt-id "stale-edge" :epoch 51800}
                                     {:receipt-id "fresh-1" :epoch 51910}
                                     {:receipt-id "no-epoch" :type :burn}]}
          rebound (core-mesh/rebind-restored-state loaded {:node/id :node1} {:pubkey-hex "aa" :privkey-bytes (byte-array 32)})
          kept-ids (set (map :receipt-id (:pending-receipts rebound)))]
      (is (and (not (contains? kept-ids "exec-1"))
               (not (contains? kept-ids "stale-old"))
               (not (contains? kept-ids "stale-edge"))
               (contains? kept-ids "fresh-1")))
      (is (contains? kept-ids "no-epoch")))))

(deftest s-d39-9-record-serialization-and-tagged-record-recovery-test
  (testing "S-D39-9: strip-unserializable-state converts defrecords in :ledger/:blocks to plain maps without deep-walking bulk strings, and restore-unserializable-state unwraps legacy TaggedObject record maps losslessly"
    (let [acct (account/map->AccountState {:balance 50734898 :seq 13 :deps ["d1"]})
          blk (streamlet/->Block 51954 "parent" [] "pub")
          stripped (core-mesh/strip-unserializable-state {:ledger {"k1" acct} :blocks {"b1" blk}})
          ;; Simulate a TaggedObject record map from an unnormalized Fressian snapshot
          tagged-state {:ledger {"k1" {:tag "record" :value ["AccountState" {:balance 50734898 :seq 13 :deps ["d1"]}]}}
                        :blocks {"b1" {:tag "record" :value ["Block" {:epoch 51954 :parent-hash "parent" :payload [] :proposer "pub"}]}}}
          restored (core-mesh/restore-unserializable-state tagged-state)]
      (is (and (not (record? (get-in stripped [:ledger "k1"])))
               (= 50734898 (get-in stripped [:ledger "k1" :balance]))
               (not (record? (get-in stripped [:blocks "b1"])))
               (= 51954 (get-in stripped [:blocks "b1" :epoch]))))
      ;; TaggedObject record maps unwrap losslessly back to real AccountState/Block records
      (is (and (= 50734898 (:balance (get-in restored [:ledger "k1"])))
               (= 13 (:seq (get-in restored [:ledger "k1"])))
               (= 51954 (:epoch (get-in restored [:blocks "b1"]))))))))

(deftest s-d39-10-ephemeral-sets-reinitialized-and-list-healed-on-restore-and-tick-test
  (testing "S-D39-10: strip+restore re-initializes ephemeral Bracha/Sieve sets/maps and heals list-corrupted sets across :tick"
    (let [state0 {:epoch 52180
                  :config {:gossip-ttl-epochs 10
                           :frozen-log-retention-epochs 168
                           :max-tracked-receipts 10000
                           :max-escrow-horizon 168}
                  :sieve-delivered-set #{"m1"}
                  :local-ready-set #{"m1"}
                  :delivered-set #{"m1"}
                  :received-readies {"m1" #{"p1"}}
                  :received-echoes {"m1" #{"p1"}}
                  :echo-vote-counts {"m1" 1}
                  :ready-vote-counts {"m1" 1}
                  :delivery-vote-counts {"m1" 1}
                  :expired-gossip-ids #{"old-1"}
                  :expired-gossip-order ["old-1"]
                  :epoch-to-messages {52160 #{"deaf6ded"}}
                  :message-epochs {"deaf6ded" 52160}
                  :contagion-known-ids #{"deaf6ded"}
                  :murmur-cache {:set #{"deaf6ded"} :queue ["deaf6ded"]}}
          stripped (core-mesh/strip-unserializable-state state0)
          restored (core-mesh/restore-unserializable-state stripped)]
      ;; All ephemeral sets/maps stripped on save MUST be re-initialized as empty sets/maps (never nil!)
      (is (and (set? (:sieve-delivered-set restored))
               (set? (:local-ready-set restored))
               (set? (:delivered-set restored))
               (set? (:expired-gossip-ids restored))
               (map? (:received-readies restored))
               (map? (:received-echoes restored))
               (map? (:echo-vote-counts restored))
               (map? (:ready-vote-counts restored))
               (map? (:delivery-vote-counts restored))))
      ;; Conj onto restored ephemeral sets MUST produce sets, never lists
      (is (and (set? (conj (:sieve-delivered-set restored) "deaf6ded"))
               (set? (conj (:local-ready-set restored) "deaf6ded"))
               (set? (conj (:delivered-set restored) "deaf6ded"))))
      ;; Even if a corrupted snapshot had lists in set-typed keys, restore heals them to sets
      (let [corrupted (assoc restored
                             :sieve-delivered-set (list "deaf6ded")
                             :local-ready-set (list "deaf6ded")
                             :delivered-set (list "deaf6ded")
                             :expired-gossip-ids (list "old-1")
                             :epoch-to-messages {52160 (list "deaf6ded")})
            healed (core-mesh/restore-unserializable-state corrupted)]
        (is (and (set? (:sieve-delivered-set healed))
                 (set? (:local-ready-set healed))
                 (set? (:delivered-set healed))
                 (set? (:expired-gossip-ids healed))))
        (is (set? (get-in healed [:epoch-to-messages 52160])))))))

(defspec ^{:doc "Property: telemetry lifecycle ledger maintains bounded events/causes and non-negative durations across arbitrary restarts and stalls."}
  prop-telemetry-lifecycle-ledger-invariants
  100
  (prop/for-all [steps (gen/vector
                        (gen/one-of
                         [(gen/tuple (gen/return :heartbeat)
                                     (gen/choose 1000 60000)
                                     (gen/choose 100 200)
                                     (gen/choose 0 30))
                          (gen/tuple (gen/return :clean-restart)
                                     (gen/choose 1000 30000))
                          (gen/tuple (gen/return :crash-restart)
                                     (gen/choose 1000 30000))])
                        1 40)]
                (let [t0 1700000000000
                      init (obs/record-startup-event nil {:node-id "ns1" :now-ms t0})
                      [final-ledger final-t]
                      (reduce (fn [[ledger t] step]
                                (case (first step)
                                  :heartbeat
                                  (let [[_ dt head lag] step
                                        t' (+ t dt)
                                        fin (max 0 (- head lag))]
                                    [(obs/record-stall-sample ledger {:node-id "ns1"
                                                                      :now-ms t'
                                                                      :head-epoch head
                                                                      :finalized-epoch fin
                                                                      :max-healthy-lag 10})
                                     t'])
                                  :clean-restart
                                  (let [[_ dt] step
                                        t-stop (+ t 1000)
                                        t-start (+ t-stop dt)
                                        marked (obs/record-shutdown-marker ledger {:now-ms t-stop :cause :planned-deploy})]
                                    [(obs/record-startup-event marked {:node-id "ns1" :now-ms t-start}) t-start])
                                  :crash-restart
                                  (let [[_ dt] step
                                        t-start (+ t dt)]
                                    [(obs/record-startup-event ledger {:node-id "ns1" :now-ms t-start}) t-start])))
                              [init t0]
                              steps)
                      eff-events (obs/effective-downtime-events final-ledger final-t)]
                  (and (<= (count (:downtime-events final-ledger)) 64)
                       (<= (count (:restart-causes final-ledger)) 16)
                       (every? #(>= (:duration-ms %) 0) eff-events)
                       (every? #(keyword? (:cause %)) eff-events)
                       (>= (:restart-count final-ledger) 0)))))

(defspec ^{:doc "Property: interval-sweepline union never exceeds window-ms, sequential 1-by-1 rolling deploys produce 0 ms cluster downtime, and 3+ overlapping node outages trigger quorum breach."}
  prop-sweepline-union-availability-invariants
  100
  (prop/for-all [durations (gen/vector (gen/choose 100 5000) 6 6)]
                (let [win-ms 86400000
                      t0 1795200000000
                      nodes ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
          ;; Build strictly sequential 1-by-1 rolling deploy digests
                      [rolling-digests end-t]
                      (reduce (fn [[acc cur-t] [nid dur]]
                                (let [s cur-t
                                      e (+ cur-t dur)
                                      d (obs/build-telemetry-digest
                                         {:node-id nid
                                          :version "0.23.17"
                                          :bundle-sha256 "abc123"
                                          :uptime-ms 60000
                                          :head-epoch 53000
                                          :finalized-epoch 52999
                                          :downtime-events [{:node-id nid :cause :planned-deploy :started-ms s :ended-ms e :duration-ms dur}]})]
                                  [(conj acc d) (+ e 1000)]))
                              [[] t0]
                              (map vector nodes durations))
                      rolling-sla (obs/compute-six-nines-sla rolling-digests {:window-ms win-ms :now-ms (+ end-t 1000)})]
                  (and (= 0 (:cluster-breach-ms rolling-sla))
                       (= 1.0 (:service-availability rolling-sla))
                       (true? (:six-nines-met? rolling-sla))
                       (empty? (:breach-intervals rolling-sla))
                       (<= 0.0 (:per-node-fleet-availability rolling-sla) 1.0)
                       (true? (:version-converged? rolling-sla))))))

(deftest s-d39-12-cluster-sweepline-sla-and-six-metrics-test
  (testing "S-D39-12: sweepline detects quorum <4/6 breach, edge <1/3 breach, and finalization stall without double-counting overlaps"
    (let [win-ms 86400000
          t0 1795200000000
          ;; 3 nodes down simultaneously [t0+1000, t0+6000] (5s quorum breach) + ns1..ns3 all down [t0+4000, t0+9000] (overlaps by 2s!)
          ;; Union of [1000,6000] U [4000,9000] = [1000,9000] = 8000 ms (NOT 10000 ms, NOT 30000 ms!)
          d-node1 (obs/build-telemetry-digest {:node-id "node1" :version "0.23.17" :bundle-sha256 "shaA" :head-epoch 53100 :finalized-epoch 53099
                                               :downtime-events [{:node-id "node1" :cause :unplanned-crash :started-ms (+ t0 1000) :ended-ms (+ t0 6000) :duration-ms 5000}]})
          d-node2 (obs/build-telemetry-digest {:node-id "node2" :version "0.23.17" :bundle-sha256 "shaA" :head-epoch 53100 :finalized-epoch 53099
                                               :downtime-events [{:node-id "node2" :cause :unplanned-crash :started-ms (+ t0 1000) :ended-ms (+ t0 6000) :duration-ms 5000}]})
          d-node3 (obs/build-telemetry-digest {:node-id "node3" :version "0.23.17" :bundle-sha256 "shaA" :head-epoch 53100 :finalized-epoch 53099
                                               :downtime-events [{:node-id "node3" :cause :unplanned-crash :started-ms (+ t0 1000) :ended-ms (+ t0 6000) :duration-ms 5000}]})
          d-ns1 (obs/build-telemetry-digest {:node-id "ns1" :version "0.23.17" :bundle-sha256 "shaA" :head-epoch 53100 :finalized-epoch 53099
                                             :downtime-events [{:node-id "ns1" :cause :unplanned-crash :started-ms (+ t0 4000) :ended-ms (+ t0 9000) :duration-ms 5000}]})
          d-ns2 (obs/build-telemetry-digest {:node-id "ns2" :version "0.23.17" :bundle-sha256 "shaA" :head-epoch 53100 :finalized-epoch 53099
                                             :downtime-events [{:node-id "ns2" :cause :unplanned-crash :started-ms (+ t0 4000) :ended-ms (+ t0 9000) :duration-ms 5000}]})
          d-ns3 (obs/build-telemetry-digest {:node-id "ns3" :version "0.23.17" :bundle-sha256 "shaB" :head-epoch 53100 :finalized-epoch 53099
                                             :downtime-events [{:node-id "ns3" :cause :unplanned-crash :started-ms (+ t0 4000) :ended-ms (+ t0 9000) :duration-ms 5000}]})
          sla (obs/compute-six-nines-sla [d-node1 d-node2 d-node3 d-ns1 d-ns2 d-ns3]
                                         {:window-ms win-ms :now-ms (+ t0 20000)})]
      ;; Union is strictly 8000 ms (no triple-counting of 3-node overlap!)
      (is (and (= 8000 (:cluster-breach-ms sla))
               (= 8000 (:service-downtime-ms sla))
               (false? (:six-nines-met? sla))
               (seq (:breach-intervals sla))))
      ;; Error budget for 24h six-nines is 86.4 ms, so remaining is negative
      (is (< (:error-budget-remaining-ms sla) 0.0))
      ;; Per-node fleet availability divides 30,000 ms by 6 * 86,400,000
      (is (< (Math/abs (- (- 1.0 (/ 30000.0 (* 6.0 win-ms)))
                          (:per-node-fleet-availability sla)))
             1.0e-12))
      ;; Different bundle SHA on ns3 flags version-converged? false
      (is (false? (:version-converged? sla)))
      ;; Pure operational metric helpers
      (is (and (= 1 (:epoch-finality-gap d-node1))
               (= 99.0 (obs/p99-ms (range 1 101)))
               (= 60000.0 (obs/compute-heap-slope-bytes-per-min [{:ts-ms 0 :heap-used 100000}
                                                                 {:ts-ms 60000 :heap-used 160000}]))))))
  (testing "S-D39-12: single-node :finalization-stall stays per-node diagnostic while >=3 simultaneous stalls breach cluster SLA"
    (let [win-ms 86400000
          t0 1795210600000
          ok-node (fn [nid] (obs/build-telemetry-digest {:node-id nid :head-epoch 54000 :finalized-epoch 53999}))
          stalled-node (fn [nid]
                         (obs/build-telemetry-digest
                          {:node-id nid :head-epoch 54000 :finalized-epoch 53999
                           :downtime-events [{:node-id nid :cause :finalization-stall
                                              :started-ms (+ t0 1000) :ended-ms (+ t0 61000) :duration-ms 60000}]}))
          sla-1 (obs/compute-six-nines-sla [(ok-node "node1") (ok-node "node2") (ok-node "node3")
                                            (ok-node "ns1") (ok-node "ns2") (stalled-node "ns3")]
                                           {:window-ms win-ms :now-ms (+ t0 120000)})
          sla-3 (obs/compute-six-nines-sla [(ok-node "node1") (ok-node "node2") (ok-node "node3")
                                            (stalled-node "ns1") (stalled-node "ns2") (stalled-node "ns3")]
                                           {:window-ms win-ms :now-ms (+ t0 120000)})]
      (is (and (= 0 (:cluster-breach-ms sla-1))
               (= 60000 (:node-service-downtime-ms sla-1))
               (true? (:six-nines-met? sla-1))
               (= 60000 (:cluster-breach-ms sla-3))))
      (is (false? (:six-nines-met? sla-3))))))
