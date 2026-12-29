(ns bitecho.shell.persistence-test
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.shell.light-node :as light-node]
            [bitecho.shell.mesh :as persistence]
            [bitecho.streamlet.core :as streamlet]
            [clojure.core.async :as async]
            [clojure.test :refer [deftest is]])
  (:import [java.nio.file Files]))

(def ^:private sample-q (into clojure.lang.PersistentQueue/EMPTY [1 2 3]))

(deftest ^{:doc "Tests that strip-unserializable-state converts PersistentQueue to vector"}
  strip-unserializable-state-test
  (let [stripped (persistence/strip-unserializable-state {:murmur-cache {:queue sample-q :set #{1 2 3}} :other "data"})]
    (is (= [1 2 3] (get-in stripped [:murmur-cache :queue])))
    (is (vector? (get-in stripped [:murmur-cache :queue])))
    (is (= #{1 2 3} (get-in stripped [:murmur-cache :set])))
    (is (= "data" (:other stripped)))))

(deftest ^{:doc "Tests that restore-unserializable-state converts vector back to PersistentQueue"}
  restore-unserializable-state-test
  (let [restored (persistence/restore-unserializable-state {:murmur-cache {:queue [1 2 3] :set #{1 2 3}} :other "data"})
        queue (get-in restored [:murmur-cache :queue])]
    (is (instance? clojure.lang.PersistentQueue queue))
    (is (= '(1 2 3) (seq queue)))
    (is (= #{1 2 3} (get-in restored [:murmur-cache :set])))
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
    (is (instance? clojure.lang.PersistentQueue (get-in loaded [:murmur-cache :queue])))
    (is (= '(1 2 3) (seq (get-in loaded [:murmur-cache :queue]))))
    (is (= #{1 2 3} (get-in loaded [:murmur-cache :set])))
    (is (= #{{:pubkey "abc"}} (:basalt-view loaded)))
    (is (= #{"a" "b"} (:contagion-known-ids loaded)))
    (is (= 100 (get-in loaded [:channels "chan1" :balance-a])))
    (.delete temp-file)))

(deftest ^{:doc "Tests that strip-unserializable-state removes Random and channels"}
  strip-unserializable-state-walk-test
  (let [rand (java.util.Random.)
        stripped (persistence/strip-unserializable-state
                  {:murmur-cache {:queue sample-q :set #{1 2 3}}
                   :events-in (async/chan)
                   :rng rand
                   :nested {:more-rand rand :data "data"}})]
    (is (vector? (get-in stripped [:murmur-cache :queue])))
    (is (= [1 2 3] (get-in stripped [:murmur-cache :queue])))
    (is (= #{1 2 3} (get-in stripped [:murmur-cache :set])))
    (is (every? nil? [(:events-in stripped) (:rng stripped) (:more-rand (:nested stripped))]))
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
