(ns bitecho.wave7a-streamlet-cache-and-l1-polish-test
  "Strict TDD generative and unit tests for Wave 7A (`BUG-NS1-LEADER-CPU-STALL` + Wave 6 L1 polish):
   1. Generative `test.check` byte-exact parity between uncached 3-arg
      `streamlet/truncate-ancestors-to-wire-budget` and cached
      `streamlet/truncate-ancestors-to-wire-budget-with-cache` across cold cache,
      warm cache hits, and mutated vote-proof invalidation.
   2. Cache pruning in `streamlet/prune-streamlet-state` and ephemeral stripping in
      `core-mesh/strip-unserializable-state` (0-byte snapshot impact, 0 new atoms).
   3. Wave 6 L1 closures: single-source `common/strip-secret-keys` in `hub/session.cljc`
      and `kernel.cljc :light/command` `:hub.ops/exec-status` `now-ms` + `:runtime-ctx` parity."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.core :as light-core]
            [bitecho.streamlet.core :as streamlet]
            #?(:clj [clojure.java.io :as io])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  (apply str (repeat 64 "a")))

(defn- make-fake-ancestor
  [epoch payload-count sig-len pqc?]
  (let [block (streamlet/->Block
               epoch
               (str "parent-" (dec epoch))
               (vec (for [i (range payload-count)]
                      {:id (str "tx-" epoch "-" i) :data (apply str (repeat 16 "x"))}))
               "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        b-hash (streamlet/hash-block block)
        sig-bytes (fressian/utf8->bytes (apply str (repeat sig-len "s")))
        votes {"voter-1" (cond-> {:epoch epoch
                                  :block-hash b-hash
                                  :voter "voter-1"
                                  :signature sig-bytes}
                           pqc? (assoc :principal-proof
                                       {:principal-id "echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
                                        :signer-alg :mldsa65
                                        :signer-pk (fressian/utf8->bytes (apply str (repeat 64 "p")))
                                        :sig (fressian/utf8->bytes (apply str (repeat 128 "q")))}))
               "voter-2" {:epoch epoch
                          :block-hash b-hash
                          :voter "voter-2"
                          :signature sig-bytes}}]
    {:block block
     :votes votes}))

(defspec ^{:doc "Generative parity: cached ancestor wire-budget truncation matches uncached 3-arg bit-for-bit across cold, warm, and mutated-vote invalidation."}
  prop-streamlet-ancestor-wire-size-cache-parity 35
  (prop/for-all [n-anc (gen/choose 1 8)
                 payload-cnt (gen/choose 0 3)
                 sig-len (gen/choose 16 128)
                 pqc? gen/boolean
                 budget (gen/choose 600 16384)]
                (let [ancestors (mapv (fn [i]
                                        (make-fake-ancestor (+ 1000 i) payload-cnt sig-len pqc?))
                                      (range n-anc))
                      base-cmd {:type :send-propose
                                :targets ["peer-1" "peer-2"]
                                :block (streamlet/->Block 2000 "parent-1999" [] "pub")
                                :ancestors []}
                      uncached (streamlet/truncate-ancestors-to-wire-budget base-cmd ancestors budget)
                      cold (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd ancestors budget {})
                      warm (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd ancestors budget (:cache cold))
                      ;; Mutate first ancestor's vote map (add an extra voter proof) while keeping identical block hash
                      mutated-first (assoc-in (first ancestors) [:votes "voter-3"]
                                              {:epoch 1000
                                               :block-hash (streamlet/hash-block (:block (first ancestors)))
                                               :voter "voter-3"
                                               :signature (fressian/utf8->bytes (apply str (repeat (+ sig-len 40) "z")))})
                      mutated-ancs (assoc ancestors 0 mutated-first)
                      uncached-mut (streamlet/truncate-ancestors-to-wire-budget base-cmd mutated-ancs budget)
                      cached-mut (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd mutated-ancs budget (:cache warm))]
                  (and (= uncached (:ancestors cold))
                       (= uncached (:ancestors warm))
                       (zero? (:hits cold))
                       (pos? (:misses cold))
                       (zero? (:misses warm))
                       (pos? (:hits warm))
                       (= uncached-mut (:ancestors cached-mut))
                       (pos? (:misses cached-mut))))))

(deftest streamlet-cache-pruning-and-snapshot-strip-test
  (testing "prune-streamlet-state prunes expired :ancestor-wire-size-cache entries alongside :blocks"
    (let [old-blk (streamlet/->Block 10 "genesis" [] "pub")
          old-hash (streamlet/hash-block old-blk)
          fresh-blk (streamlet/->Block 200 old-hash [] "pub")
          fresh-hash (streamlet/hash-block fresh-blk)
          st {:epoch 200
              :streamlet-retention-epochs 50
              :head-hash fresh-hash
              :latest-finalized-block-hash fresh-hash
              :blocks {old-hash old-blk fresh-hash fresh-blk}
              :notarized-blocks #{old-hash fresh-hash}
              :finalized-blocks #{old-hash fresh-hash}
              :executed-finalized-blocks #{old-hash fresh-hash}
              :block-depths {old-hash 1 fresh-hash 2}
              :ancestor-wire-size-cache {old-hash {:fp [:old] :wire-bytes 500}
                                         fresh-hash {:fp [:fresh] :wire-bytes 600}
                                         "orphan-hash" {:fp [:orphan] :wire-bytes 700}}}
          pruned (streamlet/prune-streamlet-state st)
          cache (:ancestor-wire-size-cache pruned)]
      (is (not (contains? cache old-hash)))
      (is (not (contains? cache "orphan-hash")))
      (is (contains? cache fresh-hash))))

  (testing "core-mesh/strip-unserializable-state strips :ancestor-wire-size-cache for 0-byte snapshot impact"
    (let [st {:epoch 200
              :ancestor-wire-size-cache {"abc" {:fp [:a] :wire-bytes 1024}}}
          stripped (core-mesh/strip-unserializable-state st)]
      (is (not (contains? stripped :ancestor-wire-size-cache))))))

(deftest wave6-l1-carryover-closure-test
  (testing "kernel :light/command :hub.ops/exec-status forwards now-ms and :runtime-ctx"
    (let [st0 (-> (light-core/init-light-state {:pubkey-hex "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
                                               {:subnet-id "devnet.bitecho.org"})
                  (assoc-in [:sessions "sid-aged"]
                            {:state "open"
                             :outbox {1 {:seq 1 :created-ms 1797920000000 :last-sent-ms 1797920000000 :retries 0}}}))
          k0 (kernel/init-kernel-state)
          r-cmd (kernel/step k0 [{:op :light/command
                                  :genesis-cid test-genesis-cid
                                  :light-state st0
                                  :cmd-map {"cmd" "status"}
                                  :now-ms 1797930000000
                                  :opts {:runtime-ctx {:version "0.23.28-test"}}}])
          reply-fx (first (filter #(= :light/command-result (:op %)) (:effects r-cmd)))
          resp (get-in reply-fx [:payload :response])]
      (is (true? (get resp "ok")))
      (is (= "0.23.28-test" (get resp "version")))
      (is (= 1 (get-in resp ["delivery_telemetry" "unacked_aged"])))))

  #?(:clj
     (testing "hub/session.cljc uses single-source common/strip-secret-keys (0 local duplicate) and streamlet/core.cljc has 0 atoms"
       (let [sess-src (slurp (io/file "src/bitecho/hub/session.cljc"))
             strm-src (slurp (io/file "src/bitecho/streamlet/core.cljc"))]
         (is (nil? (re-find #"\(def \^:private secret-key-names" sess-src)))
         (is (nil? (re-find #"\(defn- strip-secret-keys" sess-src)))
         (is (some? (re-find #"common/strip-secret-keys" sess-src)))
         (is (nil? (re-find #"\(atom\s" strm-src)))))))

(deftest axiom-2909-l1-l2-streamlet-cache-hardening-test
  (testing "Axiom 2909 L1: forged :hash with different payload bytes or extra anc keys MUST NOT hit stale cache entry"
    (let [base-cmd {:type :send-propose
                    :targets ["peer-1"]
                    :block (streamlet/->Block 2000 "parent-1999" [] "pub")
                    :ancestors []}
          forged-hash "deadbeef-forged-hash"
          b-small (assoc (streamlet/->Block 1001 "p0" [{:id "tx-1" :data "a"}] "pub")
                         :hash forged-hash)
          b-big (assoc (streamlet/->Block 1001 "p0" [{:id "tx-1" :data (apply str (repeat 2048 "Z"))}] "pub")
                       :hash forged-hash)
          anc-small {:block b-small :votes {"v1" {:epoch 1001 :voter "v1"}}}
          anc-big {:block b-big :votes {"v1" {:epoch 1001 :voter "v1"}}}
          anc-extra (assoc anc-small :extra-meta (apply str (repeat 2048 "E")))
          cold (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-small] 65536 {})
          ;; Same forged :hash + same payload count (1), much larger payload -> must miss & match uncached
          res-big (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-big] 65536 (:cache cold))
          unc-big (streamlet/truncate-ancestors-to-wire-budget base-cmd [anc-big] 1000)
          res-big-tight (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-big] 1000 (:cache cold))
          ;; Extra top-level key on ancestor map -> must miss & match uncached
          res-extra (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-extra] 65536 (:cache cold))
          unc-extra-tight (streamlet/truncate-ancestors-to-wire-budget base-cmd [anc-extra] 1000)
          res-extra-tight (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-extra] 1000 (:cache cold))]
      (is (zero? (:hits res-big)) "payload mutation under forged :hash must invalidate cache")
      (is (= 1 (:misses res-big)))
      (is (= unc-big (:ancestors res-big-tight)))
      (is (zero? (:hits res-extra)) "extra ancestor map keys must invalidate cache")
      (is (= 1 (:misses res-extra)))
      (is (= unc-extra-tight (:ancestors res-extra-tight)))))

  (testing "Axiom 2909 L2: poisoned/corrupt cache entries (<= 0 or over-cap) are rejected and recomputed"
    (let [base-cmd {:type :send-propose
                    :targets ["peer-1"]
                    :block (streamlet/->Block 2000 "parent-1999" [] "pub")
                    :ancestors []}
          anc (make-fake-ancestor 1005 1 32 false)
          b-hash (streamlet/hash-block (:block anc))
          warm (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc] 65536 {})
          real-entry (get (:cache warm) b-hash)
          real-bytes (:wire-bytes real-entry)]
      (is (pos? real-bytes))
      (doseq [bad-bytes [0 -1 -99999 1000000000]]
        (let [poisoned-cache {b-hash (assoc real-entry :wire-bytes bad-bytes)}
              res (streamlet/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc] 65536 poisoned-cache)
              unc (streamlet/truncate-ancestors-to-wire-budget base-cmd [anc] 65536)]
          (is (zero? (:hits res)) (str "poisoned wire-bytes=" bad-bytes " must not hit"))
          (is (= 1 (:misses res)))
          (is (= real-bytes (get-in res [:cache b-hash :wire-bytes])))
          (is (= unc (:ancestors res))))))))
