(ns bitecho.streamlet.core-test
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.principal :as principal]
            [bitecho.streamlet.core :as core]
            [clojure.set :as set]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest test-streamlet-records
  (testing "Block record can be instantiated with 4-arity (signature nil)"
    (let [block (core/->Block 1 "parent-hash-xyz" {:some "payload"} "proposer-xyz")]
      (is (and (= 1 (:epoch block))
               (= "parent-hash-xyz" (:parent-hash block))
               (= {:some "payload"} (:payload block))
               (= "proposer-xyz" (:proposer block))))
      (is (nil? (:signature block)))))

  (testing "Block record can be instantiated with 5-arity"
    (let [block (core/->Block 1 "parent-hash-xyz" {:some "payload"} "proposer-xyz" "sig-xyz")]
      (is (and (= 1 (:epoch block))
               (= "parent-hash-xyz" (:parent-hash block))
               (= {:some "payload"} (:payload block))
               (= "proposer-xyz" (:proposer block))))
      (is (= "sig-xyz" (:signature block)))))

  (testing "Vote record can be instantiated"
    (let [vote (core/->Vote "block-hash-abc" 2 "signature-123")]
      (is (and (= "block-hash-abc" (:block-hash vote))
               (= 2 (:epoch vote))
               (= "signature-123" (:voter-signature vote)))))))

(deftest test-propose-block
  (testing "propose-block uses correct state defaults and leaves signature nil without private key"
    (let [state {:node-pubkey "pub1" :mempool ["tx1"] :head-hash "hash0"}
          block (core/propose-block state 5)]
      (is (and (= 5 (:epoch block))
               (= "hash0" (:parent-hash block))
               (= ["tx1"] (:payload block))
               (= "pub1" (:proposer block))))
      (is (nil? (:signature block)))))

  (testing "propose-block falls back to genesis and empty mempool"
    (let [state {:node-pubkey "pub2"}
          block (core/propose-block state 6)]
      (is (and (= 6 (:epoch block))
               (= "genesis" (:parent-hash block))
               (= [] (:payload block))
               (= "pub2" (:proposer block))))
      (is (nil? (:signature block)))))

  (testing "propose-block signs block when private key is present in state"
    (let [keypair (crypto/generate-keypair)
          pub-hex (core/bytes->hex (:public keypair))
          state {:node-pubkey pub-hex
                 :keypair keypair
                 :mempool ["tx1"]
                 :head-hash "hash0"}
          block (core/propose-block state 5)]
      (is (string? (:signature block)))
      (is (true? (core/verify-block-signature block (:public keypair))))
      (let [tampered (assoc block :payload ["tampered"])]
        (is (false? (core/verify-block-signature tampered (:public keypair))))))))

(deftest test-cast-vote
  (testing "cast-vote prevents duplicate voting per epoch"
    (let [state {:voted-epochs #{7}}
          block (core/->Block 7 "genesis" [] "proposer1")
          vote (core/cast-vote state block)]
      (is (nil? vote))))

  (testing "cast-vote generates valid signed vote"
    (let [keypair (crypto/generate-keypair)
          state {:voted-epochs #{} :keypair keypair}
          block (core/->Block 8 "genesis" [] "proposer2")
          vote (core/cast-vote state block)]
      (is (and (some? vote)
               (= 8 (:epoch vote))
               (string? (:block-hash vote))
               (string? (:voter-signature vote))))
      ;; Verify signature
      (is (true? (crypto/verify
                  (:public keypair)
                  (fressian/utf8->bytes (:block-hash vote))
                  (basalt/hex->bytes (:voter-signature vote))))))))

(deftest test-longest-notarized-parent-vote
  (let [keypair (crypto/generate-keypair)
        ;; Create a chain: b1 -> b2 -> b3
        b1 (core/->Block 1 "genesis" [] "p1")
        h1 (core/hash-block b1)
        b2 (core/->Block 2 h1 [] "p2")
        h2 (core/hash-block b2)
        b3 (core/->Block 3 h2 [] "p3")
        h3 (core/hash-block b3)
        ;; And an alternative shorter branch: b1-alt
        b1-alt (core/->Block 1 "genesis" ["alt"] "p-alt")
        h1-alt (core/hash-block b1-alt)
        blocks {h1 b1, h2 b2, h3 b3, h1-alt b1-alt}]

    (testing "when no blocks are notarized, extending 'genesis' succeeds"
      (let [state {:voted-epochs #{} :keypair keypair :blocks {} :notarized-blocks #{}}
            block (core/->Block 1 "genesis" [] "p")
            vote (core/cast-vote state block)]
        (is (and (some? vote)
                 (= 1 (:epoch vote))
                 (true? (core/longest-notarized-parent? state "genesis"))))))

    (testing "when no blocks are notarized, extending a non-genesis block fails"
      (let [state {:voted-epochs #{} :keypair keypair :blocks {} :notarized-blocks #{}}
            block (core/->Block 1 "non-genesis-hash" [] "p")
            vote (core/cast-vote state block)]
        (is (nil? vote))
        (is (false? (core/longest-notarized-parent? state "non-genesis-hash")))))

    (testing "when b1 and b2 are notarized, extending genesis fails (shorter than longest notarized)"
      (let [state {:voted-epochs #{} :keypair keypair :blocks blocks :notarized-blocks #{h1 h2}}
            block (core/->Block 3 "genesis" [] "p")
            vote (core/cast-vote state block)]
        (is (nil? vote))
        (is (false? (core/longest-notarized-parent? state "genesis")))))

    (testing "when b1 and b2 are notarized, extending shorter branch h1 fails"
      (let [state {:voted-epochs #{} :keypair keypair :blocks blocks :notarized-blocks #{h1 h2}}
            block (core/->Block 3 h1 [] "p")
            vote (core/cast-vote state block)]
        (is (nil? vote))
        (is (false? (core/longest-notarized-parent? state h1)))))

    (testing "when b1 and b2 are notarized, extending longest notarized head h2 succeeds"
      (let [state {:voted-epochs #{} :keypair keypair :blocks blocks :notarized-blocks #{h1 h2}}
            block (core/->Block 3 h2 [] "p")
            vote (core/cast-vote state block)]
        (is (and (some? vote)
                 (= 3 (:epoch vote))
                 (true? (core/longest-notarized-parent? state h2))))))

    (testing "when there are two notarized chains of equal length (fork), extending either head succeeds"
      (let [state {:voted-epochs #{} :keypair keypair :blocks blocks :notarized-blocks #{h1 h1-alt}}
            block-a (core/->Block 2 h1 [] "p")
            block-b (core/->Block 2 h1-alt [] "p")
            vote-a (core/cast-vote state block-a)
            vote-b (core/cast-vote state block-b)]
        (is (and (true? (core/longest-notarized-parent? state h1))
                 (true? (core/longest-notarized-parent? state h1-alt))
                 (some? vote-a)))
        (is (some? vote-b))))))

(deftest test-quorum-threshold
  (testing "quorum-threshold calculates 2n/3 properly"
    (is (and (= 1 (core/quorum-threshold 1))
             (= 2 (core/quorum-threshold 2))
             (= 2 (core/quorum-threshold 3))
             (= 3 (core/quorum-threshold 4))
             (= 4 (core/quorum-threshold 5))
             (= 4 (core/quorum-threshold 6))))
    (is (= 7 (core/quorum-threshold 10)))))

(deftest test-accumulate-vote
  (let [keypair1 (crypto/generate-keypair)
        pub1 (:public keypair1)
        priv1 (:private keypair1)

        keypair2 (crypto/generate-keypair)
        pub2 (:public keypair2)
        priv2 (:private keypair2)

        block-hash "test-block-hash"

        ;; valid vote from pub1
        sig1 (crypto/sign priv1 (fressian/utf8->bytes block-hash))
        vote1 (core/->Vote block-hash 1 (core/bytes->hex sig1))

        ;; valid vote from pub2
        sig2 (crypto/sign priv2 (fressian/utf8->bytes block-hash))
        vote2 (core/->Vote block-hash 1 (core/bytes->hex sig2))

        ;; invalid vote (wrong signature)
        invalid-sig (crypto/sign priv2 (fressian/utf8->bytes "wrong-hash"))
        invalid-vote (core/->Vote block-hash 1 (core/bytes->hex invalid-sig))]

    (testing "accumulate-vote rejects invalid signatures"
      (let [state {:block-votes {} :notarized-blocks #{}}
            new-state (core/accumulate-vote state invalid-vote pub1 3)]
        (is (= state new-state))))

    (testing "accumulate-vote accepts valid signature but no notarization below threshold"
      (let [state {:block-votes {} :notarized-blocks #{}}
            new-state (core/accumulate-vote state vote1 pub1 3)]
        (is (= #{(core/bytes->hex pub1)} (get-in new-state [:block-votes block-hash])))
        (is (= #{} (:notarized-blocks new-state)))))

    (testing "accumulate-vote notarizes block when threshold is reached"
      (let [state {:block-votes {block-hash #{(core/bytes->hex pub1)}}
                   :notarized-blocks #{}}
            ;; threshold for n=3 is 2
            new-state (core/accumulate-vote state vote2 pub2 3)]
        (is (= #{(core/bytes->hex pub1) (core/bytes->hex pub2)} (get-in new-state [:block-votes block-hash])))
        (is (= #{block-hash} (:notarized-blocks new-state)))))))

(defn- build-test-chain
  "Builds a chain of blocks from a list of epochs."
  [epochs]
  (reduce (fn [acc epoch]
            (let [parent-hash (if (empty? acc) "genesis" (:hash (last acc)))
                  block (core/->Block epoch parent-hash [] "proposer")
                  b-hash (core/hash-block block)]
              (conj acc (assoc block :hash b-hash))))
          []
          epochs))

(deftest test-finalize-prefix-unit
  (testing "finalize-prefix finalizes nothing if no consecutive epochs"
    (let [chain (build-test-chain [1 3 5])
          blocks-map (into {} (map (fn [b] [(:hash b) (dissoc b :hash)]) chain))
          notarized (set (keys blocks-map))
          state {:blocks blocks-map
                 :notarized-blocks notarized
                 :finalized-blocks #{}}
          new-state (core/finalize-prefix state)]
      (is (= #{} (:finalized-blocks new-state)))))

  (testing "finalize-prefix finalizes middle block and ancestors on 3 consecutive epochs"
    (let [chain (build-test-chain [1 2 4 5 6 8])
          blocks-map (into {} (map (fn [b] [(:hash b) (dissoc b :hash)]) chain))
          notarized (set (keys blocks-map))
          state {:blocks blocks-map
                 :notarized-blocks notarized
                 :finalized-blocks #{}}
          new-state (core/finalize-prefix state)
          b1 (:hash (nth chain 0))
          b2 (:hash (nth chain 1))
          b4 (:hash (nth chain 2))
          b5 (:hash (nth chain 3))]
      ;; chain of 4, 5, 6 means 5 and its ancestors (4, 2, 1) should be finalized
      (is (and (contains? (:finalized-blocks new-state) b1)
               (contains? (:finalized-blocks new-state) b2)
               (contains? (:finalized-blocks new-state) b4)
               (contains? (:finalized-blocks new-state) b5)))
      (is (not (contains? (:finalized-blocks new-state) (:hash (nth chain 4))))))))

(defspec ^{:doc "Property: any chain with a 3-consecutive epoch sequence finalizes up to the middle block."}
  prop-finalize-prefix 100
  (prop/for-all [epochs (gen/not-empty (gen/vector (gen/choose 1 100)))]
                (let [sorted-epochs (vec (distinct (sort epochs)))
                      chain (build-test-chain sorted-epochs)
                      blocks-map (into {} (map (fn [b] [(:hash b) (dissoc b :hash)]) chain))
                      notarized (set (keys blocks-map))
                      state {:blocks blocks-map
                             :notarized-blocks notarized
                             :finalized-blocks #{}}
                      new-state (core/finalize-prefix state)
                      finalized (:finalized-blocks new-state)

                      triplets (partition 3 1 chain)
                      consecutive-triplets (filter (fn [[b1 b2 b3]]
                                                     (and (= (:epoch b2) (inc (:epoch b1)))
                                                          (= (:epoch b3) (inc (:epoch b2)))))
                                                   triplets)
                      expected-finalized (set (mapcat (fn [[_ b2 _]]
                                                        (map :hash (take-while #(not= (:hash %) (:hash b2)) chain)))
                                                      consecutive-triplets))
                      expected-finalized (into expected-finalized (map (comp :hash second) consecutive-triplets))]
                  (= finalized expected-finalized))))

(defspec ^{:doc "Property: cast-vote only votes on blocks extending a longest notarized chain head."}
  prop-longest-notarized-chain-vote 100
  (prop/for-all [chain-len (gen/choose 1 10)]
                (let [keypair (crypto/generate-keypair)
                      epochs (range 1 (inc chain-len))
                      main-chain (build-test-chain epochs)
                      main-blocks (into {} (map (fn [b] [(:hash b) (dissoc b :hash)]) main-chain))
                      main-head-hash (:hash (last main-chain))
                      state {:voted-epochs #{}
                             :keypair keypair
                             :blocks main-blocks
                             :notarized-blocks (set (keys main-blocks))}

          ;; 1. Block extending longest notarized head should be voted on
                      valid-block (core/->Block (+ chain-len 1) main-head-hash [] "proposer")
                      valid-vote (core/cast-vote state valid-block)

          ;; 2. Block extending 'genesis' when chain-len >= 1 should be REJECTED (vote is nil)
                      stale-genesis-block (core/->Block (+ chain-len 2) "genesis" [] "proposer")
                      stale-genesis-vote (core/cast-vote state stale-genesis-block)

          ;; 3. Block extending a shorter ancestor (if chain-len > 1) should be REJECTED
                      shorter-ancestor-ok?
                      (if (> chain-len 1)
                        (let [shorter-hash (:hash (first main-chain))
                              shorter-block (core/->Block (+ chain-len 3) shorter-hash [] "proposer")]
                          (nil? (core/cast-vote state shorter-block)))
                        true)]
                  (and (some? valid-vote)
                       (= (+ chain-len 1) (:epoch valid-vote))
                       (nil? stale-genesis-vote)
                       shorter-ancestor-ok?))))

(defn- test-bytes->hex [ba]
  (fressian/bytes->hex ba))

(defn- setup-test-nodes [n]
  (let [pairs (repeatedly n crypto/generate-keypair)
        sorted-pairs (vec (sort-by (fn [kp] (test-bytes->hex (:public kp))) pairs))
        peer-hexes (mapv #(test-bytes->hex (:public %)) sorted-pairs)
        peers-map (into {} (map (fn [kp] [(test-bytes->hex (:public kp)) (:public kp)]) sorted-pairs))]
    {:pairs sorted-pairs
     :peer-hexes peer-hexes
     :peers-map peers-map}))

(deftest test-handle-streamlet-event-tick-proposer
  (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
        proposer-idx (mod 1 3)
        proposer-kp (nth pairs proposer-idx)
        proposer-hex (nth peer-hexes proposer-idx)
        state {:epoch 0
               :node-pubkey proposer-hex
               :keypair proposer-kp
               :peers-map peers-map
               :total-nodes 3
               :blocks {}
               :notarized-blocks #{}
               :head-hash "genesis"}
        event {:type :tick}
        result (core/handle-streamlet-event state event)
        new-state (:state result)
        commands (:commands result)]
    (testing "proposer node increments epoch and updates head-hash"
      (is (= 1 (:epoch new-state)))
      (is (= "genesis" (:head-hash new-state))))
    (testing "proposer creates block and adds to :blocks"
      (let [block-hashes (keys (:blocks new-state))]
        (is (= 1 (count block-hashes)))
        (let [b (first (vals (:blocks new-state)))]
          (is (and (= 1 (:epoch b))
                   (= "genesis" (:parent-hash b))
                   (= proposer-hex (:proposer b)))))))
    (testing "proposer votes for own block and accumulates its vote"
      (is (contains? (:voted-epochs new-state) 1))
      (let [b-hash (first (keys (:blocks new-state)))]
        (is (contains? (get-in new-state [:block-votes b-hash]) proposer-hex))))
    (testing "proposer emits send-propose and send-vote commands"
      (is (= 2 (count commands)))
      (let [cmd-types (set (map :type commands))]
        (is (contains? cmd-types :send-propose))
        (is (contains? cmd-types :send-vote))
        (let [vote-cmd (first (filter #(= (:type %) :send-vote) commands))
              vote (:vote vote-cmd)]
          (is (= 1 (:epoch vote)))
          (is (true? (crypto/verify (:public proposer-kp)
                                    (fressian/utf8->bytes (:block-hash vote))
                                    (basalt/hex->bytes (:voter-signature vote))))))))))

(deftest test-handle-streamlet-event-tick-non-proposer
  (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
        proposer-idx (mod 1 3)
        non-proposer-idx (if (zero? proposer-idx) 1 0)
        kp (nth pairs non-proposer-idx)
        hex-pk (nth peer-hexes non-proposer-idx)
        state {:epoch 0
               :node-pubkey hex-pk
               :keypair kp
               :peers-map peers-map
               :total-nodes 3
               :blocks {}
               :notarized-blocks #{}
               :head-hash "genesis"}
        event {:type :tick}
        result (core/handle-streamlet-event state event)
        new-state (:state result)
        commands (:commands result)]
    (testing "non-proposer increments epoch but proposes nothing"
      (is (and (= 1 (:epoch new-state))
               (empty? (:blocks new-state))
               (empty? (:voted-epochs new-state))))
      (is (empty? commands)))))

(deftest test-handle-streamlet-event-receive-propose
  (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
        kp0 (first pairs)
        kp1 (second pairs)
        hex0 (first peer-hexes)
        hex1 (second peer-hexes)
        state {:epoch 1
               :node-pubkey hex0
               :keypair kp0
               :peers-map peers-map
               :total-nodes 3
               :blocks {}
               :notarized-blocks #{}
               :head-hash "genesis"}
        raw-block (core/->Block 1 "genesis" ["tx1"] hex1)
        block (core/sign-block raw-block (:private kp1))
        b-hash (core/hash-block block)]

    (testing "valid proposal with known parent triggers vote"
      (let [event {:type :receive-propose :block block :sender hex1}
            result (core/handle-streamlet-event state event)
            new-state (:state result)
            commands (:commands result)]
        (is (and (contains? (:blocks new-state) b-hash)
                 (contains? (:voted-epochs new-state) 1)
                 (contains? (get-in new-state [:block-votes b-hash]) hex0)
                 (= 1 (count commands))))
        (let [cmd (first commands)]
          (is (and (= :send-vote (:type cmd))
                   (= b-hash (:block-hash (:vote cmd)))
                   (true? (crypto/verify (:public kp0)
                                         (fressian/utf8->bytes b-hash)
                                         (basalt/hex->bytes (:voter-signature (:vote cmd))))))))))

    (testing "proposal with unknown parent buffers into future-blocks"
      (let [raw-orphan (core/->Block 1 "unknown-parent-hash" ["tx2"] hex1)
            orphan-block (core/sign-block raw-orphan (:private kp1))
            event {:type :receive-propose :block orphan-block :sender hex1}
            result (core/handle-streamlet-event state event)
            new-state (:state result)
            commands (:commands result)]
        (is (and (empty? commands)
                 (= 1 (count (:future-blocks new-state)))
                 (= orphan-block (:block (first (:future-blocks new-state))))))))

    (testing "duplicate proposal for already voted epoch does not vote again"
      (let [already-voted-state (assoc state :voted-epochs #{1})
            event {:type :receive-propose :block block :sender hex1}
            result (core/handle-streamlet-event already-voted-state event)
            commands (:commands result)]
        (is (empty? commands))))

    (testing "unsigned proposal is rejected fail-closed"
      (let [event {:type :receive-propose :block raw-block :sender hex1}
            result (core/handle-streamlet-event state event)]
        (is (= state (:state result)))
        (is (empty? (:commands result)))))

    (testing "proposal with corrupted signature is rejected fail-closed"
      (let [corrupted (assoc block :signature (core/bytes->hex #?(:clj (byte-array 64) :cljs (js/Uint8Array. 64))))
            event {:type :receive-propose :block corrupted :sender hex1}
            result (core/handle-streamlet-event state event)]
        (is (= state (:state result)))
        (is (empty? (:commands result)))))

    (testing "proposal from wrong leader for epoch is rejected fail-closed"
      (let [wrong-raw (core/->Block 1 "genesis" ["tx1"] hex0)
            wrong-block (core/sign-block wrong-raw (:private kp0))
            event {:type :receive-propose :block wrong-block :sender hex0}
            result (core/handle-streamlet-event state event)]
        (is (= state (:state result)))
        (is (empty? (:commands result)))))

    (testing "proposal with mismatched sender is rejected fail-closed"
      (let [event {:type :receive-propose :block block :sender hex0}
            result (core/handle-streamlet-event state event)]
        (is (= state (:state result)))
        (is (empty? (:commands result)))))

    (testing "proposal from Sybil peer outside peers-map is rejected fail-closed"
      (let [sybil-kp (crypto/generate-keypair)
            sybil-hex (core/bytes->hex (:public sybil-kp))
            sybil-raw (core/->Block 1 "genesis" ["tx1"] sybil-hex)
            sybil-block (core/sign-block sybil-raw (:private sybil-kp))
            event {:type :receive-propose :block sybil-block :sender sybil-hex}
            result (core/handle-streamlet-event state event)]
        (is (= state (:state result)))
        (is (empty? (:commands result)))))))

(deftest test-handle-streamlet-event-receive-vote
  (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
        kp0 (nth pairs 0)
        hex0 (nth peer-hexes 0)
        kp1 (nth pairs 1)
        hex1 (nth peer-hexes 1)
        kp2 (nth pairs 2)
        hex2 (nth peer-hexes 2)
        block (core/->Block 1 "genesis" [] hex0)
        b-hash (core/hash-block block)
        state {:epoch 1
               :node-pubkey hex0
               :keypair kp0
               :peers-map peers-map
               :total-nodes 3
               :blocks {b-hash block}
               :block-votes {b-hash #{hex0}}
               :notarized-blocks #{}
               :voted-epochs #{1}}]

    (testing "receiving valid vote accumulates and notarizes at quorum (2 of 3)"
      (let [sig1 (core/bytes->hex (crypto/sign (:private kp1) (fressian/utf8->bytes b-hash)))
            vote1 (core/->Vote b-hash 1 sig1)
            event {:type :receive-vote :vote vote1 :sender hex1}
            result (core/handle-streamlet-event state event)
            new-state (:state result)]
        (is (contains? (get-in new-state [:block-votes b-hash]) hex1))
        (is (contains? (:notarized-blocks new-state) b-hash))))

    (testing "receiving vote for unknown block buffers into future-votes"
      (let [unknown-hash "some-unseen-block-hash"
            sig2 (core/bytes->hex (crypto/sign (:private kp2) (fressian/utf8->bytes unknown-hash)))
            vote2 (core/->Vote unknown-hash 1 sig2)
            event {:type :receive-vote :vote vote2 :sender hex2}
            result (core/handle-streamlet-event state event)
            new-state (:state result)]
        (is (= 1 (count (get-in new-state [:future-votes unknown-hash]))))
        (is (empty? (:commands result)))))

    (testing "receiving Sybil vote for known block is rejected fail-closed without modifying state"
      (let [sybil-kp (crypto/generate-keypair)
            sybil-hex (core/bytes->hex (:public sybil-kp))
            sybil-sig (core/bytes->hex (crypto/sign (:private sybil-kp) (fressian/utf8->bytes b-hash)))
            sybil-vote (core/->Vote b-hash 1 sybil-sig)
            event {:type :receive-vote
                   :vote sybil-vote
                   :sender sybil-hex
                   :sender-pubkey-bytes (:public sybil-kp)}
            result (core/handle-streamlet-event state event)]
        (is (= state (:state result)))
        (is (empty? (:commands result)))))

    (testing "receiving Sybil vote for unknown block is rejected fail-closed without buffering"
      (let [sybil-kp (crypto/generate-keypair)
            sybil-hex (core/bytes->hex (:public sybil-kp))
            unknown-hash "unknown-hash-xyz"
            sybil-sig (core/bytes->hex (crypto/sign (:private sybil-kp) (fressian/utf8->bytes unknown-hash)))
            sybil-vote (core/->Vote unknown-hash 1 sybil-sig)
            event {:type :receive-vote :vote sybil-vote :sender sybil-hex}
            result (core/handle-streamlet-event state event)]
        (is (and (= state (:state result))
                 (nil? (get-in (:state result) [:future-votes unknown-hash]))
                 (empty? (:commands result))))))

    (testing "receiving malformed vote (missing voter-signature or block-hash) is rejected fail-closed"
      (let [malformed-vote {:epoch 1}
            event {:type :receive-vote :vote malformed-vote :sender hex1}
            result (core/handle-streamlet-event state event)]
        (is (= state (:state result)))
        (is (empty? (:commands result)))))))

(deftest test-handle-streamlet-event-unknown-type
  (let [state {:epoch 0 :blocks {}}
        event {:type :unknown-foo}
        result (core/handle-streamlet-event state event)]
    (is (= state (:state result)))
    (is (= [] (:commands result)))))

(defspec ^{:doc "Property: Streamlet reducer achieves consensus and notarization across honest nodes without double-voting."}
  prop-streamlet-reducer-lifecycle 50
  (prop/for-all [node-count (gen/choose 3 6)]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes node-count)
                      init-nodes (into {} (map-indexed
                                           (fn [idx hex-pk]
                                             [hex-pk {:epoch 0
                                                      :node-pubkey hex-pk
                                                      :keypair (nth pairs idx)
                                                      :peers-map peers-map
                                                      :total-nodes node-count
                                                      :blocks {}
                                                      :block-votes {}
                                                      :notarized-blocks #{}
                                                      :voted-epochs #{}
                                                      :head-hash "genesis"}])
                                           peer-hexes))
                      proposer-idx (mod 1 node-count)
                      proposer-hex (nth peer-hexes proposer-idx)

                      proposer-res (core/handle-streamlet-event (get init-nodes proposer-hex) {:type :tick})
                      proposer-state (:state proposer-res)
                      proposer-cmds (:commands proposer-res)
                      prop-cmd (first (filter #(= (:type %) :send-propose) proposer-cmds))
                      proposed-block (:block prop-cmd)
                      b-hash (core/hash-block proposed-block)
                      proposer-vote-cmd (first (filter #(= (:type %) :send-vote) proposer-cmds))
                      proposer-vote (:vote proposer-vote-cmd)

                      ;; 2. Deliver proposal to all other nodes and collect their emitted votes
                      proposals-and-votes
                      (mapv (fn [[pk st]]
                              (if (= pk proposer-hex)
                                {:pk pk :state proposer-state :vote proposer-vote}
                                (let [res (core/handle-streamlet-event st {:type :receive-propose :block proposed-block :sender proposer-hex})
                                      vote-cmd (first (filter #(= (:type %) :send-vote) (:commands res)))]
                                  {:pk pk :state (:state res) :vote (:vote vote-cmd)})))
                            init-nodes)

                      nodes-after-propose
                      (into {} (map (fn [item] [(:pk item) (:state item)]) proposals-and-votes))

                      all-votes
                      (vec (keep :vote proposals-and-votes))

                      ;; 3. Deliver enough votes to reach quorum to every node
                      quorum (core/quorum-threshold node-count)
                      quorum-votes (take quorum all-votes)
                      final-nodes
                      (into {}
                            (map (fn [[pk st]]
                                   (let [final-st (reduce (fn [s v]
                                                            (let [sender-pk (first (filter (fn [hex]
                                                                                             (crypto/verify (get peers-map hex)
                                                                                                            (fressian/utf8->bytes b-hash)
                                                                                                            (basalt/hex->bytes (:voter-signature v))))
                                                                                           peer-hexes))]
                                                              (:state (core/handle-streamlet-event s {:type :receive-vote :vote v :sender sender-pk}))))
                                                          st quorum-votes)]
                                     [pk final-st]))
                                 nodes-after-propose))

                      ;; 4. Invariant check:
                      ;; - Every node notarized the proposed block
                      ;; - Every node voted in epoch 1 exactly once
                      ;; - A duplicate proposal for epoch 1 yields NO votes
                      all-notarized? (every? (fn [[_ st]] (contains? (:notarized-blocks st) b-hash)) final-nodes)
                      single-vote? (every? (fn [[_ st]] (= #{1} (:voted-epochs st))) final-nodes)
                      no-double-vote? (every? (fn [[_ st]]
                                                (let [proposer-kp (nth pairs proposer-idx)
                                                      dup-raw (core/->Block 1 "genesis" ["rogue"] proposer-hex)
                                                      dup-block (core/sign-block dup-raw (:private proposer-kp))
                                                      dup-res (core/handle-streamlet-event st {:type :receive-propose :block dup-block :sender proposer-hex})]
                                                  (empty? (:commands dup-res))))
                                              final-nodes)]
                  (and (some? prop-cmd)
                       (some? proposer-vote)
                       (= 1 (:epoch proposed-block))
                       all-notarized?
                       single-vote?
                       no-double-vote?))))

(defspec ^{:doc "Property: Streamlet only accepts block proposals from the designated round-robin leader with valid Ed25519 signature."}
  prop-block-proposal-authentication 50
  (prop/for-all [node-count (gen/choose 3 6)
                 epoch (gen/choose 1 50)]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes node-count)
                      leader-idx (mod epoch node-count)
                      leader-hex (nth peer-hexes leader-idx)
                      leader-kp (nth pairs leader-idx)
                      non-leader-idx (mod (inc leader-idx) node-count)
                      non-leader-hex (nth peer-hexes non-leader-idx)
                      non-leader-kp (nth pairs non-leader-idx)
                      sybil-kp (crypto/generate-keypair)
                      sybil-hex (core/bytes->hex (:public sybil-kp))
                      state {:epoch epoch
                             :node-pubkey (first peer-hexes)
                             :keypair (first pairs)
                             :peers-map peers-map
                             :total-nodes node-count
                             :blocks {}
                             :notarized-blocks #{}
                             :head-hash "genesis"}
                      valid-raw (core/->Block epoch "genesis" ["tx"] leader-hex)
                      valid-block (core/sign-block valid-raw (:private leader-kp))
                      valid-res (core/handle-streamlet-event state {:type :receive-propose :block valid-block :sender leader-hex})
                      unsigned-res (core/handle-streamlet-event state {:type :receive-propose :block valid-raw :sender leader-hex})
                      tampered-block (assoc valid-block :payload ["tampered"])
                      tampered-res (core/handle-streamlet-event state {:type :receive-propose :block tampered-block :sender leader-hex})
                      wrong-leader-raw (core/->Block epoch "genesis" ["tx"] non-leader-hex)
                      wrong-leader-block (core/sign-block wrong-leader-raw (:private non-leader-kp))
                      wrong-leader-res (core/handle-streamlet-event state {:type :receive-propose :block wrong-leader-block :sender non-leader-hex})
                      mismatched-res (core/handle-streamlet-event state {:type :receive-propose :block valid-block :sender non-leader-hex})
                      sybil-raw (core/->Block epoch "genesis" ["tx"] sybil-hex)
                      sybil-block (core/sign-block sybil-raw (:private sybil-kp))
                      sybil-res (core/handle-streamlet-event state {:type :receive-propose :block sybil-block :sender sybil-hex})]
                  (and (contains? (:blocks (:state valid-res)) (core/hash-block valid-block))
                       (= state (:state unsigned-res))
                       (= state (:state tampered-res))
                       (= state (:state wrong-leader-res))
                       (= state (:state mismatched-res))
                       (= state (:state sybil-res))))))

(defspec ^{:doc "Property: Streamlet reducer rejects votes from Sybil senders (absent from peers-map) for both known and unknown blocks fail-closed."}
  prop-vote-sybil-sender-rejection 50
  (prop/for-all [node-count (gen/choose 3 6)
                 epoch (gen/choose 1 50)
                 unknown-block? gen/boolean]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes node-count)
                      honest-idx 1
                      honest-hex (nth peer-hexes honest-idx)
                      honest-kp (nth pairs honest-idx)
                      sybil-kp (crypto/generate-keypair)
                      sybil-hex (core/bytes->hex (:public sybil-kp))
                      block (core/->Block epoch "genesis" [] (first peer-hexes))
                      b-hash (if unknown-block? "unseen-block-hash" (core/hash-block block))
                      base-state {:epoch epoch
                                  :node-pubkey (first peer-hexes)
                                  :keypair (first pairs)
                                  :peers-map peers-map
                                  :total-nodes node-count
                                  :blocks (if unknown-block? {} {b-hash block})
                                  :block-votes (if unknown-block? {} {b-hash #{(first peer-hexes)}})
                                  :notarized-blocks #{}
                                  :voted-epochs #{epoch}}
                      honest-sig (core/bytes->hex (crypto/sign (:private honest-kp) (fressian/utf8->bytes b-hash)))
                      honest-vote (core/->Vote b-hash epoch honest-sig)
                      honest-res (core/handle-streamlet-event base-state {:type :receive-vote :vote honest-vote :sender honest-hex})
                      sybil-sig (core/bytes->hex (crypto/sign (:private sybil-kp) (fressian/utf8->bytes b-hash)))
                      sybil-vote (core/->Vote b-hash epoch sybil-sig)
                      sybil-res (core/handle-streamlet-event base-state {:type :receive-vote :vote sybil-vote :sender sybil-hex})]
                  (and (not= base-state (:state honest-res))
                       (= base-state (:state sybil-res))
                       (empty? (:commands sybil-res))))))

(deftest adversarial-cycle-guard-test
  (let [kp (crypto/generate-keypair)
        self-loop-blocks {"block-self" (core/->Block 1 "block-self" [] "p1")}
        cycle-2-blocks {"block-a" (core/->Block 1 "block-b" [] "p1")
                        "block-b" (core/->Block 2 "block-a" [] "p2")}
        multi-cycle-blocks {"block-1" (core/->Block 1 "block-3" [] "p1")
                            "block-2" (core/->Block 2 "block-1" [] "p2")
                            "block-3" (core/->Block 3 "block-2" [] "p3")
                            "block-leaf" (core/->Block 4 "block-3" [] "p4")}]
    (testing "chain-length detects cycles and returns -1"
      (is (and (= -1 (core/chain-length self-loop-blocks "block-self"))
               (= -1 (core/chain-length cycle-2-blocks "block-a"))
               (= -1 (core/chain-length cycle-2-blocks "block-b"))))
      (is (= -1 (core/chain-length multi-cycle-blocks "block-leaf"))))

    (testing "get-ancestors terminates safely on cyclic chains"
      (is (and (= [] (core/get-ancestors self-loop-blocks "block-self"))
               (= ["block-b"] (core/get-ancestors cycle-2-blocks "block-a"))
               (= ["block-3" "block-2" "block-1"] (core/get-ancestors multi-cycle-blocks "block-leaf")))))

    (testing "longest-notarized-parent? rejects cyclic parents"
      (let [state-self {:notarized-blocks #{"block-self"}
                        :blocks self-loop-blocks}
            state-2cycle {:notarized-blocks #{"block-a" "block-b"}
                          :blocks cycle-2-blocks}]
        (is (and (false? (core/longest-notarized-parent? state-self "block-self"))
                 (false? (core/longest-notarized-parent? state-2cycle "block-a"))
                 (false? (core/longest-notarized-parent? state-2cycle "block-b"))))))

    (testing "cast-vote refuses to vote for blocks with cyclic parents"
      (let [state {:voted-epochs #{}
                   :keypair kp
                   :notarized-blocks #{"block-a"}
                   :blocks cycle-2-blocks}
            block-voting-cyclic (core/->Block 3 "block-a" [] "proposer")]
        (is (nil? (core/cast-vote state block-voting-cyclic)))))

    (testing "update-head-hash falls back to genesis when all notarized blocks are cyclic"
      (let [state {:notarized-blocks #{"block-self"}
                   :blocks self-loop-blocks
                   :head-hash "old-head"}
            updated (#'core/update-head-hash state)]
        (is (= "genesis" (:head-hash updated)))))

    (testing "finalize-prefix terminates safely without hanging on cyclic block graph"
      (let [state {:notarized-blocks #{"block-a" "block-b"}
                   :blocks cycle-2-blocks
                   :finalized-blocks []}
            finalized (core/finalize-prefix state)]
        (is (= state finalized))))))

(defspec ^{:doc "Property: Traversal functions strictly terminate and reject arbitrary adversarial cycle topologies"}
  prop-adversarial-cycle-guard-termination 50
  (prop/for-all [cycle-len (gen/choose 1 10)
                 extra-hops (gen/choose 0 5)]
                (let [kp (crypto/generate-keypair)
                      cycle-hashes (mapv #(str "cycle-" %) (range cycle-len))
                      cycle-map (into {}
                                      (map-indexed
                                       (fn [i h]
                                         [h (core/->Block (inc i)
                                                          (nth cycle-hashes (mod (inc i) cycle-len))
                                                          []
                                                          "proposer")])
                                       cycle-hashes))
                      leaf-hashes (mapv #(str "leaf-" %) (range extra-hops))
                      leaf-map (into {}
                                     (map-indexed
                                      (fn [i h]
                                        (let [parent (if (zero? i)
                                                       (first cycle-hashes)
                                                       (nth leaf-hashes (dec i)))]
                                          [h (core/->Block (+ 100 i) parent [] "proposer")]))
                                      leaf-hashes))
                      all-blocks (merge cycle-map leaf-map)
                      target-hash (if (seq leaf-hashes) (last leaf-hashes) (first cycle-hashes))
                      state {:voted-epochs #{}
                             :keypair kp
                             :notarized-blocks (set (keys all-blocks))
                             :blocks all-blocks
                             :head-hash "genesis"}
                      prop-block (core/->Block 200 target-hash [] "proposer")]
                  (and (= -1 (core/chain-length all-blocks target-hash))
                       (vector? (core/get-ancestors all-blocks target-hash))
                       (<= (count (core/get-ancestors all-blocks target-hash)) (+ cycle-len extra-hops))
                       (false? (core/longest-notarized-parent? state target-hash))
                       (nil? (core/cast-vote state prop-block))
                       (= "genesis" (:head-hash (#'core/update-head-hash state)))
                       (map? (core/finalize-prefix state))))))

(def gen-malformed-vote
  "Generates malformed vote payloads to test exception-safety and fail-closed validation."
  (gen/one-of
   [(gen/elements [nil "not-a-map" 12345 :vote-kw ["vec" "vote"]])
    (gen/let [b-hash (gen/elements [123 :bad-hash ["vec"] nil {} true])
              sig (gen/elements ["112233" "aabbcc" 123 :sig nil])]
      {:block-hash b-hash :epoch 1 :voter-signature sig})
    (gen/let [b-hash (gen/elements ["known-block-hash" "unknown-block-hash"])
              sig (gen/elements [123 :sig-kw ["not" "hex"] #?(:clj (byte-array [1 2 3]) :cljs (js/Uint8Array. #js [1 2 3])) "abc" "zzzzzzzz" "xyz123" "1" "" nil])]
      {:block-hash b-hash :epoch 1 :voter-signature sig})]))

(defspec ^{:doc "Property: Streamlet reducer drops all malformed vote events fail-closed without throwing or altering state"}
  prop-malformed-vote-resilience 50
  (prop/for-all [node-count (gen/choose 3 6)
                 epoch (gen/choose 1 50)
                 unknown-block? gen/boolean
                 malformed-vote gen-malformed-vote]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes node-count)
                      sender-hex (nth peer-hexes 1)
                      block (core/->Block epoch "genesis" [] (first peer-hexes))
                      known-hash (core/hash-block block)
                      vote (if (and (map? malformed-vote) (contains? malformed-vote :block-hash))
                             (if unknown-block?
                               (assoc malformed-vote :block-hash (if (string? (:block-hash malformed-vote))
                                                                   "unknown-block-hash"
                                                                   (:block-hash malformed-vote)))
                               (assoc malformed-vote :block-hash (if (string? (:block-hash malformed-vote))
                                                                   known-hash
                                                                   (:block-hash malformed-vote))))
                             malformed-vote)
                      base-state {:epoch epoch
                                  :node-pubkey (first peer-hexes)
                                  :keypair (first pairs)
                                  :peers-map peers-map
                                  :total-nodes node-count
                                  :blocks {known-hash block}
                                  :block-votes {known-hash #{(first peer-hexes)}}
                                  :notarized-blocks #{}
                                  :voted-epochs #{epoch}}
                      event {:type :receive-vote :vote vote :sender sender-hex}
                      res (try (core/handle-streamlet-event base-state event)
                               (catch #?(:clj Throwable :cljs :default) e {:error e}))]
                  (and (not (contains? res :error))
                       (= base-state (:state res))
                       (= [] (:commands res))))))

(deftest test-malformed-vote-resilience-unit
  (testing "accumulate-vote and handle-streamlet-event are exception-safe against malformed votes"
    (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
          voter-pk (:public (second pairs))
          voter-hex (second peer-hexes)
          block (core/->Block 1 "genesis" [] (first peer-hexes))
          b-hash (core/hash-block block)
          state {:epoch 1
                 :node-pubkey (first peer-hexes)
                 :keypair (first pairs)
                 :peers-map peers-map
                 :total-nodes 3
                 :blocks {b-hash block}
                 :block-votes {b-hash #{(first peer-hexes)}}
                 :notarized-blocks #{}
                 :voted-epochs #{1}}
          bad-votes [{:block-hash 123 :voter-signature "abcd"}
                     {:block-hash b-hash :voter-signature 123}
                     {:block-hash b-hash :voter-signature "abc"}
                     {:block-hash b-hash :voter-signature "zzzzzzzz"}
                     {:block-hash nil :voter-signature "abcd"}
                     {:block-hash b-hash :voter-signature nil}
                     "not-a-map"
                     nil]]
      (doseq [bv bad-votes]
        (testing (str "malformed vote: " (pr-str bv))
          ;; accumulate-vote should safely return state unchanged without throwing
          (is (= state (core/accumulate-vote state bv voter-pk 3)))
          ;; handle-streamlet-event should safely drop vote and return state unchanged
          (let [res (core/handle-streamlet-event state {:type :receive-vote :vote bv :sender voter-hex})]
            (is (= state (:state res)))
            (is (= [] (:commands res)))))))))

(defn- step-consensus-round
  "Executes one full consensus round for epoch e across nodes-map:
   proposer ticks, broadcasts proposal w/ ancestors, peers vote, votes are delivered to all nodes."
  [nodes-map peer-hexes e]
  (let [node-count (count peer-hexes)
        proposer-idx (mod e node-count)
        proposer-hex (nth peer-hexes proposer-idx)
        proposer-st (get nodes-map proposer-hex)
        proposer-res (core/handle-streamlet-event proposer-st {:type :tick})
        prop-cmd (first (filter #(= (:type %) :send-propose) (:commands proposer-res)))
        prop-vote-cmd (first (filter #(= (:type %) :send-vote) (:commands proposer-res)))
        proposed-block (:block prop-cmd)
        ancestors (:ancestors prop-cmd)
        proposer-vote (when prop-vote-cmd (:vote prop-vote-cmd))
        proposer-st-after (:state proposer-res)

        ;; Deliver proposal to peers
        nodes-and-votes
        (mapv (fn [hex]
                (if (= hex proposer-hex)
                  {:hex hex :state proposer-st-after :vote proposer-vote}
                  (let [st (get nodes-map hex)
                        res (core/handle-streamlet-event st {:type :receive-propose
                                                             :block proposed-block
                                                             :ancestors ancestors
                                                             :sender proposer-hex})
                        vote-cmd (first (filter #(= (:type %) :send-vote) (:commands res)))]
                    {:hex hex :state (:state res) :vote (when vote-cmd (:vote vote-cmd))})))
              peer-hexes)

        nodes-after-proposal (into {} (map (fn [item] [(:hex item) (:state item)]) nodes-and-votes))
        all-votes (vec (keep :vote nodes-and-votes))

        ;; Deliver all votes to all nodes
        final-nodes
        (into {}
              (map (fn [[hex st]]
                     (let [final-st (reduce (fn [s v]
                                              (let [voter-hex (first (filter (fn [h]
                                                                               (let [pk (get-in s [:peers-map h])]
                                                                                 (and pk
                                                                                      (crypto/verify pk
                                                                                                     (fressian/utf8->bytes (:block-hash v))
                                                                                                     (basalt/hex->bytes (:voter-signature v))))))
                                                                             peer-hexes))]
                                                (:state (core/handle-streamlet-event s {:type :receive-vote :vote v :sender voter-hex}))))
                                            st
                                            all-votes)]
                       [hex final-st]))
                   nodes-after-proposal))]
    final-nodes))

(deftest test-longest-notarized-parent-epoch-monotonicity
  (let [b1 (core/->Block 5 "genesis" [] "p1")
        h1 (core/hash-block b1)
        b2 (core/->Block 6 h1 [] "p2")
        h2 (core/hash-block b2)
        state {:blocks {h1 b1, h2 b2}
               :notarized-blocks #{h1 h2}}]
    (testing "child epoch > parent epoch is allowed"
      (is (true? (core/longest-notarized-parent? state h2 7))))
    (testing "child epoch <= parent epoch is rejected"
      (is (and (false? (core/longest-notarized-parent? state h2 6))
               (false? (core/longest-notarized-parent? state h2 5))
               (false? (core/longest-notarized-parent? state h2 4)))))
    (testing "genesis parent allows any positive child epoch"
      (is (true? (core/longest-notarized-parent? {:notarized-blocks #{}} "genesis" 1))))))

(defn- make-quorum-votes-for-block
  "Generates a quorum of signed votes for b-hash at epoch using keypairs from pairs."
  [b-hash epoch pairs peer-hexes]
  (let [threshold (core/quorum-threshold (count peer-hexes))
        voters (take threshold (map vector pairs peer-hexes))
        votes (into {}
                    (map (fn [[kp hex]]
                           (let [sig-bytes (crypto/sign (:private kp) (fressian/utf8->bytes b-hash))
                                 vote (core/->Vote b-hash epoch (core/bytes->hex sig-bytes))]
                             [hex vote]))
                         voters))]
    {:voter-set (set (keys votes))
     :vote-proofs votes}))

(deftest test-staggered-epoch-catchup-and-finalization
  (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
        [hex1 hex2 hex3] peer-hexes
        [kp1 kp2 kp3] pairs
        blocks-seq (reduce (fn [acc e]
                             (let [parent-hash (if (empty? acc) "genesis" (:hash (last acc)))
                                   leader-idx (mod e 3)
                                   leader-hex (nth peer-hexes leader-idx)
                                   leader-kp (nth pairs leader-idx)
                                   raw-b (core/->Block e parent-hash [] leader-hex)
                                   b (core/sign-block raw-b (:private leader-kp))
                                   h (core/hash-block b)]
                               (conj acc (assoc b :hash h))))
                           []
                           (range 1 6))
        all-blocks (into {} (map (fn [b] [(:hash b) (dissoc b :hash)]) blocks-seq))
        all-block-votes (into {}
                              (map (fn [b]
                                     [(:hash b)
                                      (:voter-set (make-quorum-votes-for-block (:hash b) (:epoch b) pairs peer-hexes))])
                                   blocks-seq))
        all-block-proofs (into {}
                               (map (fn [b]
                                      [(:hash b)
                                       (:vote-proofs (make-quorum-votes-for-block (:hash b) (:epoch b) pairs peer-hexes))])
                                    blocks-seq))
        h1-h5 (mapv :hash blocks-seq)
        h5 (nth h1-h5 4)
        h2 (nth h1-h5 1)
        n1 {:epoch 5
            :node-pubkey hex1
            :keypair kp1
            :peers-map peers-map
            :total-nodes 3
            :blocks all-blocks
            :block-votes all-block-votes
            :block-vote-proofs all-block-proofs
            :notarized-blocks (set h1-h5)
            :head-hash h5}
        n2 {:epoch 2
            :node-pubkey hex2
            :keypair kp2
            :peers-map peers-map
            :total-nodes 3
            :blocks (select-keys all-blocks (take 2 h1-h5))
            :block-votes (select-keys all-block-votes (take 2 h1-h5))
            :block-vote-proofs (select-keys all-block-proofs (take 2 h1-h5))
            :notarized-blocks (set (take 2 h1-h5))
            :head-hash h2}
        n3 {:epoch 0
            :node-pubkey hex3
            :keypair kp3
            :peers-map peers-map
            :total-nodes 3
            :blocks {}
            :notarized-blocks #{}
            :head-hash "genesis"}
        nodes {hex1 n1, hex2 n2, hex3 n3}
        nodes-6 (step-consensus-round nodes peer-hexes 6)
        nodes-7 (step-consensus-round nodes-6 peer-hexes 7)
        nodes-8 (step-consensus-round nodes-7 peer-hexes 8)]

    (testing "all nodes catch up to epoch 8"
      (is (and (= 8 (:epoch (get nodes-8 hex1)))
               (= 8 (:epoch (get nodes-8 hex2)))
               (= 8 (:epoch (get nodes-8 hex3))))))

    (testing "node3 ingested missing ancestors 1..5"
      (doseq [h (take 5 h1-h5)]
        (is (contains? (:blocks (get nodes-8 hex3)) h))
        (is (contains? (:notarized-blocks (get nodes-8 hex3)) h))))

    (testing "all nodes have non-empty finalized-blocks"
      (is (and (seq (:finalized-blocks (get nodes-8 hex1)))
               (seq (:finalized-blocks (get nodes-8 hex2)))
               (seq (:finalized-blocks (get nodes-8 hex3)))))
      (is (= (:finalized-blocks (get nodes-8 hex1))
             (:finalized-blocks (get nodes-8 hex2))
             (:finalized-blocks (get nodes-8 hex3)))))))

(defspec ^{:doc "Property: 3 nodes starting with random staggered initial epochs converge to identical epoch and non-empty finalized-blocks after 4 consecutive leader rounds."}
  prop-staggered-epoch-convergence 50
  (prop/for-all [e1 (gen/choose 0 10)
                 e2 (gen/choose 0 10)
                 e3 (gen/choose 0 10)]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
                      sorted-epochs (vec (sort > [e1 e2 e3]))
                      top-epoch (nth sorted-epochs 0)
                      mid-epoch (nth sorted-epochs 1)
                      low-epoch (nth sorted-epochs 2)
                      start-round (inc top-epoch)
                      leader-idx (mod start-round 3)
                      other-idxs (vec (remove #{leader-idx} [0 1 2]))
                      node-epochs {leader-idx top-epoch
                                   (nth other-idxs 0) mid-epoch
                                   (nth other-idxs 1) low-epoch}
                      blocks-seq (if (pos? top-epoch)
                                   (reduce (fn [acc e]
                                             (let [parent-hash (if (empty? acc) "genesis" (:hash (last acc)))
                                                   l-idx (mod e 3)
                                                   l-hex (nth peer-hexes l-idx)
                                                   l-kp (nth pairs l-idx)
                                                   raw-b (core/->Block e parent-hash [] l-hex)
                                                   b (core/sign-block raw-b (:private l-kp))
                                                   h (core/hash-block b)]
                                               (conj acc (assoc b :hash h))))
                                           []
                                           (range 1 (inc top-epoch)))
                                   [])
                      all-blocks (into {} (map (fn [b] [(:hash b) (dissoc b :hash)]) blocks-seq))
                      all-hashes (mapv :hash blocks-seq)
                      all-block-votes (into {}
                                            (map (fn [b]
                                                   [(:hash b)
                                                    (:voter-set (make-quorum-votes-for-block (:hash b) (:epoch b) pairs peer-hexes))])
                                                 blocks-seq))
                      all-block-proofs (into {}
                                             (map (fn [b]
                                                    [(:hash b)
                                                     (:vote-proofs (make-quorum-votes-for-block (:hash b) (:epoch b) pairs peer-hexes))])
                                                  blocks-seq))
                      make-node (fn [idx]
                                  (let [hex (nth peer-hexes idx)
                                        kp (nth pairs idx)
                                        ep (get node-epochs idx)
                                        node-hashes (take ep all-hashes)
                                        head (or (last node-hashes) "genesis")]
                                    {:epoch ep
                                     :node-pubkey hex
                                     :keypair kp
                                     :peers-map peers-map
                                     :total-nodes 3
                                     :blocks (select-keys all-blocks node-hashes)
                                     :block-votes (select-keys all-block-votes node-hashes)
                                     :block-vote-proofs (select-keys all-block-proofs node-hashes)
                                     :notarized-blocks (set node-hashes)
                                     :head-hash head}))
                      initial-nodes (into {} (map (fn [idx] [(nth peer-hexes idx) (make-node idx)]) [0 1 2]))
                      final-nodes (reduce (fn [nds r]
                                            (step-consensus-round nds peer-hexes r))
                                          initial-nodes
                                          (range start-round (+ start-round 4)))
                      end-epoch (+ top-epoch 4)
                      st1 (get final-nodes (nth peer-hexes 0))
                      st2 (get final-nodes (nth peer-hexes 1))
                      st3 (get final-nodes (nth peer-hexes 2))]
                  (and (= end-epoch (:epoch st1) (:epoch st2) (:epoch st3))
                       (seq (:finalized-blocks st1))
                       (seq (:finalized-blocks st2))
                       (seq (:finalized-blocks st3))
                       (seq (set/intersection (:finalized-blocks st1) (:finalized-blocks st2) (:finalized-blocks st3)))))))

(defspec ^{:doc "Property: Streamlet reducer drops proposals exceeding max-epoch-catchup-delta fail-closed"}
  prop-rejects-excessive-epoch-proposal 50
  (prop/for-all [curr-epoch (gen/choose 0 50)
                 delta-excess (gen/choose 65 500)]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
                      future-epoch (+ curr-epoch delta-excess)
                      leader-idx (mod future-epoch 3)
                      leader-hex (nth peer-hexes leader-idx)
                      leader-kp (nth pairs leader-idx)
                      raw-b (core/->Block future-epoch "genesis" [] leader-hex)
                      b (core/sign-block raw-b (:private leader-kp))
                      state {:epoch curr-epoch
                             :node-pubkey (first peer-hexes)
                             :keypair (first pairs)
                             :peers-map peers-map
                             :total-nodes 3
                             :blocks {}
                             :head-hash "genesis"}
                      event {:type :receive-propose :block b :sender leader-hex}
                      res (core/handle-streamlet-event state event)]
                  (and (= curr-epoch (:epoch (:state res)))
                       (empty? (:blocks (:state res)))
                       (some #(= :proposal-exceeds-catchup-delta (:reason %)) (:commands res))))))

(defspec ^{:doc "Property: Streamlet reducer drops votes exceeding max-epoch-catchup-delta fail-closed"}
  prop-rejects-excessive-epoch-vote 50
  (prop/for-all [curr-epoch (gen/choose 0 50)
                 delta-excess (gen/choose 65 500)]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
                      future-epoch (+ curr-epoch delta-excess)
                      voter-idx 1
                      voter-hex (nth peer-hexes voter-idx)
                      voter-kp (nth pairs voter-idx)
                      b-hash "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                      sig-bytes (crypto/sign (:private voter-kp) (fressian/utf8->bytes b-hash))
                      vote (core/->Vote b-hash future-epoch (core/bytes->hex sig-bytes))
                      state {:epoch curr-epoch
                             :node-pubkey (first peer-hexes)
                             :keypair (first pairs)
                             :peers-map peers-map
                             :total-nodes 3
                             :blocks {}
                             :head-hash "genesis"}
                      event {:type :receive-vote :vote vote :sender voter-hex}
                      res (core/handle-streamlet-event state event)]
                  (and (= curr-epoch (:epoch (:state res)))
                       (empty? (:future-votes (:state res)))
                       (some #(= :vote-exceeds-catchup-delta (:reason %)) (:commands res))))))

(deftest test-accumulate-vote-proofs
  (testing "accumulate-vote records both voter-hex in :block-votes and vote record in :block-vote-proofs"
    (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
          b (core/->Block 1 "genesis" [] (first peer-hexes))
          b-hash (core/hash-block b)
          voter-kp (second pairs)
          voter-hex (second peer-hexes)
          sig (crypto/sign (:private voter-kp) (fressian/utf8->bytes b-hash))
          vote (core/->Vote b-hash 1 (core/bytes->hex sig))
          init-state {:epoch 1
                      :node-pubkey (first peer-hexes)
                      :peers-map peers-map
                      :blocks {b-hash b}}
          next-state (core/accumulate-vote init-state vote (:public voter-kp) 3)]
      (is (= #{voter-hex} (get-in next-state [:block-votes b-hash])))
      (is (= vote (get-in next-state [:block-vote-proofs b-hash voter-hex]))))))

(deftest test-extract-notarized-ancestors-bundling
  (testing "extract-notarized-ancestors bundles block and quorum vote proofs"
    (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
          b1 (core/sign-block (core/->Block 1 "genesis" [] (nth peer-hexes 1)) (:private (nth pairs 1)))
          h1 (core/hash-block b1)
          q-votes (make-quorum-votes-for-block h1 1 pairs peer-hexes)
          state {:epoch 2
                 :node-pubkey (first peer-hexes)
                 :peers-map peers-map
                 :total-nodes 3
                 :blocks {h1 b1}
                 :block-votes {h1 (:voter-set q-votes)}
                 :block-vote-proofs {h1 (:vote-proofs q-votes)}
                 :notarized-blocks #{h1}}
          ancestors (core/extract-notarized-ancestors state h1 5)]
      (is (and (= 1 (count ancestors))
               (= b1 (:block (first ancestors)))
               (= (:vote-proofs q-votes) (:votes (first ancestors))))))))

(deftest test-ancestor-quorum-verification
  (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
        [hex1 hex2 hex3] peer-hexes
        [kp1 kp2 kp3] pairs
        b1 (core/sign-block (core/->Block 1 "genesis" [] hex2) (:private kp2))
        h1 (core/hash-block b1)
        q-votes1 (make-quorum-votes-for-block h1 1 pairs peer-hexes)
        valid-entry1 {:block b1 :votes (:vote-proofs q-votes1)}
        b2 (core/sign-block (core/->Block 2 h1 [] hex3) (:private kp3))
        state {:epoch 0
               :node-pubkey hex1
               :keypair kp1
               :peers-map peers-map
               :total-nodes 3
               :blocks {}
               :head-hash "genesis"}]

    (testing "bare ancestor block without votes is rejected fail-closed"
      (let [res (core/handle-streamlet-event state {:type :receive-propose
                                                    :block b2
                                                    :ancestors [b1]
                                                    :sender hex3})]
        (is (not (contains? (:blocks (:state res)) h1)))
        (is (not (contains? (:notarized-blocks (:state res)) h1)))))

    (testing "ancestor with fewer than quorum votes (< threshold) is rejected fail-closed"
      (let [sub-threshold-votes (select-keys (:vote-proofs q-votes1) [hex1])
            res (core/handle-streamlet-event state {:type :receive-propose
                                                    :block b2
                                                    :ancestors [{:block b1 :votes sub-threshold-votes}]
                                                    :sender hex3})]
        (is (not (contains? (:blocks (:state res)) h1)))
        (is (not (contains? (:notarized-blocks (:state res)) h1)))))

    (testing "ancestor with quorum count but corrupted signature is rejected fail-closed"
      (let [bad-vote (core/->Vote h1 1 "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
            tampered-votes (assoc (:vote-proofs q-votes1) hex1 bad-vote)
            res (core/handle-streamlet-event state {:type :receive-propose
                                                    :block b2
                                                    :ancestors [{:block b1 :votes tampered-votes}]
                                                    :sender hex3})]
        (is (not (contains? (:blocks (:state res)) h1)))
        (is (not (contains? (:notarized-blocks (:state res)) h1)))))

    (testing "ancestor with quorum count but Sybil voter outside peers-map is rejected fail-closed"
      (let [sybil-kp (crypto/generate-keypair)
            sybil-hex (core/bytes->hex (:public sybil-kp))
            sybil-sig (crypto/sign (:private sybil-kp) (fressian/utf8->bytes h1))
            sybil-vote (core/->Vote h1 1 (core/bytes->hex sybil-sig))
            sybil-votes {hex1 (get (:vote-proofs q-votes1) hex1)
                         sybil-hex sybil-vote}
            res (core/handle-streamlet-event state {:type :receive-propose
                                                    :block b2
                                                    :ancestors [{:block b1 :votes sybil-votes}]
                                                    :sender hex3})]
        (is (not (contains? (:blocks (:state res)) h1)))
        (is (not (contains? (:notarized-blocks (:state res)) h1)))))

    (testing "ancestor with epoch jump > 64 is rejected fail-closed"
      (let [b-far (core/sign-block (core/->Block 65 "genesis" [] (nth peer-hexes (mod 65 3)))
                                   (:private (nth pairs (mod 65 3))))
            h-far (core/hash-block b-far)
            q-far (make-quorum-votes-for-block h-far 65 pairs peer-hexes)
            b-next (core/sign-block (core/->Block 66 h-far [] (nth peer-hexes (mod 66 3)))
                                    (:private (nth pairs (mod 66 3))))
            res (core/handle-streamlet-event state {:type :receive-propose
                                                    :block b-next
                                                    :ancestors [{:block b-far :votes (:vote-proofs q-far)}]
                                                    :sender (nth peer-hexes (mod 66 3))})]
        (is (not (contains? (:blocks (:state res)) h-far)))
        (is (not (contains? (:notarized-blocks (:state res)) h-far)))))

    (testing "valid bundled ancestor with quorum vote proofs is accepted and ingested"
      (let [res (core/handle-streamlet-event state {:type :receive-propose
                                                    :block b2
                                                    :ancestors [valid-entry1]
                                                    :sender hex3})]
        (is (and (contains? (:blocks (:state res)) h1)
                 (contains? (:notarized-blocks (:state res)) h1)
                 (= (:voter-set q-votes1) (get-in (:state res) [:block-votes h1]))
                 (= (:vote-proofs q-votes1) (get-in (:state res) [:block-vote-proofs h1]))))
        (is (<= 1 (:epoch (:state res))))))))

(defspec ^{:doc "Property: (chain-length blocks h depths) matches uncached chain-length on rooted trees and handles cycles safely"}
  prop-chain-length-cached-parity 50
  (prop/for-all [chain-len (gen/choose 1 20)
                 partial-cache? gen/boolean]
                (let [block-hashes (mapv #(str "blk-" %) (range 1 (inc chain-len)))
                      blocks (into {}
                                   (map-indexed
                                    (fn [idx h]
                                      [h (core/->Block (inc idx)
                                                       (if (zero? idx) "genesis" (nth block-hashes (dec idx)))
                                                       []
                                                       "validator-stub")])
                                    block-hashes))
                      depths (if partial-cache?
                               (into {} (map-indexed (fn [i h] [h (inc i)]) (take (quot chain-len 2) block-hashes)))
                               (into {} (map-indexed (fn [i h] [h (inc i)]) block-hashes)))
                      target-hash (last block-hashes)
                      uncached-len (core/chain-length blocks target-hash)
                      cached-len (core/chain-length blocks target-hash depths)
                      genesis-len (core/chain-length blocks "genesis" depths)
                      cyclic-blocks (assoc-in blocks [(first block-hashes) :parent-hash] target-hash)
                      cyclic-len (core/chain-length cyclic-blocks target-hash (apply dissoc depths block-hashes))]
                  (and (= uncached-len chain-len)
                       (= cached-len uncached-len)
                       (= 0 genesis-len)
                       (= -1 (core/chain-length cyclic-blocks target-hash nil))
                       (= -1 cyclic-len)))))

(deftest test-record-block-depth-unit
  (testing "record-block-depth records depths for blocks rooted to genesis"
    (let [b1 (core/->Block 1 "genesis" [] "p1")
          h1 (core/hash-block b1)
          b2 (core/->Block 2 h1 [] "p2")
          h2 (core/hash-block b2)
          state {:blocks {h1 b1 h2 b2} :block-depths {}}
          s1 (core/record-block-depth state h1)
          s2 (core/record-block-depth s1 h2)]
      (is (= 1 (get-in s1 [:block-depths h1])))
      (is (= 2 (get-in s2 [:block-depths h2])))))

  (testing "record-block-depth does NOT cache positive depths for unrooted orphan blocks"
    (let [orphan (core/->Block 5 "unknown-parent" [] "p1")
          h (core/hash-block orphan)
          state {:blocks {h orphan} :block-depths {}}
          s (core/record-block-depth state h)]
      (is (nil? (get-in s [:block-depths h])))))

  (testing "record-block-depth does NOT cache positive depths for cyclic blocks"
    (let [b1 (core/->Block 1 "h2" [] "p1")
          h1 "h1"
          b2 (core/->Block 2 h1 [] "p2")
          h2 "h2"
          state {:blocks {h1 b1 h2 b2} :block-depths {}}
          s (core/record-block-depth state h1)]
      (is (nil? (get-in s [:block-depths h1]))))))

(defspec ^{:doc "Property: prune-streamlet-state bounds history beyond retention cutoff while preserving head-hash, latest-finalized-block-hash, and cumulative counts"}
  prop-prune-streamlet-state-invariants 50
  (prop/for-all [total-blocks (gen/choose 10 30)
                 retention (gen/choose 3 8)]
                (let [hashes (mapv #(str "h-" %) (range 1 (inc total-blocks)))
                      blocks (into {}
                                   (map-indexed
                                    (fn [i h]
                                      [h (core/->Block (inc i)
                                                       (if (zero? i) "genesis" (nth hashes (dec i)))
                                                       []
                                                       "v1")])
                                    hashes))
                      current-epoch total-blocks
                      cutoff (- current-epoch retention)
                      head-hash (last hashes)
                      preserved-old-finalized (first hashes)
                      notarized-set (set hashes)
                      finalized-set #{preserved-old-finalized (nth hashes (quot total-blocks 2))}
                      voted-set (set (range 1 (inc total-blocks)))
                      state {:epoch current-epoch
                             :config {:streamlet-retention-epochs retention}
                             :blocks blocks
                             :notarized-blocks notarized-set
                             :finalized-blocks finalized-set
                             :block-votes (into {} (map (fn [h] [h #{"v1"}]) hashes))
                             :block-vote-proofs (into {} (map (fn [h] [h {"v1" {:vote "sig"}}]) hashes))
                             :voted-epochs voted-set
                             :head-hash head-hash
                             :latest-finalized-block-hash preserved-old-finalized}
                      pruned (core/prune-streamlet-state state)
                      pruned-blocks (:blocks pruned)
                      pruned-epochs (:voted-epochs pruned)]
                  (and
                   (contains? pruned-blocks head-hash)
                   (contains? pruned-blocks preserved-old-finalized)
                   (every? (fn [[h b]]
                             (or (>= (long (:epoch b)) cutoff)
                                 (= h head-hash)
                                 (= h preserved-old-finalized)))
                           pruned-blocks)
                   (every? #(>= (long %) cutoff) pruned-epochs)
                   (= total-blocks (+ (long (or (:pruned-notarized-count pruned) 0))
                                      (long (count (:notarized-blocks pruned)))))
                   (= (count finalized-set) (+ (long (or (:pruned-finalized-count pruned) 0))
                                               (long (count (:finalized-blocks pruned)))))))))

(deftest test-incremental-finalize-prefix
  (testing "Incremental finalize-prefix updates :latest-finalized-block-hash and terminates walk early"
    (let [b1 (core/->Block 1 "genesis" [] "v1")
          h1 (core/hash-block b1)
          b2 (core/->Block 2 h1 [] "v2")
          h2 (core/hash-block b2)
          b3 (core/->Block 3 h2 [] "v3")
          h3 (core/hash-block b3)
          b4 (core/->Block 4 h3 [] "v1")
          h4 (core/hash-block b4)
          b5 (core/->Block 5 h4 [] "v2")
          h5 (core/hash-block b5)
          state1 {:blocks {h1 b1 h2 b2 h3 b3}
                  :notarized-blocks #{h1 h2 h3}
                  :finalized-blocks #{}}
          state1-finalized (core/finalize-prefix state1)]
      (is (= #{h1 h2} (:finalized-blocks state1-finalized)))
      (is (= h2 (:latest-finalized-block-hash state1-finalized)))

      (let [state2 (-> state1-finalized
                       (assoc-in [:blocks h4] b4)
                       (assoc-in [:blocks h5] b5)
                       (update :notarized-blocks conj h4 h5))
            state2-finalized (core/finalize-prefix state2)]
        (is (and (contains? (:finalized-blocks state2-finalized) h3)
                 (contains? (:finalized-blocks state2-finalized) h4)
                 (= h4 (:latest-finalized-block-hash state2-finalized))))))))

(defspec ^{:doc "Property (H-3): When consensus state tracks :executed-finalized-blocks, prune-streamlet-state never prunes unexecuted ancestors of :head-hash or :latest-finalized-block-hash back to the executed root, even during and after a > 256-epoch stall."}
  prop-prune-streamlet-state-preserves-unexecuted-ancestor-chain 50
  (prop/for-all [stall-epochs (gen/choose 260 360)
                 sparse-count (gen/choose 2 6)]
                (let [b1 (core/->Block 1 "genesis" [{:receipt-id "r-1"}] "v1")
                      h1 (core/hash-block b1)
                      b2 (core/->Block 2 h1 [{:receipt-id "r-2"}] "v2")
                      h2 (core/hash-block b2)
                      b3 (core/->Block 3 h2 [{:receipt-id "r-3"}] "v3")
                      h3 (core/hash-block b3)
                      step (max 5 (quot stall-epochs (inc sparse-count)))
                      sparse-epochs (mapv #(+ 3 (* (inc %) step)) (range sparse-count))
                      [blocks-map sparse-hashes last-parent]
                      (reduce (fn [[bm hs parent] ep]
                                (let [b (core/->Block ep parent [{:receipt-id (str "r-" ep)}] "v1")
                                      h (core/hash-block b)]
                                  [(assoc bm h b) (conj hs h) h]))
                              [{h1 b1 h2 b2 h3 b3} [] h3]
                              sparse-epochs)
                      stall-end-epoch (+ 3 stall-epochs)
                      state-during-stall {:epoch stall-end-epoch
                                          :config {:streamlet-retention-epochs 256}
                                          :blocks blocks-map
                                          :notarized-blocks (into #{h1 h2 h3} sparse-hashes)
                                          :finalized-blocks #{h1 h2}
                                          :executed-finalized-blocks #{h1 h2}
                                          :last-executed-finalized-epoch 2
                                          :head-hash last-parent
                                          :latest-finalized-block-hash h2}
                      pruned-during (core/prune-streamlet-state state-during-stall)
                      ;; Every unexecuted block h3 + sparse-hashes + executed root h2 must survive during stall
                      all-survived-during? (every? #(contains? (:blocks pruned-during) %)
                                                   (into [h2 h3] sparse-hashes))
                      ;; Old executed block h1 (behind anchor h2 and < cutoff) IS pruned
                      old-exec-pruned? (not (contains? (:blocks pruned-during) h1))
                      ;; Now 3 consecutive blocks arrive after the stall to trigger finalization
                      ep-a (inc stall-end-epoch)
                      ep-b (+ 2 stall-end-epoch)
                      ep-c (+ 3 stall-end-epoch)
                      ba (core/->Block ep-a last-parent [{:receipt-id "r-a"}] "v1")
                      ha (core/hash-block ba)
                      bb (core/->Block ep-b ha [{:receipt-id "r-b"}] "v2")
                      hb (core/hash-block bb)
                      bc (core/->Block ep-c hb [{:receipt-id "r-c"}] "v3")
                      hc (core/hash-block bc)
                      state-recovered (-> pruned-during
                                          (assoc :epoch ep-c
                                                 :head-hash hc)
                                          (update :blocks assoc ha ba hb bb hc bc)
                                          (update :notarized-blocks conj ha hb hc)
                                          core/finalize-prefix)]
                  (and all-survived-during?
                       old-exec-pruned?
                       (= hb (:latest-finalized-block-hash state-recovered))
                       (every? #(contains? (:finalized-blocks state-recovered) %)
                               (into [h3 ha hb] sparse-hashes))))))

(defspec ^{:doc "Property (H-2): :send-propose encoded wire size never exceeds :max-propose-wire-bytes (default 32 KiB) on realistic random receipt payloads, truncates ancestors newest-first contiguously without gaps, and enables slightly-behind receivers to ingest and vote."}
  prop-propose-wire-budget-and-contiguous-ancestor-truncation 25
  (prop/for-all [chain-len (gen/choose 6 24)
                 receipts-per-block (gen/choose 2 6)
                 wire-budget (gen/elements [8192 16384 32768])]
                (let [{:keys [pairs peer-hexes peers-map]} (setup-test-nodes 3)
                      make-realistic-receipt
                      (fn [ep idx]
                        (let [rk (crypto/generate-keypair)
                              r-hex (core/bytes->hex (:public rk))
                              sig-hex (core/bytes->hex (:private rk))
                              payload-str (str "{:transfer {:sender \"" r-hex "\" :sig \"" sig-hex "\" :epoch " ep " :seq " idx "}}")]
                          {:receipt-id (str "transfer:" r-hex ":" ep ":" idx)
                           :type :transfer
                           :sender r-hex
                           :seq (inc idx)
                           :amount (* 100 (inc idx))
                           :payload-bytes (mapv long (fressian/utf8->bytes payload-str))}))
                      built (reduce (fn [{:keys [parent-hash blocks notarized-blocks block-votes block-vote-proofs hashes]} ep]
                                      (let [proposer-idx (mod ep 3)
                                            proposer-hex (nth peer-hexes proposer-idx)
                                            proposer-kp (nth pairs proposer-idx)
                                            rcpts (mapv #(make-realistic-receipt ep %) (range receipts-per-block))
                                            blk (core/sign-block (core/->Block ep parent-hash rcpts proposer-hex) (:private proposer-kp))
                                            bh (core/hash-block blk)
                                            qv (make-quorum-votes-for-block bh ep pairs peer-hexes)]
                                        {:parent-hash bh
                                         :blocks (assoc blocks bh blk)
                                         :notarized-blocks (conj notarized-blocks bh)
                                         :block-votes (assoc block-votes bh (:voter-set qv))
                                         :block-vote-proofs (assoc block-vote-proofs bh (:vote-proofs qv))
                                         :hashes (conj hashes bh)}))
                                    {:parent-hash "genesis"
                                     :blocks {}
                                     :notarized-blocks #{}
                                     :block-votes {}
                                     :block-vote-proofs {}
                                     :hashes []}
                                    (range 1 (inc chain-len)))
                      next-ep (inc chain-len)
                      leader-idx (mod next-ep 3)
                      leader-hex (nth peer-hexes leader-idx)
                      leader-kp (nth pairs leader-idx)
                      proposer-state (reduce core/record-block-depth
                                             {:epoch chain-len
                                              :node-pubkey leader-hex
                                              :keypair leader-kp
                                              :peers-map peers-map
                                              :total-nodes 3
                                              :config {:max-propose-wire-bytes wire-budget}
                                              :blocks (:blocks built)
                                              :notarized-blocks (:notarized-blocks built)
                                              :block-votes (:block-votes built)
                                              :block-vote-proofs (:block-vote-proofs built)
                                              :head-hash (:parent-hash built)
                                              :mempool (mapv #(make-realistic-receipt next-ep %) (range receipts-per-block))}
                                             (:hashes built))
                      tick-res (core/handle-streamlet-event proposer-state {:type :tick})
                      propose-cmd (first (filter #(= :send-propose (:type %)) (:commands tick-res)))
                      encoded-propose (fressian/encode-wire propose-cmd)
                      encoded-size (fressian/count-bytes encoded-propose)
                      ancestors (:ancestors propose-cmd)
                      anc-hashes (mapv #(core/hash-block (:block %)) ancestors)
                      ;; Contiguity check: first ancestor is (:parent-hash (:block propose-cmd)), each subsequent is parent of previous
                      expected-links (mapv (fn [idx]
                                             (if (zero? idx)
                                               (:parent-hash (:block propose-cmd))
                                               (:parent-hash (:block (nth ancestors (dec idx))))))
                                           (range (count ancestors)))]
                  (and (some? propose-cmd)
                       (<= encoded-size wire-budget)
                       (<= (count ancestors) 16)
                       (= anc-hashes expected-links)))))

;; Graduated from test/bitecho/wave7a_streamlet_cache_and_l1_polish_test.cljc (Wave 9B)

(defn- make-fake-ancestor
  [epoch payload-count sig-len pqc?]
  (let [block (core/->Block
               epoch
               (str "parent-" (dec epoch))
               (vec (for [i (range payload-count)]
                      {:id (str "tx-" epoch "-" i) :data "xxxxxxxxxxxxxxxx"}))
               "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        b-hash (core/hash-block block)
        sig-bytes (fressian/utf8->bytes (apply str (repeat sig-len "s")))
        votes {"voter-1" (cond-> {:epoch epoch
                                  :block-hash b-hash
                                  :voter "voter-1"
                                  :signature sig-bytes}
                           pqc? (assoc :principal-proof
                                       {:principal-id "echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
                                        :signer-alg :mldsa65
                                        :signer-pk (fressian/utf8->bytes "pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp")
                                        :sig (fressian/utf8->bytes "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")}))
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
                                :block (core/->Block 2000 "parent-1999" [] "pub")
                                :ancestors []}
                      uncached (core/truncate-ancestors-to-wire-budget base-cmd ancestors budget)
                      cold (core/truncate-ancestors-to-wire-budget-with-cache base-cmd ancestors budget {})
                      warm (core/truncate-ancestors-to-wire-budget-with-cache base-cmd ancestors budget (:cache cold))
                      ;; Mutate first ancestor's vote map (add an extra voter proof) while keeping identical block hash
                      mutated-first (assoc-in (first ancestors) [:votes "voter-3"]
                                              {:epoch 1000
                                               :block-hash (core/hash-block (:block (first ancestors)))
                                               :voter "voter-3"
                                               :signature (fressian/utf8->bytes (apply str (repeat (+ sig-len 40) "z")))})
                      mutated-ancs (assoc ancestors 0 mutated-first)
                      uncached-mut (core/truncate-ancestors-to-wire-budget base-cmd mutated-ancs budget)
                      cached-mut (core/truncate-ancestors-to-wire-budget-with-cache base-cmd mutated-ancs budget (:cache warm))]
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
    (let [old-blk (core/->Block 10 "genesis" [] "pub")
          old-hash (core/hash-block old-blk)
          fresh-blk (core/->Block 200 old-hash [] "pub")
          fresh-hash (core/hash-block fresh-blk)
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
          pruned (core/prune-streamlet-state st)
          cache (:ancestor-wire-size-cache pruned)]
      (is (and (not (contains? cache old-hash))
               (not (contains? cache "orphan-hash"))
               (contains? cache fresh-hash)))))

  (testing "core-mesh/strip-unserializable-state strips :ancestor-wire-size-cache for 0-byte snapshot impact"
    (let [st {:epoch 200
              :ancestor-wire-size-cache {"abc" {:fp [:a] :wire-bytes 1024}}}
          stripped (core-mesh/strip-unserializable-state st)]
      (is (not (contains? stripped :ancestor-wire-size-cache))))))

(deftest axiom-2909-l1-l2-streamlet-cache-hardening-test
  (testing "Axiom 2909 L1: forged :hash with different payload bytes or extra anc keys MUST NOT hit stale cache entry"
    (let [base-cmd {:type :send-propose
                    :targets ["peer-1"]
                    :block (core/->Block 2000 "parent-1999" [] "pub")
                    :ancestors []}
          forged-hash "deadbeef-forged-hash"
          b-small (assoc (core/->Block 1001 "p0" [{:id "tx-1" :data "a"}] "pub")
                         :hash forged-hash)
          b-big (assoc (core/->Block 1001 "p0" [{:id "tx-1" :data (apply str (repeat 2048 "Z"))}] "pub")
                       :hash forged-hash)
          anc-small {:block b-small :votes {"v1" {:epoch 1001 :voter "v1"}}}
          anc-big {:block b-big :votes {"v1" {:epoch 1001 :voter "v1"}}}
          anc-extra (assoc anc-small :extra-meta (apply str (repeat 2048 "E")))
          cold (core/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-small] 65536 {})
          ;; Same forged :hash + same payload count (1), much larger payload -> must miss & match uncached
          res-big (core/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-big] 65536 (:cache cold))
          unc-big (core/truncate-ancestors-to-wire-budget base-cmd [anc-big] 1000)
          res-big-tight (core/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-big] 1000 (:cache cold))
          ;; Extra top-level key on ancestor map -> must miss & match uncached
          res-extra (core/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-extra] 65536 (:cache cold))
          unc-extra-tight (core/truncate-ancestors-to-wire-budget base-cmd [anc-extra] 1000)
          res-extra-tight (core/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc-extra] 1000 (:cache cold))]
      (is (zero? (:hits res-big)) "payload mutation under forged :hash must invalidate cache")
      (is (= 1 (:misses res-big)))
      (is (= unc-big (:ancestors res-big-tight)))
      (is (zero? (:hits res-extra)) "extra ancestor map keys must invalidate cache")
      (is (= 1 (:misses res-extra)))
      (is (= unc-extra-tight (:ancestors res-extra-tight)))))

  (testing "Axiom 2909 L2: poisoned/corrupt cache entries (<= 0 or over-cap) are rejected and recomputed"
    (let [base-cmd {:type :send-propose
                    :targets ["peer-1"]
                    :block (core/->Block 2000 "parent-1999" [] "pub")
                    :ancestors []}
          anc (make-fake-ancestor 1005 1 32 false)
          b-hash (core/hash-block (:block anc))
          warm (core/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc] 65536 {})
          real-entry (get (:cache warm) b-hash)
          real-bytes (:wire-bytes real-entry)]
      (is (pos? real-bytes))
      (doseq [bad-bytes [0 -1 -99999 1000000000]]
        (let [poisoned-cache {b-hash (assoc real-entry :wire-bytes bad-bytes)}
              res (core/truncate-ancestors-to-wire-budget-with-cache base-cmd [anc] 65536 poisoned-cache)
              unc (core/truncate-ancestors-to-wire-budget base-cmd [anc] 65536)]
          (is (zero? (:hits res)) (str "poisoned wire-bytes=" bad-bytes " must not hit"))
          (is (and (= 1 (:misses res))
                   (= real-bytes (get-in res [:cache b-hash :wire-bytes]))
                   (= unc (:ancestors res)))))))))

;; Graduated from test/bitecho/wave9a_ancestor_ingest_shortcircuit_test.cljc (Wave 9B)

(defn- make-test-committee
  []
  (let [kps (mapv (fn [_]
                    (let [kp (crypto/generate-keypair)]
                      {:pub-hex (basalt/bytes->hex (:public kp))
                       :pub-bytes (:public kp)
                       :priv-bytes (:private kp)}))
                  (range 3))
        sorted-kps (vec (sort-by :pub-hex kps))]
    {:kps sorted-kps
     :peers-map (into {} (map (fn [{:keys [pub-hex pub-bytes]}] [pub-hex pub-bytes]) sorted-kps))
     :validators (mapv :pub-hex sorted-kps)}))

(def ^:private committee (make-test-committee))

(defn- make-signed-ancestor
  [epoch parent-hash payload]
  (let [{:keys [kps]} committee
        leader (nth kps (mod epoch (count kps)))
        raw-blk (core/->Block epoch parent-hash payload (:pub-hex leader))
        signed-blk (core/sign-block raw-blk (:priv-bytes leader))
        b-hash (core/hash-block signed-blk)
        votes-map (into {}
                        (map (fn [{:keys [pub-hex priv-bytes]}]
                               (let [sig (basalt/bytes->hex
                                          (crypto/sign priv-bytes (fressian/utf8->bytes b-hash)))]
                                 [pub-hex (core/->Vote b-hash epoch sig)]))
                             kps))]
    {:block signed-blk
     :hash b-hash
     :votes votes-map
     :entry {:block signed-blk :votes votes-map}}))

(defn- make-chain-ancestors
  [start-epoch count-anc payload-tag]
  (loop [i 0
         parent "genesis"
         acc []]
    (if (= i count-anc)
      acc
      (let [ep (+ start-epoch i)
            anc (make-signed-ancestor ep parent [{:tag payload-tag :i i}])]
        (recur (inc i) (:hash anc) (conj acc anc))))))

(defn- base-state
  [epoch]
  {:epoch epoch
   :peers-map (:peers-map committee)
   :validators (:validators committee)
   :blocks {}
   :notarized-blocks #{}
   :block-depths {}
   :block-votes {}
   :block-vote-proofs {}})

(defspec ^{:doc "Generative parity: repeat ingestion of already-notarized ancestors preserves :blocks, :notarized-blocks, :block-depths, :epoch, :epoch-started-at-ms, :block-votes, :block-vote-proofs (>= quorum threshold), and increments :ancestor-ingest-skipped-notarized."}
  prop-ingest-verified-ancestors-shortcircuit-parity 25
  (prop/for-all [start-ep (gen/choose 1 20)
                 n-anc (gen/choose 1 5)
                 extra-ep-delta (gen/choose 0 20)
                 now-ms (gen/choose 100000 9999999)
                 forge-hash? gen/boolean]
                (let [chain (make-chain-ancestors start-ep n-anc "gen")
                      entries (mapv (fn [a]
                                      (cond-> (:entry a)
                                        forge-hash? (assoc :hash "deadbeef-forged-caller-hash")))
                                    chain)
                      top-ep (+ start-ep (dec n-anc))
                      warm (core/ingest-verified-ancestors
                            (base-state (+ top-ep extra-ep-delta))
                            entries
                            now-ms)
                      skipped-before (get-in warm [:diagnostics :ancestor-ingest-skipped-notarized] 0)
                      again (core/ingest-verified-ancestors warm entries (+ now-ms 5000))
                      skipped-after (get-in again [:diagnostics :ancestor-ingest-skipped-notarized] 0)
                      extracted (core/extract-notarized-ancestors again (:hash (peek chain)) n-anc)
                      threshold (core/quorum-threshold (count (:validators committee)))]
                  (and (zero? skipped-before)
                       (= n-anc skipped-after)
                       (= (:blocks warm) (:blocks again))
                       (= (:notarized-blocks warm) (:notarized-blocks again))
                       (= (:block-depths warm) (:block-depths again))
                       (= (:epoch warm) (:epoch again))
                       (= (:epoch-started-at-ms warm) (:epoch-started-at-ms again))
                       (= (:block-votes warm) (:block-votes again))
                       (= (:block-vote-proofs warm) (:block-vote-proofs again))
                       (every? (fn [a]
                                 (>= (count (get-in again [:block-vote-proofs (:hash a)])) threshold))
                               chain)
                       (= n-anc (count extracted))))))

(deftest repeat-notarized-ingest-skips-signature-verification-test
  (let [chain (make-chain-ancestors 10 3 "skip")
        entries (mapv :entry chain)
        cold-state (base-state 12)]
    #?(:clj
       (let [verify-calls (atom 0)
             orig-verify core/verify-vote-signature]
         (with-redefs [core/verify-vote-signature
                       (fn [& args]
                         (swap! verify-calls inc)
                         (apply orig-verify args))]
           (testing "Cold ingest verifies vote signatures and records 0 short-circuit skips"
             (let [warm (core/ingest-verified-ancestors cold-state entries 1000)]
               (is (pos? @verify-calls))
               (is (zero? (get-in warm [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
               (testing "Repeat ingest hits short-circuit with 0 verify-vote-signature calls"
                 (reset! verify-calls 0)
                 (let [again (core/ingest-verified-ancestors warm entries 2000)]
                   (is (zero? @verify-calls))
                   (is (= 3 (get-in again [:diagnostics :ancestor-ingest-skipped-notarized])))))
               (testing "Short-circuit still advances :epoch and :epoch-started-at-ms when local epoch trails"
                 (reset! verify-calls 0)
                 (let [lagged (assoc warm :epoch 9 :epoch-started-at-ms 500)
                       advanced (core/ingest-verified-ancestors lagged entries 9999)]
                   (is (and (zero? @verify-calls)
                            (= 12 (:epoch advanced))
                            (= 9999 (:epoch-started-at-ms advanced))))
                   (is (= 3 (get-in advanced [:diagnostics :ancestor-ingest-skipped-notarized])))))))))
       :cljs
       (let [warm (core/ingest-verified-ancestors cold-state entries 1000)
             again (core/ingest-verified-ancestors warm entries 2000)
             lagged (assoc warm :epoch 9 :epoch-started-at-ms 500)
             advanced (core/ingest-verified-ancestors lagged entries 9999)]
         (is (and (zero? (get-in warm [:diagnostics :ancestor-ingest-skipped-notarized] 0))
                  (= 3 (get-in again [:diagnostics :ancestor-ingest-skipped-notarized]))
                  (= 12 (:epoch advanced))))
         (is (= 9999 (:epoch-started-at-ms advanced)))))))

(deftest intentional-divergence-preserves-quorum-proofs-test
  (testing "Axiom 2921 M1: hit path intentionally skips merging extra votes while preserving >= threshold quorum proofs for re-proposal"
    (let [anc (make-signed-ancestor 5 "genesis" [{:m1 true}])
          {:keys [block votes]} anc
          b-hash (:hash anc)
          v-keys (sort (keys votes))
          two-votes (select-keys votes (take 2 v-keys))
          third-voter (nth v-keys 2)
          extra-forged-votes (assoc two-votes third-voter
                                    (core/->Vote b-hash 5 "0000forged"))
          warm (core/ingest-verified-ancestors (base-state 5) [{:block block :votes two-votes}] 1000)
          threshold (core/quorum-threshold (count (:validators committee)))
          re-ingested (core/ingest-verified-ancestors
                       warm
                       [{:block block :votes extra-forged-votes}]
                       2000)
          extracted (core/extract-notarized-ancestors re-ingested b-hash 4)]
      (is (and (= 1 (get-in re-ingested [:diagnostics :ancestor-ingest-skipped-notarized]))
               (= (get-in warm [:block-votes b-hash])
                  (get-in re-ingested [:block-votes b-hash]))
               (= (get-in warm [:block-vote-proofs b-hash])
                  (get-in re-ingested [:block-vote-proofs b-hash]))
               (>= (count (get-in re-ingested [:block-vote-proofs b-hash])) threshold)
               (= 1 (count extracted))
               (>= (count (:votes (first extracted))) threshold))))))

(deftest shortcircuit-miss-and-fail-closed-adversarial-test
  (let [anc (make-signed-ancestor 10 "genesis" [{:ok true}])
        {:keys [block votes]} anc
        b-hash (:hash anc)
        warm (core/ingest-verified-ancestors (base-state 10) [{:block block :votes votes}] 1000)]
    (testing "Tampered payload with forged caller :hash NEVER hits short-circuit and is rejected"
      (let [tampered (assoc block :payload [{:ok false :evil true}])
            res (core/ingest-verified-ancestors
                 warm
                 [{:block tampered :hash b-hash :votes votes}]
                 2000)]
        (is (and (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0))
                 (= block (get-in res [:blocks b-hash]))
                 (= 1 (count (:blocks res)))))))

    (testing "Unnotarized block in :blocks misses short-circuit"
      (let [unnotarized (update warm :notarized-blocks disj b-hash)
            res (core/ingest-verified-ancestors unnotarized [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (contains? (:notarized-blocks res) b-hash))))

    (testing "Missing :block-depths misses short-circuit and heals depth"
      (let [no-depth (update warm :block-depths dissoc b-hash)
            res (core/ingest-verified-ancestors no-depth [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (pos? (get-in res [:block-depths b-hash] 0)))))

    (testing "Under-proven :block-vote-proofs (< threshold) misses short-circuit and heals quorum proofs"
      (let [one-proof (into {} (take 1 (get-in warm [:block-vote-proofs b-hash])))
            under-proven (assoc-in warm [:block-vote-proofs b-hash] one-proof)
            threshold (core/quorum-threshold (count (:validators committee)))
            res (core/ingest-verified-ancestors under-proven [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (>= (count (get-in res [:block-vote-proofs b-hash])) threshold))))

    (testing "Out-of-horizon epoch misses short-circuit"
      (let [far-behind (assoc warm :epoch 0 :max-epoch-catchup-delta 2)
            res (core/ingest-verified-ancestors far-behind [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (= 0 (:epoch res)))))

    (testing "Non-map :votes misses short-circuit safely"
      (let [res (core/ingest-verified-ancestors warm [{:block block :votes nil}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))))

    #?(:clj
       (testing "Axiom 2921 L1: negative and huge BigInt epochs never throw on ingress"
         (let [neg-blk (assoc block :epoch -5)
               huge-blk (assoc block :epoch 999999999999999999999999999999N)
               res-neg (core/ingest-verified-ancestors warm [{:block neg-blk :votes votes}] 2000)
               res-huge (core/ingest-verified-ancestors warm [{:block huge-blk :votes votes}] 2000)]
           (is (and (zero? (get-in res-neg [:diagnostics :ancestor-ingest-skipped-notarized] 0))
                    (zero? (get-in res-huge [:diagnostics :ancestor-ingest-skipped-notarized] 0))
                    (= 10 (:epoch res-neg))))
           (is (= 10 (:epoch res-huge))))))))

(defspec ^{:doc "BIP-072A R1: Repeating 1 validator's vote under multiple key spellings (raw64/SPKI88 lower/upper) yields 1 canonical proof, 1 voter, and :valid? false whenever threshold > 1."}
  prop-r1-streamlet-quorum-dedup-canonical-keys 20
  (let [mk (fn [s]
             (let [kp (crypto/generate-keypair (crypto/sha256 (fressian/utf8->bytes s)))
                   sp (str/lower-case (basalt/bytes->hex (:public kp)))
                   r64 (subs sp 24)]
               {:pub (:public kp) :priv (:private kp) :sp sp :sp-u (str/upper-case sp) :r64 r64 :r64-u (str/upper-case r64)}))
        vs [(mk "r1-v1") (mk "r1-v2") (mk "r1-v3")]
        [v1 v2] vs
        vh (vec (sort (map :sp vs)))
        pm (into {} (map (juxt :sp :pub) vs))]
    (prop/for-all [ep (gen/choose 1 40)]
                  (let [st {:epoch ep :total-nodes 3 :validators vh :peers-map pm :blocks {} :block-depths {}
                            :block-votes {} :block-vote-proofs {} :notarized-blocks #{} :finalized-blocks #{}}
                        ldr (first (filter #(= (:sp %) (nth vh (mod ep 3))) vs))
                        blk (core/sign-block (core/->Block ep "genesis" {:txs []} (:sp ldr)) (:priv ldr))
                        bh (core/hash-block blk)
                        mk-v #(core/->Vote bh ep (:sig (principal/prove (:priv %) (fressian/utf8->bytes bh))))
                        vt1 (mk-v v1)
                        vt2 (mk-v v2)
                        atk (core/verify-ancestor-quorum st {:block blk :votes {(:r64 v1) vt1 (:r64-u v1) vt1 (:sp v1) vt1 (:sp-u v1) vt1}})
                        okv {(:r64 v1) vt1 (:sp-u v1) vt1 (:r64-u v2) vt2 (:sp v2) vt2}
                        ok (core/verify-ancestor-quorum st {:block blk :votes okv})
                        ing (core/ingest-verified-ancestors st [{:block blk :votes okv}])]
                    (and (false? (:valid? atk)) (= 1 (count (:vote-proofs atk)) (count (:voter-set atk)))
                         (= #{(:sp v1)} (:voter-set atk) (set (keys (:vote-proofs atk))))
                         (true? (:valid? ok)) (= 2 (count (:vote-proofs ok)) (count (:voter-set ok)))
                         (= #{(:sp v1) (:sp v2)} (:voter-set ok) (get-in ing [:block-votes bh])
                            (set (keys (get-in ing [:block-vote-proofs bh])))))))))
