(ns bitecho.sim.vopr-test
  "Comprehensive tests for Milestone D14: Full-Stack Deterministic Simulation & Jepsen Verification Engine (VOPR).
   Verifies:
   - Strict bit-for-bit determinism across seeds (verify-determinism)
   - O(1) Multiverse state branching and branch isolation (assert-pure-world!, fork-world)
   - Adversarial byte link router with Gilbert-Elliott Markov loss, propagation latency jitter,
     defensive byte copying (AR-3), bit-flip/truncation fuzzing, and RFC 4571 stream slicing
   - Protocol-aware Jepsen verification oracles:
       1. Streamlet Consensus Serializability (check-streamlet-list-append)
       2. Subnet Pointer Linearizability & Leader-Term Fencing (check-pointer-linearizability)
       3. Tokenomics v2.1 Exact Conservation & Deflation Fold (check-tokenomics-conservation)
   - Zero-pollution non-vacuity mutation testing gate (MUT-01..MUT-08 via with-redefs)"
  (:require [bitecho.crypto :as crypto]
            [bitecho.primitive.pointer :as data]
            [bitecho.sim.vopr :as vopr]
            [bitecho.streamlet.core :as streamlet]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.buffer :as b])
  (:import [java.util Arrays]))

;; =============================================================================
;; 1. Determinism Auditor Tests
;; =============================================================================

(deftest test-vopr-determinism
  (testing "Exact bit-for-bit reproducibility of world digests from identical seeds"
    (doseq [seed [1337 4242 9999]]
      (let [run-sim (fn [s]
                      (-> (vopr/create-initial-world s)
                          (vopr/schedule-event 5000000 {:type :step-webrtc-light-channel})
                          (vopr/schedule-event 30000000 {:type :propose-streamlet-block :node-id "node1" :epoch 1})
                          (vopr/schedule-event 80000000 {:type :propose-streamlet-block :node-id "node2" :epoch 2})
                          (vopr/schedule-event 130000000 {:type :propose-streamlet-block :node-id "node3" :epoch 3})
                          (vopr/schedule-event 180000000 {:type :finalize-streamlet-blocks})
                          (vopr/run-simulation 120)))
            det-res (vopr/verify-determinism run-sim seed)]
        (is (true? (:deterministic? det-res))
            (str "Seed " seed " produced non-deterministic world state digests"))
        (is (= (:digest-1 det-res) (:digest-2 det-res)))))))

;; =============================================================================
;; 2. Multiverse Branching & Isolation (AR-4)
;; =============================================================================

(deftest test-multiverse-branching-isolation
  (testing "O(1) state branching preserves pure world state and branch isolation"
    (let [root-world (-> (vopr/create-initial-world 42)
                         (vopr/schedule-event 100 {:type :propose-streamlet-block :node-id "node1" :epoch 1})
                         (vopr/run-simulation 20))]
      ;; Assert world purity
      (is (true? (vopr/assert-pure-world! root-world)))

      ;; Fork 3 parallel timelines at high-leverage transition
      (let [branch-a (vopr/fork-world root-world "branch-a-partition")
            branch-b (vopr/fork-world root-world "branch-b-mtu-blackhole")
            branch-c (vopr/fork-world root-world "branch-c-honest")
            check-rng-iso! (fn [rw ba bb nid]
                             (let [[rr br ar] (map #(get-in % [:nodes nid :state :rng]) [rw bb ba])
                                   [rd bd ad] (map #(get-in % [:nodes nid :webrtc-conn :rng]) [rw bb ba])
                                   [ir ib ird ibd] (map deref [rr br rd bd])]
                               (crypto/next-long ar)
                               (b/next-u64 ad)
                               (is (= [ir ib ird ibd] (map deref [rr br rd bd]))
                                   (str nid " PRNG mutated by sibling branch draw!"))))]
        (check-rng-iso! root-world branch-a branch-b (first (keys (:nodes root-world))))
        (let [val0-root (vopr/create-initial-world 42 {:validator-ids ["val-0" "val-1" "val-2" "val-3"]})]
          (check-rng-iso! val0-root (vopr/fork-world val0-root "val0-a") (vopr/fork-world val0-root "val0-b") "val-0"))

        (let [sim-a (-> branch-a
                        (vopr/nemesis-partition #{"node1" "node2"} #{"node3" "node4"})
                        (vopr/schedule-event 100 {:type :propose-streamlet-block :node-id "node2" :epoch 2})
                        (vopr/run-simulation 30))
              sim-b (-> branch-b
                        (assoc-in [:links ["node1" "node2"] :mtu] 50)
                        (vopr/schedule-event 100 {:type :propose-streamlet-block :node-id "node2" :epoch 2})
                        (vopr/run-simulation 30))
              sim-c (-> branch-c
                        (vopr/schedule-event 100 {:type :propose-streamlet-block :node-id "node2" :epoch 2})
                        (vopr/schedule-event 200 {:type :finalize-streamlet-blocks})
                        (vopr/run-simulation 30))
              d-root (vopr/canonical-world-digest root-world)
              d-a (vopr/canonical-world-digest sim-a)
              d-b (vopr/canonical-world-digest sim-b)
              d-c (vopr/canonical-world-digest sim-c)]
          (is (and (not= d-a d-root)
                   (not= d-b d-root)
                   (not= d-c d-root)
                   (not= d-a d-b)
                   (not= d-a d-c)
                   (not= d-b d-c)))

          ;; Assert root world was never mutated in-place
          (is (= d-root (vopr/canonical-world-digest root-world))))))))

;; =============================================================================
;; 3. Adversarial Byte Link Router & Defensive Copying (AR-3)
;; =============================================================================

(deftest test-adversarial-byte-link-faults
  (testing "Defensive byte copying (AR-3) ensures sender retransmit buffers are never mutated"
    (let [orig-payload (.getBytes "Bitecho Immutable Wire Payload 2026" "UTF-8")
          sender-buf (Arrays/copyOf orig-payload (alength orig-payload))
          world (-> (vopr/create-initial-world 777)
                    (assoc-in [:links ["node1" "node2"] :bitflip-prob] 1.0)
                    (assoc-in [:links ["node1" "node2"] :truncate-prob] 0.5))
          world' (vopr/route-packet world "node1" "node2" sender-buf)]
      ;; The sender buffer in memory MUST NOT be modified
      (is (Arrays/equals ^bytes orig-payload ^bytes sender-buf)
          "AR-3 violation: sender-buf was mutated in place by byte-level fuzzer!")
      (is (pos? (count (:event-queue world'))))))

  (testing "RFC 4571 stream slicing and reassembly under extreme fragmentation"
    (let [world (vopr/create-initial-world 888)
          frames [(.getBytes "Frame 1 Hello" "UTF-8")
                  (.getBytes "Frame 2 World" "UTF-8")
                  (.getBytes "Frame 3 WebRTC" "UTF-8")]
          slice-res (vopr/test-rfc4571-slice-reassembly world frames)]
      (is (true? (:matches? slice-res)))
      (is (> (:chunks-count slice-res) (count frames))))))

;; =============================================================================
;; 4. Protocol-Aware Jepsen Oracles
;; =============================================================================

(deftest test-jepsen-oracles-honest-execution
  (testing "Oracle 1: Streamlet consensus serializability on honest progression"
    (let [w (-> (vopr/create-initial-world 999)
                (vopr/schedule-event 5000000 {:type :step-webrtc-light-channel})
                (vopr/schedule-event 30000000 {:type :propose-streamlet-block :node-id "node1" :epoch 1})
                (vopr/schedule-event 80000000 {:type :propose-streamlet-block :node-id "node2" :epoch 2})
                (vopr/schedule-event 130000000 {:type :propose-streamlet-block :node-id "node3" :epoch 3})
                (vopr/schedule-event 180000000 {:type :finalize-streamlet-blocks})
                (vopr/run-simulation 120))
          oracle-1 (vopr/check-streamlet-list-append w)
          nodes (vals (:nodes w))]
      (is (true? (:valid? oracle-1)))
      (is (nil? (:error oracle-1)))
      (is (every? #(> (count (:finalized-chain %)) 1) nodes)
          "Validators failed to genuinely finalize post-genesis blocks!")))

  (testing "Oracle 2: Subnet pointer linearizability and leader-term fencing"
    (let [kp (crypto/generate-keypair)
          pub (streamlet/bytes->hex (:public kp))
          priv (:private kp)
          p1 (data/sign-pointer priv {:pointer/authority pub
                                      :pointer/subnet "nexus" :pointer/path "dns/txt"
                                      :pointer/target "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                      :pointer/leader-term 1 :pointer/seq 1})
          p2 (data/sign-pointer priv {:pointer/authority pub
                                      :pointer/subnet "nexus" :pointer/path "dns/txt"
                                      :pointer/target "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                      :pointer/leader-term 1 :pointer/seq 2})
          p-stale (data/sign-pointer priv {:pointer/authority pub
                                           :pointer/subnet "nexus" :pointer/path "dns/txt"
                                           :pointer/target "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                           :pointer/leader-term 1 :pointer/seq 1})
          w (-> (vopr/create-initial-world 1001)
                ;; Valid monotonic write: Term 1, Seq 1
                (vopr/schedule-event 100 {:type :apply-subnet-pointer :node-id "node1" :pointer p1})
                ;; Valid monotonic write: Term 1, Seq 2
                (vopr/schedule-event 200 {:type :apply-subnet-pointer :node-id "node1" :pointer p2})
                ;; Stale write fenced out: Term 1, Seq 1
                (vopr/schedule-event 300 {:type :apply-subnet-pointer :node-id "node1" :pointer p-stale})
                (vopr/run-simulation 20))
          oracle-2 (vopr/check-pointer-linearizability w)]
      (is (true? (:valid? oracle-2)))
      (is (nil? (:error oracle-2)))))

  (testing "Oracle 3: Tokenomics v2.1 conservation fold"
    (let [oracle-3 (vopr/check-tokenomics-conservation (vopr/create-initial-world 1002))]
      (is (every? #(true? (% oracle-3)) [:valid? :conservation? :within-ceiling?])))))

;; =============================================================================
;; 5. Zero-Pollution Non-Vacuity Mutation Testing Gate (MUT-01..MUT-08)
;; =============================================================================

(deftest test-mutation-testing-gate
  (testing "All 8 protocol mutations (MUT-01..MUT-08) are caught and killed by oracles"
    (let [results (vopr/run-mutation-suite {:seed 20261112})]
      (doseq [mut [:MUT-01 :MUT-02 :MUT-03 :MUT-04 :MUT-05 :MUT-06 :MUT-07 :MUT-08]
              :let [res (get results mut)]]
        (is (some? res) (str "Missing result for mutation " mut))
        (doseq [k [:caught? :baseline-valid?]]
          (is (true? (k res)) (str "Mutation " mut " failed " k "! Result: " res)))
        (is (false? (:mutated-valid? res)) (str "Mutation " mut " failed mutated check! Result: " res))))))

;; =============================================================================
;; 6. Generative Property Tests for Invariants
;; =============================================================================

#_{:clj-kondo/ignore [:missing-docstring]}
(defspec prop-vopr-discrete-scheduler-ordering 50
  (prop/for-all [delays (gen/vector (gen/choose 0 100000) 20)]
                (let [world (reduce (fn [w d] (vopr/schedule-event w d {:action identity}))
                                    (vopr/create-initial-world 123)
                                    delays)]
                  (loop [w world
                         prev-t 0
                         prev-seq -1]
                    (if-let [evt (vopr/peek-event w)]
                      (let [t (:t-ns evt)
                            s (:seq evt)
                            in-order? (or (> t prev-t)
                                          (and (= t prev-t) (>= s prev-seq)))]
                        (if in-order?
                          (let [[w' _] (vopr/pop-event w)]
                            (recur w' t s))
                          false))
                      true)))))

;; =============================================================================
;; 7. Jepsen Campaign Bug-Hunt Verification (JEP-01..JEP-12)
;; =============================================================================

(deftest test-jepsen-bug-hunting-campaign
  (testing "D14 Jepsen Bug-Hunt campaign: all 12 production bugs (JEP-01..JEP-12) remediated and mutants caught"
    (let [res (vopr/run-jepsen-campaign {:seed 20261113})]
      (is (true? (:ok? res)))
      (is (= 12 (:remediated-count res)))
      (doseq [jep [:JEP-01 :JEP-02 :JEP-03 :JEP-04 :JEP-05 :JEP-06
                   :JEP-07 :JEP-08 :JEP-09 :JEP-10 :JEP-11 :JEP-12]
              :let [bug (get-in res [:results jep])]]
        (is (some? bug) (str "Missing result for bug " jep))
        (doseq [k [:remediated-valid? :pre-fix-caught? :bug-reproduced?]]
          (is (true? (k bug)) (str "Bug " jep " failed " k ": " bug)))))))

;; =============================================================================
;; 7b. Transport-Layer Jepsen Bug-Hunt Verification (DCT-01..DCT-12)
;; =============================================================================

(deftest test-datachannel-jepsen-campaign
  (testing "Transport-Layer Jepsen Bug-Hunt campaign: all 12 transport bugs (DCT-01..DCT-12) remediated and mutants caught"
    (let [res (vopr/run-datachannel-jepsen-campaign {:seed 20261115})]
      (is (true? (:ok? res)))
      (is (= 12 (:remediated-count res)))
      (doseq [dct [:DCT-01 :DCT-02 :DCT-03 :DCT-04 :DCT-05 :DCT-06
                   :DCT-07 :DCT-08 :DCT-09 :DCT-10 :DCT-11 :DCT-12]
              :let [bug (get-in res [:results dct])]]
        (is (some? bug) (str "Missing result for bug " dct))
        (doseq [k [:remediated-valid? :pre-fix-caught? :bug-reproduced?]]
          (is (true? (k bug)) (str "Bug " dct " failed " k ": " bug)))))))

;; =============================================================================
;; 8. WebRTC DataChannel Sans-IO Packet-Drop & Retransmission Simulation
;; =============================================================================

(deftest test-datachannel-packet-drop-simulation
  (testing "WebRTC DataChannel sans-IO packet-drop and retransmission simulation across seeds and fault schedules"
    ;; 1. Default fault schedule (DTLS flight loss, DATA drops, bit-flips, reordering)
    (let [res (vopr/run-datachannel-packet-drop-sim {:seed 20261114})]
      (doseq [k [:valid? :dtls-established? :sctp-established? :dtls-flight-rtx-recovered? :delivered-order-matches?]]
        (is (true? (k res)) (str "Default simulation failed " k ": " res)))
      (is (= [2 1 5 5 0] (mapv res [:dropped-packets-count :bitflipped-packets-count :sent-count :delivered-count :client-unacked-remaining])))
      (is (pos? (:t3-rtx-retransmissions res))))

    ;; 2. Multi-seed and fault matrix verification
    (doseq [opts [{:seed 1337 :drop-indices #{0} :bitflip-indices #{} :reorder? false :payload-count 3}
                  {:seed 4242 :drop-indices #{1} :bitflip-indices #{0} :reorder? true :payload-count 4}
                  {:seed 9999 :drop-indices #{} :bitflip-indices #{} :reorder? false :payload-count 5 :dtls-flight-drop? false}]
            :let [res (vopr/run-datachannel-packet-drop-sim opts)]]
      (doseq [k [:valid? :dtls-established? :sctp-established? :delivered-order-matches?]]
        (is (true? (k res)) (str "Matrix scenario failed " k " for " opts " -> " res)))
      (is (= [(:payload-count opts) 0 (boolean (:dtls-flight-drop? opts true))]
             [(:delivered-count res) (:client-unacked-remaining res) (:dtls-flight-rtx-recovered? res)]))
      (is ((if (empty? (concat (:drop-indices opts) (:bitflip-indices opts))) zero? pos?) (:t3-rtx-retransmissions res))))

    ;; 3. Determinism: identical seed produces identical diagnostics
    (is (= (vopr/run-datachannel-packet-drop-sim {:seed 55555})
           (vopr/run-datachannel-packet-drop-sim {:seed 55555}))
        "Two runs with identical seed must yield identical diagnostic maps")))

;; =============================================================================
;; 8. Milestone Priority 2 & 3: Storage & Smart Contract VOPR Simulations
;; =============================================================================

(deftest test-nexus-e2ee-storage-simulation
  (testing "Nexus E2EE Storage Simulation verifies zero plaintext leakage, rollback protection, tamper rejection, and capability resolution"
    (doseq [seed [20261116 1337 4242]
            :let [res (vopr/run-nexus-e2ee-storage-sim {:seed seed})]
            k [:valid? :zero-plaintext-leakage? :exact-restore-v2? :rollback-rejected? :tamper-rejected? :capability-resolved?]]
      (is (true? (k res))))
    (testing "Identical seed produces identical result"
      (is (= (vopr/run-nexus-e2ee-storage-sim {:seed 9999})
             (vopr/run-nexus-e2ee-storage-sim {:seed 9999}))))))

(deftest test-sci-smart-contract-simulation
  (testing "ChiaLisp-Style SCI Smart Contract Simulation verifies 90/10 split, tau settlement burn, and adversarial rejection"
    (doseq [seed [20261116 1337 4242]
            :let [res (vopr/run-sci-smart-contract-sim {:seed seed})]]
      (doseq [k [:valid? :scenario-1-valid? :scenario-2-valid? :tampered-source-rejected? :forged-sig-rejected? :overspend-rejected? :fuel-exhaustion-rejected?]]
        (is (true? (k res))))
      (is (= [895 100 5] [(:author-balance res) (:oracle-balance res) (:settlement-take res)])))
    (testing "Identical seed produces identical result"
      (is (= (vopr/run-sci-smart-contract-sim {:seed 9999})
             (vopr/run-sci-smart-contract-sim {:seed 9999}))))))

;; =============================================================================
;; 9. BIP-061 Wave 5B: SimShell + create-runtime + step-and-exec! SC-4b Jepsen Sim
;; =============================================================================

#_{:clj-kondo/ignore [:missing-docstring]}
(defspec prop-sim-shell-jepsen-persist-before-vote 25
  (prop/for-all [seed (gen/choose 1 100000) fail-ep (gen/choose 1 4) stale-ep (gen/choose 1 4)]
                (let [opts {:seed seed :total-epochs 5 :fail-epochs #{fail-ep} :stale-gen-epochs #{stale-ep}}
                      r1 (vopr/run-sim-shell-validator-barrier-sim opts)]
                  (and (every? #(true? (% r1)) [:valid? :persist-fail-rolled-back? :persist-success-emitted? :stale-gen-rejected? :disk-before-vote-always-held?])
                       (pos? (:emitted-votes-count r1)) (pos? (:stale-rejections-count r1))
                       (= #{fail-ep} (:rolled-back-epochs r1)) (not (contains? (:persisted-epochs r1) fail-ep))
                       (= r1 (vopr/run-sim-shell-validator-barrier-sim opts))))))

