(ns bitecho.wave9c-relay-poll-cursor-test
  "Wave 9C (Track 1C) Strict-TDD Tests:
   1. Pure Sans-IO `relay/select-poll-broadcasts` O(log N)/O(1) broadcast cursor parity
      against verbatim `648a5e3` linear scan across TTL-expired prefixes, all-expired rings,
      subnet filters, caught-up pollers, sequence resets, and synthetic/unsorted fallback
      (`Axiom 2920 M1` + `L1`, `Lumen 487`).
   2. O(1) `used-poll-nonces` replay check & amortized cap-bounded pruning:
      - Zero replay window bypass (never evicts fresh nonces `< max-skew`).
      - Fail-closed `:poll-rate-limited` at `max-nonces` cap (never evicts fresh nonces
        and never grows unbounded).
      - Expired nonces prune cleanly at cap so valid polls recover after TTL expiry."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- reference-linear-select-poll-broadcasts
  "Verbatim `648a5e3` linear-scan reference oracle for `:relay-poll` broadcast selection."
  [state raw-since-bseq now-ms sub-filter-set]
  (let [max-bcast-seq (long (get state :next-broadcast-seq 0))
        since-bseq (if (> (long raw-since-bseq) max-bcast-seq) 0 (long raw-since-bseq))
        ttl-ms (long (get state :ttl-ms 86400000))
        cutoff-ms (- (long now-ms) ttl-ms)
        retained-bcasts (filterv (fn [e]
                                   (or (<= (long now-ms) 0)
                                       (>= (long (:received-at e 0)) cutoff-ms)))
                                 (get state :broadcasts []))
        min-avail-bseq (if (seq retained-bcasts)
                         (long (apply min (map :broadcast-seq retained-bcasts)))
                         (if (pos? max-bcast-seq) (inc max-bcast-seq) 0))
        all-bcasts (filterv (fn [e] (> (long (:broadcast-seq e)) since-bseq))
                            retained-bcasts)
        max-bseq (if (seq all-bcasts)
                   (long (apply max (map :broadcast-seq all-bcasts)))
                   since-bseq)
        filtered-bcasts (if (seq sub-filter-set)
                          (filterv (fn [e]
                                     (let [esub (str (or (:subnet-id e) (:subnet_id e) (get e "subnet_id") "global"))]
                                       (or (contains? sub-filter-set esub)
                                           (contains? sub-filter-set "*"))))
                                   all-bcasts)
                          all-bcasts)]
    {:eff-since-bseq since-bseq
     :min-available-broadcast-seq min-avail-bseq
     :last-broadcast-seq max-bseq
     :all-bcasts all-bcasts
     :filtered-bcasts filtered-bcasts}))

(defn- sign-poll
  [kp pub-hex since-seq poll-epoch nonce]
  (relay/sign-poll-request-v2 (:private kp)
                              {:pubkey pub-hex
                               :since-seq since-seq
                               :poll-epoch poll-epoch
                               :nonce nonce}))

(def ^:private gen-subnet
  (gen/elements ["global" "bitecho.org/dev" "bitecho.org/welcome-01" "chat/team"]))

(def ^:private gen-sub-filter
  (gen/elements [nil
                 #{"bitecho.org/dev"}
                 #{"chat/team" "bitecho.org/welcome-01"}
                 #{"nonexistent/subnet"}
                 #{"*"}]))

;; =============================================================================
;; 1. Generative Parity: select-poll-broadcasts vs 648a5e3 Linear Reference
;; =============================================================================

(defspec ^{:doc "Axiom 2920 M1/L1 + Lumen 487: O(log N)/O(1) select-poll-broadcasts matches verbatim linear scan across sorted, TTL-expired, all-expired, subnet-filtered, caught-up, reset, and unsorted synthetic states."}
  prop-select-poll-broadcasts-exact-linear-parity 80
  (prop/for-all [deltas (gen/vector (gen/choose 0 5000) 0 40)
                 subs (gen/vector gen-subnet 40)
                 ttl-ms (gen/elements [1000 5000 20000 86400000])
                 now-offset (gen/choose -5000 120000)
                 raw-since (gen/choose 0 55)
                 sub-filter gen-sub-filter
                 sorted-flag? gen/boolean
                 mono-flag? gen/boolean
                 zero-now? gen/boolean]
                (let [base-ts 1000000
                      entries (loop [idx 0
                                     ts base-ts
                                     acc []]
                                (if (>= idx (count deltas))
                                  acc
                                  (let [next-ts (+ ts (nth deltas idx))
                                        bseq (inc idx)
                                        sub (nth subs idx)]
                                    (recur (inc idx)
                                           next-ts
                                           (conj acc {:broadcast-seq bseq
                                                      :received-at next-ts
                                                      :subnet-id sub})))))
          ;; Optionally scramble entries when sorted-flag? is false to test synthetic fallback
                      bcasts (if sorted-flag?
                               entries
                               (vec (reverse entries)))
                      max-bseq (if (seq entries) (long (:broadcast-seq (peek entries))) 0)
                      last-ts (if (seq entries) (long (:received-at (peek entries))) base-ts)
                      now-ms (if zero-now? 0 (+ last-ts now-offset))
                      st {:broadcasts bcasts
                          :broadcasts-sorted? sorted-flag?
                          :broadcasts-ts-monotonic? (and sorted-flag? mono-flag?)
                          :next-broadcast-seq max-bseq
                          :ttl-ms ttl-ms}
                      expected (reference-linear-select-poll-broadcasts st raw-since now-ms sub-filter)
                      actual (relay/select-poll-broadcasts st raw-since now-ms sub-filter)]
                  (= expected actual))))

(deftest wave9c-select-poll-broadcasts-edge-cases-test
  (testing "Axiom 2920 M1: oldest entries TTL-expired + disjoint subnet filter preserves exact min_available_broadcast_seq"
    (let [st {:broadcasts [{:broadcast-seq 10 :received-at 1000 :subnet-id "a"}
                           {:broadcast-seq 11 :received-at 2000 :subnet-id "a"}
                           {:broadcast-seq 12 :received-at 9000 :subnet-id "a"}
                           {:broadcast-seq 13 :received-at 9500 :subnet-id "b"}]
              :broadcasts-sorted? true
              :broadcasts-ts-monotonic? true
              :next-broadcast-seq 13
              :ttl-ms 5000}
          ;; now-ms = 10000 => cutoff = 5000 => seq 10 & 11 expired, 12 & 13 retained
          res (relay/select-poll-broadcasts st 13 10000 #{"other"})]
      (is (= 13 (:eff-since-bseq res)))
      (is (= 12 (:min-available-broadcast-seq res)))
      (is (= 13 (:last-broadcast-seq res)))
      (is (= [] (:all-bcasts res)))
      (is (= [] (:filtered-bcasts res)))))

  (testing "All entries expired returns (inc next-broadcast-seq) for min_available_broadcast_seq"
    (let [st {:broadcasts [{:broadcast-seq 1 :received-at 1000 :subnet-id "a"}
                           {:broadcast-seq 2 :received-at 2000 :subnet-id "a"}]
              :broadcasts-sorted? true
              :broadcasts-ts-monotonic? true
              :next-broadcast-seq 5
              :ttl-ms 1000}
          res (relay/select-poll-broadcasts st 0 10000 nil)]
      (is (= 6 (:min-available-broadcast-seq res)))
      (is (= 0 (:last-broadcast-seq res)))
      (is (= [] (:filtered-bcasts res)))))

  (testing "Axiom 2920 L1: init-relay-state initializes sorted + monotonic invariants for O(1)/O(log N) path"
    (let [st (relay/init-relay-state)]
      (is (true? (:broadcasts-sorted? st)))
      (is (true? (:broadcasts-ts-monotonic? st))))))

;; =============================================================================
;; 2. Generative Security Invariant: Nonce Replay & Cap-Bounded Pruning (M1)
;; =============================================================================

(defspec ^{:doc "Axiom 2920 M1: O(1) used-poll-nonces-v2 replay protection and amortized pruning never open a replay window, never evict fresh nonces at cap, fail closed with :poll-rate-limited, and bound map size <= max-nonces."}
  prop-poll-nonce-replay-and-rate-limit-cap-invariant 60
  (prop/for-all [max-n (gen/choose 2 6)
                 steps (gen/vector
                        (gen/tuple
                         (gen/choose 0 5) ;; nonce idx (creates deliberate replays!)
                         (gen/choose 0 180)) ;; dt-ep advance
                        4 25)]
                (let [kp (crypto/generate-keypair)
                      pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
                      max-skew 120
                      init-st (assoc (relay/init-relay-state)
                                     :max-nonces max-n
                                     :max-skew-epochs max-skew)]
                  (loop [st init-st
                         oracle-nonces {}
                         cur-ep 1000
                         rem steps]
                    (if (empty? rem)
                      (<= (count (:used-poll-nonces-v2 st)) max-n)
                      (let [[n-idx dt-ep] (first rem)
                            ep (+ cur-ep (long dt-ep))
                            cutoff (- ep max-skew)
                            nonce (str "n-" n-idx)
                            sig (sign-poll kp pub-hex 0 ep nonce)
                            ev {:type :relay-poll
                                :pubkey pub-hex
                                :since-seq 0
                                :since-broadcast-seq 0
                                :poll-epoch ep
                                :current-epoch ep
                                :nonce nonce
                                :signature sig
                                :now-ms (* ep 1000)}
                            oracle-active (into {} (filter (fn [[_ e]] (>= (long e) cutoff))) oracle-nonces)
                            oracle-err (cond
                                         (contains? oracle-active [pub-hex nonce]) :poll-replay-rejected
                                         (>= (count oracle-active) max-n) :poll-rate-limited
                                         :else nil)
                            res (relay/reduce-relay st ev)
                            next-st (:state res)
                            next-oracle (if (nil? oracle-err)
                                          (assoc oracle-active [pub-hex nonce] ep)
                                          oracle-active)]
                        (if (and (= (nil? oracle-err) (true? (:ok? res)))
                                 (= oracle-err (:error res))
                                 (<= (count (:used-poll-nonces-v2 next-st)) max-n))
                          (recur next-st next-oracle ep (rest rem))
                          false)))))))

(deftest wave9c-poll-nonce-cap-fail-closed-and-post-expiry-recovery-test
  (testing "At max-nonces cap with fresh nonces, fails closed :poll-rate-limited without evicting fresh nonces; after epoch expiry, prunes and admits cleanly"
    (let [kp (crypto/generate-keypair)
          pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
          st0 (assoc (relay/init-relay-state) :max-nonces 3 :max-skew-epochs 10)
          do-poll (fn [st nonce ep]
                    (relay/reduce-relay
                     st
                     {:type :relay-poll
                      :pubkey pub-hex
                      :since-seq 0
                      :since-broadcast-seq 0
                      :poll-epoch ep
                      :current-epoch ep
                      :nonce nonce
                      :signature (sign-poll kp pub-hex 0 ep nonce)
                      :now-ms (* ep 1000)}))
          r1 (do-poll st0 "a" 100)
          r2 (do-poll (:state r1) "b" 101)
          r3 (do-poll (:state r2) "c" 102)
          ;; 4th fresh nonce within 10-epoch window MUST fail closed :poll-rate-limited
          r4 (do-poll (:state r3) "d" 103)
          ;; Replay of "a" within window MUST still fail :poll-replay-rejected (was NOT evicted!)
          r-rep (do-poll (:state r4) "a" 104)
          ;; Advance past 10-epoch skew for "a" (100 < 111 - 10 = 101) -> "a" expired, "d" now admitted!
          r5 (do-poll (:state r-rep) "d" 111)]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (true? (:ok? r3)))
      (is (false? (:ok? r4)))
      (is (= :poll-rate-limited (:error r4)))
      (is (false? (:ok? r-rep)))
      (is (= :poll-replay-rejected (:error r-rep)))
      (is (true? (:ok? r5)))
      (is (<= (count (:used-poll-nonces-v2 (:state r5))) 3)))))
