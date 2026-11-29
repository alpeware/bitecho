(ns bitecho.d47-bip027-s1-state-diet-test
  "BIP-027 Wave A — Section S1 (Snapshot State Diet) generative & invariant tests.
   Verifies:
   - S1.1: Receipt-order vectors keep bare-string shape, prune by finalized-epoch - SAFETY,
           keep :known-receipt-ids / :executed-receipt-ids / :receipt-epochs in sync,
           and stamp legacy epoch-less snapshots with finalized-epoch on load.
   - S1.2: :future-votes pruned to > finalized-epoch (no empty buckets, dropped at buffer/apply/prune).
   - S1.3: :block-vote-proofs retains only {non-finalized blocks} U {:latest-finalized-block-hash},
           preserving build-state-checkpoint :notarization-proofs.
   - S1.4: :blocks retention bound (default-streamlet-retention-epochs) verified against catchup horizon.
   - Steady-state Fressian snapshot < 1 MB and non-increasing at constant devnet traffic.
   - Rollback compatibility with v0.23.24 hydration."
  (:require [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [clojure.set :as set]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-hex-id
  [prefix idx]
  (let [raw (format "%064x" (long idx))]
    (str prefix raw)))

(defn- make-vote-map
  [b-hash ep voters]
  (into {}
        (map (fn [v]
               [v (streamlet/->Vote b-hash ep (make-hex-id "" (+ (* 1000 ep) (hash v))))]))
        voters))

(defn- simulate-devnet-epochs
  "Simulates `total-epochs` of steady-state devnet traffic:
   - `receipts-per-epoch` receipts staged and executed per epoch (realistic ~76-char receipt IDs)
   - 1 finalized block per epoch with `receipts-per-epoch` tx payloads + 6 validator vote proofs
   - 2 stale/out-of-order future votes per epoch (1 for current/older epoch, 1 for future epoch)
   - Calls `sm/prune-epoch-state` and `streamlet/prune-streamlet-state` each epoch."
  ([total-epochs receipts-per-epoch]
   (simulate-devnet-epochs total-epochs receipts-per-epoch {}))
  ([total-epochs receipts-per-epoch cfg-overrides]
   (let [voters (mapv #(make-hex-id "" (+ 100 %)) (range 6))
         cfg (merge config/default-config
                    {:validators voters
                     :max-tracked-receipts 10000}
                    cfg-overrides)
         init-st (-> (sm/init-state [] (first voters) cfg)
                     (assoc :validators voters
                            :blocks {}
                            :notarized-blocks #{}
                            :finalized-blocks #{}
                            :executed-finalized-blocks #{}
                            :executed-finalized-blocks-order []
                            :block-votes {}
                            :block-vote-proofs {}
                            :future-votes {}
                            :head-hash "genesis"
                            :latest-finalized-block-hash nil
                            :last-executed-finalized-epoch 0))]
     (reduce
      (fn [st ep]
        (let [parent (or (:head-hash st) "genesis")
              rcpts (mapv (fn [j]
                            (let [rid (make-hex-id "gossip-burn:" (+ (* ep 100) j))]
                              {:receipt-id rid
                               :type :burn
                               :sender (first voters)
                               :amount 10
                               :epoch ep}))
                          (range receipts-per-epoch))
             ;; Stage receipts
              st1 (reduce (fn [s r] (:state (sm/stage-receipt s r))) st rcpts)
             ;; Create block for ep
              blk (streamlet/->Block ep parent rcpts (nth voters (mod ep (count voters))) (make-hex-id "" (+ 900000 ep)))
              bh (streamlet/hash-block blk)
              vmap (make-vote-map bh ep voters)
             ;; Advance finalization to ep - 2 (realistic 2-epoch Streamlet lag)
              fin-ep (max 0 (- ep 2))
             ;; Record executed receipts & finalized blocks
              prev-hashes (or (:__sim-hashes st1) {})
              fin-bh (get prev-hashes fin-ep)
             ;; Add 1 stale future vote (at fin-ep) and 1 genuinely future vote (at ep + 3)
              stale-fv-hash (make-hex-id "stale-blk-" ep)
              future-fv-hash (make-hex-id "fut-blk-" (+ ep 3))
              dummy-pk (byte-array 32 (byte 1))
              st2 (-> st1
                      (assoc :epoch ep
                             :head-hash bh
                             :__sim-hashes (assoc prev-hashes ep bh))
                      (assoc-in [:blocks bh] blk)
                      (update :notarized-blocks conj bh)
                      (assoc-in [:block-votes bh] (set voters))
                      (assoc-in [:block-vote-proofs bh] vmap)
                      (assoc-in [:future-votes stale-fv-hash]
                                [{:vote (streamlet/->Vote stale-fv-hash (max 1 fin-ep) (make-hex-id "" (+ 500000 ep)))
                                  :sender-pubkey-bytes dummy-pk}])
                      (assoc-in [:future-votes future-fv-hash]
                                [{:vote (streamlet/->Vote future-fv-hash (+ ep 3) (make-hex-id "" (+ 600000 ep)))
                                  :sender-pubkey-bytes dummy-pk}]))
             ;; Mark receipts from ep as executed & advance finalization
              st3 (if (and fin-bh (pos? fin-ep))
                    (let [fin-rcpts (:payload (get-in st2 [:blocks fin-bh]))
                          st-exec (reduce (fn [s r]
                                            (let [rid (:receipt-id r)
                                                  ord (conj (or (:executed-receipt-order s) []) rid)
                                                  ids (conj (or (:executed-receipt-ids s) #{}) rid)]
                                              (-> s
                                                  (assoc :executed-receipt-order ord
                                                         :executed-receipt-ids ids)
                                                  (assoc-in [:receipt-epochs rid] fin-ep))))
                                          st2
                                          fin-rcpts)]
                      (-> st-exec
                          (update :finalized-blocks conj fin-bh)
                          (update :executed-finalized-blocks conj fin-bh)
                          (update :executed-finalized-blocks-order conj fin-bh)
                          (assoc :latest-finalized-block-hash fin-bh
                                 :last-executed-finalized-epoch fin-ep)))
                    st2)]
          (-> st3
              (sm/prune-epoch-state ep cfg)
              (streamlet/prune-streamlet-state))))
      init-st
      (range 1 (inc total-epochs))))))

(defn- snapshot-byte-size
  [state]
  (let [clean (dissoc state :__sim-hashes)
        encoded (core-mesh/encode-snapshot-bytes clean)]
    (fressian/count-bytes encoded)))

;; =============================================================================
;; 1. State-growth invariant: < 1 MB and non-increasing at constant traffic
;; =============================================================================

(defspec ^{:doc "BIP-027 S1: Steady-state Fressian snapshot stays < 1 MB and non-increasing at constant devnet traffic."}
  prop-s1-steady-state-snapshot-under-1mb-and-bounded 12
  (prop/for-all [receipts-per-epoch (gen/choose 2 6)
                 base-epochs (gen/choose 120 160)
                 extra-epochs (gen/choose 40 80)]
                (let [opts {:max-executed-root-depths 64}
                      st-early (simulate-devnet-epochs base-epochs receipts-per-epoch opts)
                      st-late (simulate-devnet-epochs (+ base-epochs extra-epochs) receipts-per-epoch opts)
                      bytes-early (snapshot-byte-size st-early)
                      bytes-late (snapshot-byte-size st-late)
                      one-mb (* 1024 1024)]
                  (and (< bytes-early one-mb)
                       (< bytes-late one-mb)
                       ;; Steady-state collection cardinalities are non-increasing
                       (<= (count (:known-receipt-order st-late)) (count (:known-receipt-order st-early)))
                       (<= (count (:executed-receipt-order st-late)) (count (:executed-receipt-order st-early)))
                       (<= (count (:blocks st-late)) (count (:blocks st-early)))
                       (<= (count (:block-vote-proofs st-late)) (count (:block-vote-proofs st-early)))
                       (<= (count (:future-votes st-late)) (count (:future-votes st-early)))
                       ;; Snapshot byte size is bounded and non-increasing (allow <= 1% varint width jitter)
                       (<= bytes-late (+ bytes-early (max 1024 (quot bytes-early 100))))))))

(deftest test-s1-steady-state-default-config-under-1mb
  (testing "Unmodified default-config at high devnet traffic (20 rcpts/epoch) stays < 1 MB and flat past warmup"
    (let [st-520 (simulate-devnet-epochs 520 20)
          st-600 (simulate-devnet-epochs 600 20)
          b-520 (snapshot-byte-size st-520)
          b-600 (snapshot-byte-size st-600)
          one-mb (* 1024 1024)]
      (is (< b-520 one-mb))
      (is (< b-600 one-mb))
      (is (= (count (:known-receipt-order st-520)) (count (:known-receipt-order st-600))))
      (is (= (count (:executed-receipt-order st-520)) (count (:executed-receipt-order st-600))))
      (is (= (count (:blocks st-520)) (count (:blocks st-600))))
      (is (= (count (:block-vote-proofs st-520)) (count (:block-vote-proofs st-600))))
      (is (= (count (:future-votes st-520)) (count (:future-votes st-600))))
      (is (<= b-600 (+ b-520 1024))))))

;; =============================================================================
;; 2. Dedup invariant (fails-for-the-right-reason) + bare-string shape
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.1: Receipt-order vectors keep bare-string shape, retain receipts inside finalized_epoch - SAFETY, and prune beyond."}
  prop-s1-1-receipt-horizon-dedup-and-bare-string-shape 50
  (prop/for-all [safety (gen/choose 16 96)
                 fin-epoch (gen/choose 200 2000)
                 extra-inside (gen/choose 0 10)
                 extra-outside (gen/choose 0 10)]
                (let [inside-ep (inc (- fin-epoch safety)) ;; finalized_epoch - SAFETY + 1 (just inside)
                      boundary-ep (- fin-epoch safety)      ;; finalized_epoch - SAFETY (at cutoff -> pruned)
                      older-ep (max 1 (- boundary-ep extra-outside))
                      newer-ep (+ inside-ep extra-inside)
                      rid-inside (str "rcpt-inside-" inside-ep)
                      rid-newer (str "rcpt-newer-" newer-ep)
                      rid-boundary (str "rcpt-boundary-" boundary-ep)
                      rid-older (str "rcpt-older-" older-ep)
                      cfg (assoc config/default-config
                                 :receipt-replay-safety-epochs safety
                                 :max-tracked-receipts 10000)
                      base-st (-> (sm/init-state [] "node-a" cfg)
                                  (assoc :epoch (+ fin-epoch 2)
                                         :last-executed-finalized-epoch fin-epoch))
                      ;; Stage all 4 receipts with their epochs
                      st-staged (reduce (fn [s [rid ep]]
                                          (:state (sm/stage-receipt s {:receipt-id rid
                                                                       :type :burn
                                                                       :sender "node-a"
                                                                       :amount 10
                                                                       :epoch ep})))
                                        base-st
                                        [[rid-older older-ep]
                                         [rid-boundary boundary-ep]
                                         [rid-inside inside-ep]
                                         [rid-newer newer-ep]])
                      ;; Also mark all 4 as executed
                      st-exec (-> st-staged
                                  (assoc :executed-receipt-ids #{rid-older rid-boundary rid-inside rid-newer}
                                         :executed-receipt-order [rid-older rid-boundary rid-inside rid-newer]))
                      pruned (sm/prune-epoch-state st-exec (+ fin-epoch 2) cfg)
                      ;; Attempt replay of the receipt just inside the horizon
                      replay-inside (sm/stage-receipt pruned {:receipt-id rid-inside
                                                              :type :burn
                                                              :sender "node-a"
                                                              :amount 10
                                                              :epoch inside-ep})
                      known-ord (:known-receipt-order pruned)
                      exec-ord (:executed-receipt-order pruned)
                      known-ids (:known-receipt-ids pruned)
                      exec-ids (:executed-receipt-ids pruned)
                      ep-map (:receipt-epochs pruned)]
                  (and
                   ;; Bare-string vector shape strictly preserved
                   (vector? known-ord)
                   (vector? exec-ord)
                   (every? string? known-ord)
                   (every? string? exec-ord)
                   ;; Just-inside and newer receipts MUST survive
                   (contains? known-ids rid-inside)
                   (contains? exec-ids rid-inside)
                   (contains? known-ids rid-newer)
                   (contains? exec-ids rid-newer)
                   ;; Boundary (<= fin-epoch - safety) and older MUST be pruned
                   (not (contains? known-ids rid-boundary))
                   (not (contains? exec-ids rid-boundary))
                   (not (contains? known-ids rid-older))
                   (not (contains? exec-ids rid-older))
                   ;; Replay of just-inside receipt MUST still be rejected
                   (false? (:newly-staged? replay-inside))
                   ;; Strict set/order/epoch-map synchronization
                   (= known-ids (set known-ord))
                   (= exec-ids (set exec-ord))
                   (set/subset? (set (keys ep-map)) (set/union known-ids exec-ids))
                   (not (contains? ep-map rid-boundary))
                   (not (contains? ep-map rid-older))))))

;; =============================================================================
;; 3. Legacy snapshot stamping invariant (Preflight-6 Addendum)
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.1 Preflight-6: Loading a legacy snapshot without :receipt-epochs stamps entries with finalized-epoch."}
  prop-s1-1-legacy-snapshot-stamping-on-load 40
  (prop/for-all [fin-epoch (gen/choose 200 5000)
                 safety (gen/choose 20 80)
                 n-legacy (gen/choose 1 15)]
                (let [legacy-rids (mapv #(str "legacy-rcpt-" %) (range n-legacy))
                      cfg (assoc config/default-config
                                 :receipt-replay-safety-epochs safety
                                 :max-tracked-receipts 10000)
                      ;; Simulate a v0.23.24 legacy snapshot: bare-string orders, NO :receipt-epochs
                      legacy-snap {:epoch (+ fin-epoch 2)
                                   :last-executed-finalized-epoch fin-epoch
                                   :config cfg
                                   :known-receipt-order legacy-rids
                                   :executed-receipt-order legacy-rids}
                      encoded (fressian/write-standard-fressian legacy-snap)
                      hydrated (core-mesh/decode-snapshot-bytes encoded)
                      stamped-epochs (:receipt-epochs hydrated)
                      ;; Immediately pruning at fin-epoch must keep all legacy receipts
                      pruned-now (sm/prune-epoch-state hydrated (+ fin-epoch 2) cfg)
                      ;; Immediate replay must be rejected
                      replay-res (sm/stage-receipt pruned-now {:receipt-id (first legacy-rids)
                                                               :type :burn
                                                               :sender "alice"
                                                               :amount 10
                                                               :epoch fin-epoch})
                      ;; At fin-epoch + safety - 1, still retained
                      near-ep (+ fin-epoch (dec safety))
                      pruned-near (sm/prune-epoch-state
                                   (assoc pruned-now :last-executed-finalized-epoch near-ep :epoch (+ near-ep 2))
                                   (+ near-ep 2)
                                   cfg)
                      ;; At fin-epoch + safety, legacy receipts age out
                      ageout-ep (+ fin-epoch safety)
                      pruned-aged (sm/prune-epoch-state
                                   (assoc pruned-near :last-executed-finalized-epoch ageout-ep :epoch (+ ageout-ep 2))
                                   (+ ageout-ep 2)
                                   cfg)]
                  (and
                   ;; Every legacy receipt stamped with fin-epoch (never 0!)
                   (map? stamped-epochs)
                   (every? #(= fin-epoch (get stamped-epochs %)) legacy-rids)
                   ;; Immediate prune retains all legacy receipts
                   (= (set legacy-rids) (:known-receipt-ids pruned-now))
                   (= (set legacy-rids) (:executed-receipt-ids pruned-now))
                   ;; Immediate replay rejected
                   (false? (:newly-staged? replay-res))
                   ;; Survives until safety - 1
                   (= (set legacy-rids) (:known-receipt-ids pruned-near))
                   ;; Ages out at fin-epoch + safety
                   (empty? (:known-receipt-ids pruned-aged))
                   (empty? (:executed-receipt-ids pruned-aged))
                   (empty? (:known-receipt-order pruned-aged))
                   (empty? (:executed-receipt-order pruned-aged))
                   (empty? (:receipt-epochs pruned-aged))))))

;; =============================================================================
;; 4. :future-votes pruning invariant (S1.2)
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.2: :future-votes drops all entries with epoch <= finalized-epoch and dissocs empty buckets."}
  prop-s1-2-future-votes-pruned-to-future 50
  (prop/for-all [fin-epoch (gen/choose 5 500)
                 stale-offsets (gen/vector (gen/choose 0 50) 1 8)
                 future-offsets (gen/vector (gen/choose 1 50) 1 8)]
                (let [dummy-pk (byte-array 32 (byte 3))
                      lfb (streamlet/->Block fin-epoch "genesis" [] "v1" "aa")
                      lfb-hash (streamlet/hash-block lfb)
                      head (streamlet/->Block (+ fin-epoch 2) lfb-hash [] "v1" "bb")
                      head-hash (streamlet/hash-block head)
                      stale-fv (into {}
                                     (map-indexed
                                      (fn [i off]
                                        (let [ep (max 1 (- fin-epoch off))
                                              bh (str "stale-bh-" i)]
                                          [bh [{:vote (streamlet/->Vote bh ep (make-hex-id "" (+ 10 i)))
                                                :sender-pubkey-bytes dummy-pk}]]))
                                      stale-offsets))
                      future-fv (into {}
                                      (map-indexed
                                       (fn [i off]
                                         (let [ep (+ fin-epoch off)
                                               bh (str "future-bh-" i)]
                                           [bh [{:vote (streamlet/->Vote bh ep (make-hex-id "" (+ 200 i)))
                                                 :sender-pubkey-bytes dummy-pk}]]))
                                       future-offsets))
                      ;; Also include a mixed bucket with both stale and future votes
                      mixed-bh "mixed-bh"
                      mixed-votes [{:vote (streamlet/->Vote mixed-bh fin-epoch (make-hex-id "" 9001))
                                    :sender-pubkey-bytes dummy-pk}
                                   {:vote (streamlet/->Vote mixed-bh (inc fin-epoch) (make-hex-id "" 9002))
                                    :sender-pubkey-bytes dummy-pk}]
                      state {:epoch (+ fin-epoch 2)
                             :last-executed-finalized-epoch fin-epoch
                             :head-hash head-hash
                             :latest-finalized-block-hash lfb-hash
                             :blocks {lfb-hash lfb head-hash head}
                             :notarized-blocks #{lfb-hash head-hash}
                             :finalized-blocks #{lfb-hash}
                             :future-votes (assoc (merge stale-fv future-fv) mixed-bh mixed-votes)}
                      pruned (streamlet/prune-streamlet-state state)
                      fv (:future-votes pruned)
                      all-remaining-votes (mapcat val fv)]
                  (and
                   ;; Zero votes with epoch <= fin-epoch remain
                   (every? #(> (long (get-in % [:vote :epoch])) fin-epoch) all-remaining-votes)
                   ;; No empty buckets remain
                   (every? #(seq (val %)) fv)
                   ;; All stale-only buckets are gone
                   (every? #(not (contains? fv %)) (keys stale-fv))
                   ;; All strictly future buckets survive
                   (every? #(contains? fv %) (keys future-fv))
                   ;; Mixed bucket keeps only the > fin-epoch entry
                   (= 1 (count (get fv mixed-bh)))))))

(deftest test-s1-2-buffer-future-vote-drops-at-or-below-finalized-epoch
  (testing "Incoming :receive-vote for unknown block with epoch <= finalized-epoch is not buffered in :future-votes"
    (let [kp (crypto/generate-keypair)
          pk-hex (streamlet/bytes->hex (:public kp))
          lfb (streamlet/->Block 20 "genesis" [] pk-hex "aa")
          lfb-hash (streamlet/hash-block lfb)
          state {:epoch 22
                 :last-executed-finalized-epoch 20
                 :latest-finalized-block-hash lfb-hash
                 :head-hash lfb-hash
                 :blocks {lfb-hash lfb}
                 :validators [pk-hex]
                 :peers-map {pk-hex (:public kp)}
                 :future-votes {}}
          stale-sig (streamlet/bytes->hex (crypto/sign (:private kp) (fressian/utf8->bytes "unknown-old-bh")))
          fut-sig (streamlet/bytes->hex (crypto/sign (:private kp) (fressian/utf8->bytes "unknown-fut-bh")))
          stale-vote (streamlet/->Vote "unknown-old-bh" 20 stale-sig)
          fut-vote (streamlet/->Vote "unknown-fut-bh" 21 fut-sig)
          st1 (:state (streamlet/handle-streamlet-event state {:type :receive-vote
                                                               :vote stale-vote
                                                               :sender pk-hex}))
          st2 (:state (streamlet/handle-streamlet-event st1 {:type :receive-vote
                                                             :vote fut-vote
                                                             :sender pk-hex}))]
      (is (not (contains? (:future-votes st1) "unknown-old-bh"))
          "Stale vote with epoch <= finalized-epoch must not be buffered")
      (is (= 1 (count (get-in st2 [:future-votes "unknown-fut-bh"])))
          "Strictly future vote (> finalized-epoch) must be buffered"))))

;; =============================================================================
;; 5. :block-vote-proofs checkpoint invariant (S1.3)
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.3: :block-vote-proofs retains only non-finalized blocks and :latest-finalized-block-hash for checkpoint proofs."}
  prop-s1-3-block-vote-proofs-pruned-except-nonfinalized-and-latest-finalized 40
  (prop/for-all [n-finalized (gen/choose 3 25)
                 n-nonfinalized (gen/choose 1 5)]
                (let [voters ["v1" "v2" "v3"]
                      total (+ n-finalized n-nonfinalized)
                      {:keys [blocks hashes]}
                      (reduce (fn [{:keys [parent blocks hashes]} ep]
                                (let [b (streamlet/->Block ep parent [] "v1" (make-hex-id "" ep))
                                      h (streamlet/hash-block b)]
                                  {:parent h
                                   :blocks (assoc blocks h b)
                                   :hashes (conj hashes h)}))
                              {:parent "genesis" :blocks {} :hashes []}
                              (range 1 (inc total)))
                      fin-hashes (subvec hashes 0 n-finalized)
                      nonfin-hashes (subvec hashes n-finalized)
                      latest-fin (last fin-hashes)
                      older-fin (butlast fin-hashes)
                      proofs (into {} (map (fn [h]
                                             (let [ep (:epoch (get blocks h))]
                                               [h (make-vote-map h ep voters)]))
                                           hashes))
                      state (-> (sm/init-state [] "v1" (assoc config/default-config :validators voters))
                                (assoc :epoch total
                                       :blocks blocks
                                       :notarized-blocks (set hashes)
                                       :finalized-blocks (set fin-hashes)
                                       :executed-finalized-blocks (set fin-hashes)
                                       :latest-finalized-block-hash latest-fin
                                       :last-executed-finalized-epoch n-finalized
                                       :head-hash (last hashes)
                                       :block-vote-proofs proofs))
                      pruned (streamlet/prune-block-vote-proofs (streamlet/prune-streamlet-state state))
                      pruned-proofs (:block-vote-proofs pruned)
                      checkpoint (sm/build-checkpoint-snapshot pruned)]
                  (and
                   ;; All older finalized block proofs are pruned
                   (every? #(not (contains? pruned-proofs %)) older-fin)
                   ;; Latest finalized block proof is retained
                   (contains? pruned-proofs latest-fin)
                   ;; All non-finalized block proofs are retained
                   (every? #(contains? pruned-proofs %) nonfin-hashes)
                   ;; build-state-checkpoint produces non-empty :notarization-proofs for latest-fin
                   (= (count voters) (count (:notarization-proofs checkpoint)))))))

;; =============================================================================
;; 6. :blocks retention constant verified against catchup horizon (S1.4)
;; =============================================================================

(deftest test-s1-4-named-constants-and-catchup-horizon
  (testing "Named S1 retention constants satisfy catchup & replay invariants"
    (is (pos-int? streamlet/default-streamlet-retention-epochs))
    (is (>= streamlet/default-streamlet-retention-epochs streamlet/max-epoch-catchup-delta)
        "Block retention must be >= max-epoch-catchup-delta")
    (is (>= streamlet/default-streamlet-retention-epochs streamlet/default-max-ancestor-sync-depth)
        "Block retention must be >= default-max-ancestor-sync-depth")
    (is (<= streamlet/default-streamlet-retention-epochs 64)
        "Block retention tightened to catchup horizon (64 epochs) to keep snapshot < 1 MB")
    (is (pos-int? sm/default-receipt-replay-safety-epochs))
    (is (> sm/default-receipt-replay-safety-epochs sm/max-receipt-age-epochs)
        "Receipt replay safety window must strictly exceed max-receipt-age-epochs (64)")))

;; =============================================================================
;; 7. Rollback-compatibility invariant
;; =============================================================================

(defspec ^{:doc "BIP-027 S1: Pruned v0.23.25 snapshot decodes cleanly through core/mesh hydration with bare-string receipt orders."}
  prop-s1-rollback-compatible-snapshot-decode 40
  (prop/for-all [fin-epoch (gen/choose 100 1000)
                 n-rcpts (gen/choose 1 20)]
                (let [rids (mapv #(str "rcpt-" fin-epoch "-" %) (range n-rcpts))
                      state (-> (sm/init-state [] "v1" config/default-config)
                                (assoc :epoch (+ fin-epoch 2)
                                       :last-executed-finalized-epoch fin-epoch
                                       :known-receipt-ids (set rids)
                                       :known-receipt-order rids
                                       :executed-receipt-ids (set rids)
                                       :executed-receipt-order rids
                                       :receipt-epochs (into {} (map (fn [r] [r fin-epoch]) rids))))
                      encoded (core-mesh/encode-snapshot-bytes state)
                      ;; Decode through standard path
                      decoded (core-mesh/decode-snapshot-bytes encoded)
                      ;; Simulate v0.23.24 reader ignoring :receipt-epochs
                      raw-map (fressian/read-standard-fressian encoded)
                      v24-hydrated (core-mesh/restore-unserializable-state (dissoc raw-map :receipt-epochs))]
                  (and
                   ;; Bare-string vector shape on wire/disk
                   (vector? (:known-receipt-order raw-map))
                   (vector? (:executed-receipt-order raw-map))
                   (every? string? (:known-receipt-order raw-map))
                   (every? string? (:executed-receipt-order raw-map))
                   ;; Derived ID sets stripped on disk, reconstructed accurately on load
                   (not (contains? raw-map :known-receipt-ids))
                   (not (contains? raw-map :executed-receipt-ids))
                   (= (set rids) (:known-receipt-ids decoded))
                   (= (set rids) (:executed-receipt-ids decoded))
                   (= (set rids) (:known-receipt-ids v24-hydrated))
                   (= (set rids) (:executed-receipt-ids v24-hydrated))))))
