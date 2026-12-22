(ns bitecho.wave9a-ancestor-ingest-shortcircuit-test
  "Strict TDD generative and unit tests for Wave 9A (Track 1A):
   Short-circuit `streamlet/ingest-verified-ancestors` for already-notarized ancestors
   that already match exact `:blocks` identity, have a positive integer `:block-depths`
   entry, and retain `>= quorum-threshold` verified proofs in `:block-vote-proofs`.

   Covers Axiom 2921 M1 (explicitly documents and verifies preserved quorum proofs
   and intentional skip of redundant vote-proof merges on repeat notarized blocks)
   and L1 (bounds-checked epoch / depth before any `long` coercion, never throwing)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.streamlet.core :as streamlet]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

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
        raw-blk (streamlet/->Block epoch parent-hash payload (:pub-hex leader))
        signed-blk (streamlet/sign-block raw-blk (:priv-bytes leader))
        b-hash (streamlet/hash-block signed-blk)
        votes-map (into {}
                        (map (fn [{:keys [pub-hex priv-bytes]}]
                               (let [sig (basalt/bytes->hex
                                          (crypto/sign priv-bytes (fressian/utf8->bytes b-hash)))]
                                 [pub-hex (streamlet/->Vote b-hash epoch sig)]))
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
                      warm (streamlet/ingest-verified-ancestors
                            (base-state (+ top-ep extra-ep-delta))
                            entries
                            now-ms)
                      skipped-before (get-in warm [:diagnostics :ancestor-ingest-skipped-notarized] 0)
                      again (streamlet/ingest-verified-ancestors warm entries (+ now-ms 5000))
                      skipped-after (get-in again [:diagnostics :ancestor-ingest-skipped-notarized] 0)
                      extracted (streamlet/extract-notarized-ancestors again (:hash (peek chain)) n-anc)
                      threshold (streamlet/quorum-threshold (count (:validators committee)))]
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
             orig-verify streamlet/verify-vote-signature]
         (with-redefs [streamlet/verify-vote-signature
                       (fn [& args]
                         (swap! verify-calls inc)
                         (apply orig-verify args))]
           (testing "Cold ingest verifies vote signatures and records 0 short-circuit skips"
             (let [warm (streamlet/ingest-verified-ancestors cold-state entries 1000)]
               (is (pos? @verify-calls))
               (is (zero? (get-in warm [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
               (testing "Repeat ingest hits short-circuit with 0 verify-vote-signature calls"
                 (reset! verify-calls 0)
                 (let [again (streamlet/ingest-verified-ancestors warm entries 2000)]
                   (is (zero? @verify-calls))
                   (is (= 3 (get-in again [:diagnostics :ancestor-ingest-skipped-notarized])))))
               (testing "Short-circuit still advances :epoch and :epoch-started-at-ms when local epoch trails"
                 (reset! verify-calls 0)
                 (let [lagged (assoc warm :epoch 9 :epoch-started-at-ms 500)
                       advanced (streamlet/ingest-verified-ancestors lagged entries 9999)]
                   (is (zero? @verify-calls))
                   (is (= 12 (:epoch advanced)))
                   (is (= 9999 (:epoch-started-at-ms advanced)))
                   (is (= 3 (get-in advanced [:diagnostics :ancestor-ingest-skipped-notarized])))))))))
       :cljs
       (let [warm (streamlet/ingest-verified-ancestors cold-state entries 1000)
             again (streamlet/ingest-verified-ancestors warm entries 2000)
             lagged (assoc warm :epoch 9 :epoch-started-at-ms 500)
             advanced (streamlet/ingest-verified-ancestors lagged entries 9999)]
         (is (zero? (get-in warm [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
         (is (= 3 (get-in again [:diagnostics :ancestor-ingest-skipped-notarized])))
         (is (= 12 (:epoch advanced)))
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
                                    (streamlet/->Vote b-hash 5 "0000forged"))
          warm (streamlet/ingest-verified-ancestors (base-state 5) [{:block block :votes two-votes}] 1000)
          threshold (streamlet/quorum-threshold (count (:validators committee)))
          re-ingested (streamlet/ingest-verified-ancestors
                       warm
                       [{:block block :votes extra-forged-votes}]
                       2000)
          extracted (streamlet/extract-notarized-ancestors re-ingested b-hash 4)]
      (is (= 1 (get-in re-ingested [:diagnostics :ancestor-ingest-skipped-notarized])))
      (is (= (get-in warm [:block-votes b-hash])
             (get-in re-ingested [:block-votes b-hash])))
      (is (= (get-in warm [:block-vote-proofs b-hash])
             (get-in re-ingested [:block-vote-proofs b-hash])))
      (is (>= (count (get-in re-ingested [:block-vote-proofs b-hash])) threshold))
      (is (= 1 (count extracted)))
      (is (>= (count (:votes (first extracted))) threshold)))))

(deftest shortcircuit-miss-and-fail-closed-adversarial-test
  (let [anc (make-signed-ancestor 10 "genesis" [{:ok true}])
        {:keys [block votes]} anc
        b-hash (:hash anc)
        warm (streamlet/ingest-verified-ancestors (base-state 10) [{:block block :votes votes}] 1000)]
    (testing "Tampered payload with forged caller :hash NEVER hits short-circuit and is rejected"
      (let [tampered (assoc block :payload [{:ok false :evil true}])
            res (streamlet/ingest-verified-ancestors
                 warm
                 [{:block tampered :hash b-hash :votes votes}]
                 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (= block (get-in res [:blocks b-hash])))
        (is (= 1 (count (:blocks res))))))

    (testing "Unnotarized block in :blocks misses short-circuit"
      (let [unnotarized (update warm :notarized-blocks disj b-hash)
            res (streamlet/ingest-verified-ancestors unnotarized [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (contains? (:notarized-blocks res) b-hash))))

    (testing "Missing :block-depths misses short-circuit and heals depth"
      (let [no-depth (update warm :block-depths dissoc b-hash)
            res (streamlet/ingest-verified-ancestors no-depth [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (pos? (get-in res [:block-depths b-hash] 0)))))

    (testing "Under-proven :block-vote-proofs (< threshold) misses short-circuit and heals quorum proofs"
      (let [one-proof (into {} (take 1 (get-in warm [:block-vote-proofs b-hash])))
            under-proven (assoc-in warm [:block-vote-proofs b-hash] one-proof)
            threshold (streamlet/quorum-threshold (count (:validators committee)))
            res (streamlet/ingest-verified-ancestors under-proven [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (>= (count (get-in res [:block-vote-proofs b-hash])) threshold))))

    (testing "Out-of-horizon epoch misses short-circuit"
      (let [far-behind (assoc warm :epoch 0 :max-epoch-catchup-delta 2)
            res (streamlet/ingest-verified-ancestors far-behind [{:block block :votes votes}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
        (is (= 0 (:epoch res)))))

    (testing "Non-map :votes misses short-circuit safely"
      (let [res (streamlet/ingest-verified-ancestors warm [{:block block :votes nil}] 2000)]
        (is (zero? (get-in res [:diagnostics :ancestor-ingest-skipped-notarized] 0)))))

    #?(:clj
       (testing "Axiom 2921 L1: negative and huge BigInt epochs never throw on ingress"
         (let [neg-blk (assoc block :epoch -5)
               huge-blk (assoc block :epoch 999999999999999999999999999999N)
               res-neg (streamlet/ingest-verified-ancestors warm [{:block neg-blk :votes votes}] 2000)
               res-huge (streamlet/ingest-verified-ancestors warm [{:block huge-blk :votes votes}] 2000)]
           (is (zero? (get-in res-neg [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
           (is (zero? (get-in res-huge [:diagnostics :ancestor-ingest-skipped-notarized] 0)))
           (is (= 10 (:epoch res-neg)))
           (is (= 10 (:epoch res-huge))))))))
