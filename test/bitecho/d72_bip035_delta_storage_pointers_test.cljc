(ns bitecho.d72-bip035-delta-storage-pointers-test
  "Strict-TDD generative & integration test suite for BIP-035:
   Delta Publishing (`swap!`) vs Full (`reset!`) for Encrypted Storage Pointer Moves (`:edn-tree-v1`):
   - Gate 1: `bitecho.core.delta` deterministic EDN tree diff/patch round-trip + tamper rejection (`test.check`).
   - Gate 2: Wire compatibility (`bitecho-pointer-v1` untouched for `reset!`, fail-closed `bitecho-pointer-v2` for `swap!`).
   - Gate 3: Validator `[:pointer-chains k]` pinning, optimistic CAS (`:delta-prev-mismatch`), depth bounds & atomic unpin (`test.check`).
   - Gate 4: Reader warm (1-RTT) & cold walk-back reconstruction + fail-closed cycle/anchor/kind/post-hash checks.
   - Gate 5: Writer `--mode auto` compaction thresholds (`delta >= 0.75 * full`, `depth >= 16`, `chain-bytes >= 2.0 * base`).
   - Gate 6: Light-node `storage-put`/`storage-get` end-to-end (`cli`, `cache`, persistence stripping, `BIP-034` scalar interop)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.core.data :as data]
            [bitecho.core.delta :as delta]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.cli :as cli]
            [bitecho.state.root :as root]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Generators
;; =============================================================================

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(def ^:private gen-kw-or-str-key
  (gen/one-of [(gen/fmap keyword gen/string-alphanumeric)
               gen/string-alphanumeric]))

(def ^:private gen-edn-value
  (gen/recursive-gen
   (fn [inner]
     (gen/one-of [(gen/vector inner 0 6)
                  (gen/set (gen/one-of [gen/int gen/string-alphanumeric (gen/fmap keyword gen/string-alphanumeric)])
                           {:max-elements 6})
                  (gen/map gen-kw-or-str-key inner {:max-elements 6})]))
   (gen/one-of [gen/int
                gen/boolean
                (gen/return nil)
                gen/string-alphanumeric
                (gen/fmap keyword gen/string-alphanumeric)])))

(defn- make-kp []
  (let [kp (crypto/generate-keypair)]
    {:priv (:private kp)
     :pub (basalt/bytes->hex (:public kp))}))

;; =============================================================================
;; Gate 1: `bitecho.core.delta` Round-Trip, Determinism & Tamper Rejection
;; =============================================================================

(defspec ^{:doc "Gate 1: Pure EDN tree diff/patch round-trips across maps, vectors, sets, scalars, and nils with deterministic ops."}
  gate1-delta-diff-patch-roundtrip-prop 60
  (prop/for-all [a gen-edn-value
                 b gen-edn-value]
                (let [ops1 (delta/diff-values a b)
                      ops2 (delta/diff-values a b)
                      patched (delta/apply-ops a ops1)
                      env (delta/build-delta-envelope
                           {:anchor-cid (apply str (repeat 64 "a"))
                            :prev-cid (apply str (repeat 64 "b"))
                            :ops ops1
                            :post-state b})
                      unpacked (delta/apply-delta-envelope a env)]
                  (and (= ops1 ops2)
                       (= b patched)
                       (true? (:ok? unpacked))
                       (= b (:state unpacked))))))

(deftest gate1-delta-lcs-and-tamper-rejection-test
  (testing "Myers LCS vector splice handles mid-vector insertions/deletions compactly and fails closed on post-hash/kind tampering"
    (let [a {:items (vec (for [i (range 40)] {:id i :v (str "row-" i)}))
             :keep-me (apply str (repeat 120 "unchanged-"))}
          b (-> a
                (update :items #(vec (concat (subvec % 0 10) [{:id 999 :v "inserted"}] (subvec % 11 25) (subvec % 27))))
                (assoc :flag true))
          ops (delta/diff-values a b)
          env (delta/build-delta-envelope {:anchor-cid (apply str (repeat 64 "1"))
                                           :prev-cid (apply str (repeat 64 "1"))
                                           :ops ops
                                           :post-state b})]
      (is (= b (delta/apply-ops a ops)))
      (is (true? (:ok? (delta/apply-delta-envelope a env))))
      ;; Tampered post-sha256 fails closed
      (let [bad-hash (delta/apply-delta-envelope a (assoc env :delta/post-sha256 (apply str (repeat 64 "f"))))]
        (is (false? (:ok? bad-hash)))
        (is (= :delta-post-hash-mismatch (:error bad-hash))))
      ;; Unsupported delta kind fails closed
      (let [bad-kind (delta/apply-delta-envelope a (assoc env :delta/kind :binary-v99))]
        (is (false? (:ok? bad-kind)))
        (is (= :unsupported-delta-kind (:error bad-kind))))
      ;; Sorted-map/set with heterogeneous keys never throws CompareError / ClassCastException
      (let [sm-a (sorted-map "a" 1 "b" (sorted-set "x"))
            hm-b {"a" 1 "b" #{"x" :y} :kw 2}
            sm-ops (delta/diff-values sm-a hm-b)]
        (is (= hm-b (delta/apply-ops sm-a sm-ops)))))))

;; =============================================================================
;; Gate 2: `bitecho-pointer-v1` Compatibility & `bitecho-pointer-v2` Isolation
;; =============================================================================

(deftest gate2-pointer-v1-compat-and-v2-fail-closed-test
  (testing "reset! produces bit-exact bitecho-pointer-v1; swap! produces bitecho-pointer-v2 rejected by v1-only verifiers"
    (let [{:keys [priv pub]} (make-kp)
          cid1 (apply str (repeat 64 "a"))
          cid2 (apply str (repeat 64 "b"))
          p-full (data/sign-pointer priv {:pointer/authority pub
                                          :pointer/subnet "devnet.bitecho.org"
                                          :pointer/path (str "storage/" pub "/prefs")
                                          :pointer/seq 1
                                          :pointer/target cid1
                                          :pointer/proof {:proof/type :self}})
          p-delta (data/sign-pointer priv {:pointer/authority pub
                                           :pointer/subnet "devnet.bitecho.org"
                                           :pointer/path (str "storage/" pub "/prefs")
                                           :pointer/seq 2
                                           :pointer/target cid2
                                           :pointer/mode :delta
                                           :pointer/prev-cid cid1
                                           :pointer/anchor-cid cid1
                                           :pointer/chain-depth 1
                                           :pointer/proof {:proof/type :self}})]
      (is (= "bitecho-pointer-v1" (first (data/canonical-pointer-signing-payload p-full))))
      (is (= "bitecho-pointer-v2" (first (data/canonical-pointer-signing-payload p-delta))))
      (is (true? (:ok? (data/verify-pointer p-full))))
      (is (true? (:ok? (data/verify-pointer p-delta))))
      ;; Simulated legacy v1 verifier (stripping :delta fields and verifying with v1 tag) rejects v2 signature!
      (let [legacy-stripped (dissoc p-delta :pointer/mode :pointer/prev-cid :pointer/anchor-cid :pointer/chain-depth)
            legacy-res (data/verify-pointer legacy-stripped)]
        (is (false? (:ok? legacy-res)))
        (is (= :invalid-pointer-signature (:error legacy-res))))
      ;; Invalid delta depth > 16 rejected fail-closed
      (let [over-depth (data/sign-pointer priv (assoc p-delta :pointer/chain-depth (inc delta/max-delta-depth)))]
        (is (false? (:ok? (data/verify-pointer over-depth))))))))

;; =============================================================================
;; Gate 3: Validator `[:pointer-chains k]` Pinning, CAS & Compaction
;; =============================================================================

(defspec ^{:doc "Gate 3: Model-based property over apply-pointer verifying delta-chain pinning, CAS :delta-prev-mismatch, and atomic reset! unpinning."}
  gate3-validator-chain-pinning-cas-and-compaction-prop 40
  (prop/for-all [ops-seq (gen/vector (gen/elements [:swap :stale-swap :reset]) 1 18)]
                (let [{:keys [priv pub]} (make-kp)
                      sub "devnet.bitecho.org"
                      path (str "storage/" pub "/slot")
                      mk-blob (fn [n]
                                (let [s (str n)
                                      hex (str (apply str (repeat (- 64 (count s)) "0")) s)]
                                  (data/make-blob (basalt/hex->bytes hex) "application/x-bitecho-e2ee-fressian")))
                      b0 (mk-blob 1)
                      st0 (-> (data/init-data-state {:max-unpinned-bytes 0 :max-hot-bytes 1000000})
                              (data/put-data-blob b0 100)
                              :state)
                      p0 (data/sign-pointer priv {:pointer/authority pub
                                                  :pointer/subnet sub
                                                  :pointer/path path
                                                  :pointer/seq 1
                                                  :pointer/target (:blob/cid b0)
                                                  :pointer/proof {:proof/type :self}})
                      r0 (data/apply-pointer st0 p0 nil)]
                  (loop [rem ops-seq
                         st (:state r0)
                         seq-num 1
                         anchor-cid (:blob/cid b0)
                         prev-cid (:blob/cid b0)
                         depth 0
                         chain-cids [(:blob/cid b0)]
                         blob-idx 2]
                    (if (empty? rem)
                      (every? #(pos? (long (get-in st [:blobs :entries % :pins] 0))) chain-cids)
                      (let [op (first rem)
                            nb (mk-blob blob-idx)
                            st-b (:state (data/put-data-blob st nb (+ 100 blob-idx)))
                            ncid (:blob/cid nb)
                            next-seq (inc seq-num)]
                        (case op
                          :swap
                          (let [next-depth (inc depth)
                                pd (data/sign-pointer priv {:pointer/authority pub
                                                            :pointer/subnet sub
                                                            :pointer/path path
                                                            :pointer/seq next-seq
                                                            :pointer/target ncid
                                                            :pointer/mode :delta
                                                            :pointer/prev-cid prev-cid
                                                            :pointer/anchor-cid anchor-cid
                                                            :pointer/chain-depth next-depth
                                                            :pointer/proof {:proof/type :self}})
                                res (data/apply-pointer st-b pd nil)]
                            (if (> next-depth delta/max-delta-depth)
                              (and (false? (:applied? res))
                                   (recur (rest rem) st-b seq-num anchor-cid prev-cid depth chain-cids (inc blob-idx)))
                              (let [st' (:state res)
                                    chain' (conj chain-cids ncid)]
                                (and (true? (:applied? res))
                                     (every? #(pos? (long (get-in st' [:blobs :entries % :pins] 0))) chain')
                                     (recur (rest rem) st' next-seq anchor-cid ncid next-depth chain' (inc blob-idx))))))

                          :stale-swap
                          (let [bad-prev (apply str (repeat 64 "e"))
                                pd-bad (data/sign-pointer priv {:pointer/authority pub
                                                                :pointer/subnet sub
                                                                :pointer/path path
                                                                :pointer/seq next-seq
                                                                :pointer/target ncid
                                                                :pointer/mode :delta
                                                                :pointer/prev-cid bad-prev
                                                                :pointer/anchor-cid anchor-cid
                                                                :pointer/chain-depth (inc depth)
                                                                :pointer/proof {:proof/type :self}})
                                res (data/apply-pointer st-b pd-bad nil)]
                            (and (false? (:applied? res))
                                 (= :delta-prev-mismatch (:error res))
                                 (recur (rest rem) st-b seq-num anchor-cid prev-cid depth chain-cids (inc blob-idx))))

                          :reset
                          (let [pf (data/sign-pointer priv {:pointer/authority pub
                                                            :pointer/subnet sub
                                                            :pointer/path path
                                                            :pointer/seq next-seq
                                                            :pointer/target ncid
                                                            :pointer/proof {:proof/type :self}})
                                res (data/apply-pointer st-b pf nil)
                                st' (:state res)
                                old-pinned-zero? (every? #(zero? (long (get-in st' [:blobs :entries % :pins] 0))) chain-cids)]
                            (and (true? (:applied? res))
                                 (= 1 (long (get-in st' [:blobs :entries ncid :pins] 0)))
                                 old-pinned-zero?
                                 (nil? (get-in st' [:pointer-chains [sub path]]))
                                 (recur (rest rem) st' next-seq ncid ncid 0 [ncid] (inc blob-idx)))))))))))

;; =============================================================================
;; Gate 4 & Gate 5: Warm/Cold Reconstruction, Fail-Closed Security & `auto` Policy
;; =============================================================================

(deftest gate4-warm-cold-reconstruction-and-fail-closed-test
  (testing "storage pack/unpack delta chain works warm (1 RTT) & cold, and rejects cycles/non-full anchors/tampering"
    (let [{:keys [priv pub]} (make-kp)
          base-doc {:settings {:theme "dark" :font 13}
                    :roster (vec (map #(str "node-" %) (range 120)))
                    :notes (apply str (repeat 200 "state-payload-"))}
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "work"
                                            :seq 1 :mode :full :state-data base-doc})
          doc1 (assoc-in base-doc [:settings :font] 15)
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "work"
                                            :mode :delta :state-data doc1 :prev-state base-doc
                                            :prev-pointer (:pointer r0) :base-bytes (fressian/count-bytes (:blob/bytes (:blob r0)))})
          doc2 (-> doc1 (update :roster conj "node-extra") (assoc-in [:settings :theme] "light"))
          r2 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "work"
                                            :mode :delta :state-data doc2 :prev-state doc1
                                            :prev-pointer (:pointer r1)
                                            :chain-bytes (:chain-bytes r1)
                                            :base-bytes (:base-bytes r1)})
          blobs {(:cid r0) (:blob r0) (:cid r1) (:blob r1) (:cid r2) (:blob r2)}]
      (is (= :full (:mode r0)))
      (is (= :delta (:mode r1)))
      (is (= :delta (:mode r2)))
      ;; Delta blob is much smaller than full base blob!
      (is (< (fressian/count-bytes (:blob/bytes (:blob r1))) (/ (fressian/count-bytes (:blob/bytes (:blob r0))) 10)))

      ;; Cold walk-back B_0 -> D_1 -> D_2 reconstructs exact doc2
      (let [cold (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer (:pointer r2) :blobs-by-cid blobs})]
        (is (true? (:ok? cold)))
        (is (= doc2 (:data cold)))
        (is (= 3 (:seq cold)))
        (is (= 2 (:hops cold))))

      ;; Warm 1-RTT fast path reconstructs from cached doc1 + ONLY D_2 blob (without B_0/D_1!)
      (let [warm (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer (:pointer r2)
                                              :blobs-by-cid {(:cid r2) (:blob r2)}
                                              :cached-entry {:cid (:cid r1) :data doc1}})]
        (is (true? (:ok? warm)))
        (is (= doc2 (:data warm)))
        (is (= 1 (:hops warm))))

      ;; Missing ancestor fails closed
      (let [miss (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer (:pointer r2)
                                              :blobs-by-cid {(:cid r2) (:blob r2) (:cid r1) (:blob r1)}})]
        (is (false? (:ok? miss)))
        (is (= :missing-delta-ancestor (:error miss))))

      ;; Non-full anchor at B_0 fails closed (:delta-anchor-not-full)
      (let [bad-anchor-ptr (data/sign-pointer priv {:pointer/authority pub
                                                    :pointer/subnet "devnet"
                                                    :pointer/path (str "storage/" pub "/work")
                                                    :pointer/seq 2
                                                    :pointer/target (:cid r1)
                                                    :pointer/mode :delta
                                                    :pointer/prev-cid (:cid r1)
                                                    :pointer/anchor-cid (:cid r1)
                                                    :pointer/chain-depth 1
                                                    :pointer/proof {:proof/type :self}})
            res-anc (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer bad-anchor-ptr :blobs-by-cid blobs})]
        (is (false? (:ok? res-anc)))
        (is (= :delta-anchor-not-full (:error res-anc)))))))

(deftest gate5-auto-compaction-thresholds-test
  (testing "--mode auto selects :delta for small mutations, falls back to :full on high churn, depth 16, or 2.0x chain bytes"
    (let [{:keys [priv pub]} (make-kp)
          base-map (into {} (for [i (range 80)] [(keyword (str "k" i)) (str "val-" i "-long-payload")]))
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                            :seq 1 :mode :auto :state-data base-map})
          _ (is (= :full (:mode r0)))
          ;; Small change -> :delta
          doc1 (assoc base-map :k0 "updated")
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                            :mode :auto :state-data doc1 :prev-state base-map
                                            :prev-pointer (:pointer r0)
                                            :base-bytes (fressian/count-bytes (:blob/bytes (:blob r0)))})
          _ (is (= :delta (:mode r1)))
          ;; 100% churn (delta >= 0.75 * full) -> compacts back to :full
          all-changed (into {} (for [i (range 80)] [(keyword (str "n" i)) (str "replaced-" i)]))
          r-churn (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                                 :mode :auto :state-data all-changed :prev-state doc1
                                                 :prev-pointer (:pointer r1)
                                                 :base-bytes (:base-bytes r1)
                                                 :chain-bytes (:chain-bytes r1)})
          _ (is (= :full (:mode r-churn)))
          ;; Depth == 16 -> compacts back to :full
          p16 (assoc (:pointer r1) :pointer/chain-depth delta/max-delta-depth)
          r-depth (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                                 :mode :auto :state-data (assoc doc1 :k1 "x") :prev-state doc1
                                                 :prev-pointer p16
                                                 :base-bytes (:base-bytes r1)
                                                 :chain-bytes (:chain-bytes r1)})
          _ (is (= :full (:mode r-depth)))
          ;; Chain bytes >= 2.0 * base -> compacts back to :full
          r-bytes (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                                 :mode :auto :state-data (assoc doc1 :k2 "y") :prev-state doc1
                                                 :prev-pointer (:pointer r1)
                                                 :base-bytes (:base-bytes r1)
                                                 :chain-bytes (* 2 (:base-bytes r1))})]
      (is (= :full (:mode r-bytes))))))

;; =============================================================================
;; Gate 6: Light-Node `storage-put` / `storage-get` End-to-End, CLI & Persistence
;; =============================================================================

(deftest gate6-light-node-storage-delta-e2e-cli-and-persistence-test
  (testing "CLI parses --mode, light-node runs reset -> swap -> storage-get -> sanitize -> cold cache hydrate"
    (is (some #{"--mode"} cli/known-command-flags))
    (let [parsed (:cmd-map (cli/parse-cli-command ["put" "--slot" "s1" "--mode" "swap" "--data" "{:a 1}"]))]
      (is (= "storage-put" (get parsed "cmd")))
      (is (= "swap" (get parsed "mode"))))
    (let [{:keys [priv pub]} (make-kp)
          st0 {:pubkey pub :subnet-id "devnet" :balance 50000 :economy-enabled? true}
          big-doc {:cfg (apply str (repeat 250 "config-")) :count 1 :tags #{"init"}}
          prep0 (hub-dispatch/prepare-storage-put st0 {"cmd" "storage-put" "slot" "cfg" "mode" "reset" "data" big-doc "burn" 0} priv "devnet")
          _ (is (true? (:ok? prep0)))
          com0 (hub-storage/commit-storage-put-outcome st0 (:publish-intent prep0) {:ok? true :endpoints ["https://ns1.bitecho.org"]})
          _ (is (true? (:ok? com0)))
          st1 (:state com0)
          ;; Swap! move on the same slot without needing explicit :seq
          doc2 (assoc big-doc :count 2)
          prep1 (hub-dispatch/prepare-storage-put st1 {"cmd" "storage-put" "slot" "cfg" "mode" "swap" "data" doc2 "burn" 0} priv "devnet")
          _ (is (true? (:ok? prep1)))
          _ (is (= :delta (get-in prep1 [:publish-intent :mode])))
          com1 (hub-storage/commit-storage-put-outcome st1 (:publish-intent prep1) {:ok? true :endpoints ["https://ns1.bitecho.org"]})
          _ (is (true? (:ok? com1)))
          st2 (:state com1)
          ;; Simulate cold cache hydration after strip-sensitive-keys drops inline blobs & read-cache
          st-persisted (hub-pers/strip-sensitive-keys st2)
          _ (is (empty? (:storage-blobs st-persisted)))
          _ (is (nil? (:storage-read-cache st-persisted)))
          needed-cids (cache/resolve-read-chain-cids st-persisted "storage-get" {"cmd" "storage-get" "slot" "cfg" "subnet_id" "devnet"})
          _ (is (= 2 (count needed-cids)))
          ;; Inject hydrated chain blobs (simulating Tier-2 disk cache load) and verify exec-storage-get!
          b0-cid (get-in com0 [:response "cid"])
          b1-cid (get-in com1 [:response "cid"])
          st-hyd (-> st-persisted
                     (cache/inject-hydrated-blob b0-cid (get-in st2 [:storage-blobs b0-cid]))
                     (cache/inject-hydrated-blob b1-cid (get-in st2 [:storage-blobs b1-cid])))
          get-res (hub-dispatch/handle-command st-hyd {"cmd" "storage-get" "slot" "cfg" "subnet_id" "devnet"} priv)]
      (is (true? (get-in get-res [:response "ok"])))
      (is (= doc2 (get-in get-res [:response "data"])))
      ;; normalize-artifact-pointer preserves BIP-035 optional scalar fields cleanly
      (let [norm-v2 (core-infra/normalize-artifact-pointer (get-in com1 [:response "pointer"]))]
        (is (= :delta (:pointer/mode norm-v2)))
        (is (= 1 (:pointer/chain-depth norm-v2)))
        (is (= b0-cid (:pointer/anchor-cid norm-v2))))
      ;; Live BIP-034 clj-datalog read-index tracks delta scalars on swap! and retracts on reset!
      (let [idx-delta (first (read-index/query-pointers (:read-index st2) {:kind :storage :subnet "devnet"}))
            prep-rst (hub-dispatch/prepare-storage-put st2 {"cmd" "storage-put" "slot" "cfg" "mode" "reset" "data" (assoc doc2 :count 3) "burn" 0} priv "devnet")
            com-rst (hub-storage/commit-storage-put-outcome st2 (:publish-intent prep-rst) {:ok? true :endpoints ["https://ns1.bitecho.org"]})
            st3 (:state com-rst)
            idx-full (first (read-index/query-pointers (:read-index st3) {:kind :storage :subnet "devnet"}))]
        (is (= :delta (:pointer/mode idx-delta)))
        (is (= b0-cid (:pointer/anchor-cid idx-delta)))
        (is (= 1 (:pointer/chain-depth idx-delta)))
        (is (= b1-cid (:pointer/target-cid idx-delta)))
        (is (nil? (:pointer/mode idx-full)))
        (is (nil? (:pointer/anchor-cid idx-full)))
        (is (nil? (:pointer/chain-depth idx-full)))))))

;; =============================================================================
;; Round 2 Adversarial Fixes Regression Tests (1C / 4H / 2M / 2L)
;; =============================================================================

(deftest round2-adversarial-fixes-regression-test
  (testing "C1/H1/H2/H3/H4/M1/M2/L2 fixes hold cleanly across JVM and CLJS"
    (let [{:keys [priv pub]} (make-kp)
          st0 {:pubkey pub :subnet-id "devnet" :balance 50000 :economy-enabled? true}
          ;; C1: failed commit-storage-put-outcome returns integer seq, never fn object
          prep-fail (hub-dispatch/prepare-storage-put st0 {"cmd" "storage-put" "slot" "err" "mode" "reset" "data" {:x 1} "burn" 0} priv "devnet")
          com-fail (hub-storage/commit-storage-put-outcome st0 (:publish-intent prep-fail) {:ok? false :status 503 :error "unavailable"})]
      (is (false? (:ok? com-fail)))
      (is (integer? (get-in com-fail [:response "seq"])))
      (is (= 1 (get-in com-fail [:response "seq"]))))

    ;; H1: Same-CID reset! keeps pin count at 1 without leaking, and delta cycle rejects duplicate CID
    (let [{:keys [priv pub]} (make-kp)
          mk-blob (fn [seed]
                    (data/make-blob (basalt/hex->bytes (str "0" seed (apply str (repeat 62 "a")))) "application/octet-stream"))
          b-a (mk-blob 1)
          b-b (mk-blob 2)
          b-c (mk-blob 3)
          cid-a (:blob/cid b-a)
          cid-b (:blob/cid b-b)
          cid-c (:blob/cid b-c)
          st-init (-> (data/init-data-state {:max-unpinned-bytes 0 :max-hot-bytes 1000000})
                      (data/put-data-blob b-a 100) :state
                      (data/put-data-blob b-b 101) :state
                      (data/put-data-blob b-c 102) :state)
          mk-ptr (fn [m] (data/sign-pointer priv (merge {:pointer/authority pub
                                                         :pointer/subnet "devnet"
                                                         :pointer/path (str "storage/" pub "/pins")
                                                         :pointer/proof {:proof/type :self}} m)))
          s1 (:state (data/apply-pointer st-init (mk-ptr {:pointer/seq 1 :pointer/target cid-a}) nil))
          _ (is (= 1 (get-in s1 [:blobs :entries cid-a :pins])))
          ;; Same-CID reset! must keep pin count = 1 (zero leak)
          s2 (:state (data/apply-pointer s1 (mk-ptr {:pointer/seq 2 :pointer/target cid-a}) nil))
          _ (is (= 1 (get-in s2 [:blobs :entries cid-a :pins])))
          ;; Replace with cid-b -> cid-a completely unpinned/evicted!
          s3 (:state (data/apply-pointer s2 (mk-ptr {:pointer/seq 3 :pointer/target cid-b}) nil))
          _ (is (zero? (long (get-in s3 [:blobs :entries cid-a :pins] 0))))
          _ (is (= 1 (get-in s3 [:blobs :entries cid-b :pins])))
          ;; Delta hop cid-b -> cid-c, then attempt cyclic delta -> cid-b fails closed
          s4 (:state (data/apply-pointer s3 (mk-ptr {:pointer/seq 4
                                                     :pointer/target cid-c
                                                     :pointer/mode :delta
                                                     :pointer/prev-cid cid-b
                                                     :pointer/anchor-cid cid-b
                                                     :pointer/chain-depth 1})
                                         nil))
          cyc-res (data/apply-pointer s4 (mk-ptr {:pointer/seq 5
                                                  :pointer/target cid-b
                                                  :pointer/mode :delta
                                                  :pointer/prev-cid cid-c
                                                  :pointer/anchor-cid cid-b
                                                  :pointer/chain-depth 2})
                                      nil)]
      (is (false? (:ok? cyc-res)))
      (is (= :delta-cycle-detected (:error cyc-res))))

    ;; H2: :storage-read-cache is listed in canonical root/forbidden-persistence-keys
    (is (contains? root/forbidden-persistence-keys :storage-read-cache))

    ;; H3 & L2: unpack-delta-chain handles uppercase hex pointer fields & {:ok? false} user state maps
    (let [{:keys [priv pub]} (make-kp)
          base-state {:ok? false :error :user-domain-status :payload (apply str (repeat 120 "u-"))}
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "okfalse"
                                            :seq 1 :mode :full :state-data base-state})
          next-state (assoc base-state :extra 42)
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "okfalse"
                                            :mode :delta :state-data next-state :prev-state base-state
                                            :prev-pointer (:pointer r0)
                                            :base-bytes (fressian/count-bytes (:blob/bytes (:blob r0)))})
          ptr-upper (update (:pointer r1) :pointer/anchor-cid str/upper-case)
          unpacked (storage/unpack-delta-chain {:privkey priv :pubkey pub
                                                :pointer ptr-upper
                                                :blobs-by-cid {(:cid r0) (:blob r0) (:cid r1) (:blob r1)}})]
      (is (true? (:ok? unpacked)))
      (is (= next-state (:data unpacked))))

    ;; H4: cache/resolve-read-chain-cids resolves missing chain CIDs for cold storage-put swap/auto
    (let [{:keys [priv pub]} (make-kp)
          st0 {:pubkey pub :subnet-id "devnet" :balance 50000 :economy-enabled? true}
          big-doc {:cfg (apply str (repeat 200 "z-")) :v 1}
          p0 (hub-dispatch/prepare-storage-put st0 {"cmd" "storage-put" "slot" "cold" "mode" "reset" "data" big-doc "burn" 0} priv "devnet")
          st1 (:state (hub-storage/commit-storage-put-outcome st0 (:publish-intent p0) {:ok? true :endpoints ["https://ns1.bitecho.org"]}))
          st-cold (hub-pers/strip-sensitive-keys st1)]
      (is (= [(:cid (:publish-intent p0))]
             (cache/resolve-read-chain-cids st-cold "storage-put" {"cmd" "storage-put" "slot" "cold" "mode" "swap" "subnet_id" "devnet"})))
      (is (= [(:cid (:publish-intent p0))]
             (cache/resolve-read-chain-cids st-cold "storage-put" {"cmd" "storage-put" "slot" "cold" "mode" "auto" "subnet_id" "devnet"})))
      (is (empty? (cache/resolve-read-chain-cids st-cold "storage-put" {"cmd" "storage-put" "slot" "cold" "mode" "reset" "subnet_id" "devnet"}))))

    ;; M1 & L3: handle-wire-payload rejects non-numeric wire chain-depth cleanly and prunes obsolete blobs on full reset
    (let [{:keys [priv pub]} (make-kp)
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "rep"
                                            :seq 1 :mode :full :state-data {:step 1 :buf (apply str (repeat 150 "r"))}})
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "rep"
                                            :seq 2 :mode :full :state-data {:step 2 :buf (apply str (repeat 150 "q"))}})
          hdr {:protocol-version 1
               :wire-format "fressian-v1"
               :bitecho/type :storage-replicate
               :type :storage-replicate
               :subnet-id "devnet"
               :sender pub}
          bad-msg (assoc hdr
                         :path (:pointer/path (:pointer r0))
                         :blob (:blob r0)
                         :pointer (assoc (:pointer r0)
                                         :pointer/mode :delta
                                         "chain-depth" "not-a-num"))
          bad-res (hub-dispatch/handle-wire-payload {:pubkey pub :subnet-id "devnet"} bad-msg priv)
          _ (is (= 1 (get-in bad-res [:state :diagnostics :replication-rejected])))
          ok-msg1 (assoc hdr :path (:pointer/path (:pointer r0)) :blob (:blob r0) :pointer (:pointer r0))
          s-rep1 (:state (hub-dispatch/handle-wire-payload {:pubkey pub :subnet-id "devnet"} ok-msg1 priv))
          _ (is (some? (get-in s-rep1 [:storage-blobs (:cid r0)])))
          ok-msg2 (assoc hdr :path (:pointer/path (:pointer r1)) :blob (:blob r1) :pointer (:pointer r1))
          s-rep2 (:state (hub-dispatch/handle-wire-payload s-rep1 ok-msg2 priv))]
      (is (nil? (get-in s-rep2 [:storage-blobs (:cid r0)])))
      (is (nil? (get-in s-rep2 [:blobs (:cid r0)])))
      (is (some? (get-in s-rep2 [:storage-blobs (:cid r1)]))))

    ;; L4 & L7: omitted base-bytes/chain-bytes accounting in :delta and specific swap error propagation
    (let [{:keys [priv pub]} (make-kp)
          base-doc {:buf (apply str (repeat 200 "l")) :v 1}
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "l4"
                                            :seq 1 :mode :full :state-data base-doc})
          r1-no-hints (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "l4"
                                                     :mode :delta :state-data (assoc base-doc :v 2)
                                                     :prev-state base-doc :prev-pointer (:pointer r0)})
          b0-len (fressian/count-bytes (:blob/bytes (:blob r0)))
          d1-len (fressian/count-bytes (:blob/bytes (:blob r1-no-hints)))]
      (is (= b0-len (:base-bytes r1-no-hints)))
      (is (= (+ b0-len d1-len) (:chain-bytes r1-no-hints)))
      ;; Missing B0 blob when swapping propagates :missing-delta-ancestor instead of :missing-delta-base
      (let [st-broken {:pubkey pub
                       :subnet-id "devnet"
                       :balance 50000
                       :economy-enabled? true
                       :storage-pointers {["devnet" (str "storage/" pub "/l4")] (:pointer r0)}
                       :storage-min-seqs {["devnet" (str "storage/" pub "/l4")] 1}}
            prep-err (hub-dispatch/prepare-storage-put st-broken
                                                       {"cmd" "storage-put" "slot" "l4" "mode" "swap"
                                                        "data" (assoc base-doc :v 3) "burn" 0}
                                                       priv "devnet")]
        (is (false? (:ok? prep-err)))
        (is (= "missing-delta-ancestor" (get-in prep-err [:response "error"])))))

    ;; M2: >8-entry maps/sets with non-atomic values use fressian/canonical-compare identically across construction order
    (let [entries (for [i (range 16)] [{:id i :tag (str "k" (- 16 i))} {:v i}])
          m-fwd (into {} entries)
          m-rev (into {} (reverse entries))
          target {:nested #{{:z 1 :a 2} {:m 3 :b 4}} :ok true}
          ops1 (delta/diff-values m-fwd (assoc m-fwd {:id 99 :tag "new"} target))
          ops2 (delta/diff-values m-rev (assoc m-rev {:id 99 :tag "new"} target))]
      (is (= ops1 ops2)))))

