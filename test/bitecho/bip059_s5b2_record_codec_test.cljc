(ns bitecho.bip059-s5b2-record-codec-test
  "BIP-059-S5b-2 Phase 1 Strict-TDD Suite:
   - Pure Sans-IO `bitecho.core.record-codec` (`:pointer/*` <-> `:record/put` adapter,
     `sign-record-pointer`, `effective-retention-policy`).
   - Explicit `Prism 147` assertion: `:pointer/retention-policy` / `:retention-policy`
     is NEVER injected into v1 signed `canonical-pointer-map` bytes.
   - Explicit `:leader-term` emission (N/N-1 safe with `924152e`/`e658f4e` readers),
     `data/verify-pointer` + `record/apply-record` roundtrip, and `clojure.test.check`
     roundtrip & ordering invariants (omitted `:leader-term` never beats a higher term).
   - Purity & SCI-split checks (`core/record.cljc` remains crypto-free)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private cid-a (apply str (repeat 64 "a")))
(def ^:private cid-b (apply str (repeat 64 "b")))
(def ^:private subnet-id "bitecho.org/dev")

(defn- kp-from-seed
  [b]
  (let [seed #?(:clj (let [bs (byte-array 32)]
                       (dotimes [i 32] (aset bs i (unchecked-byte (mod (+ b (* i 17)) 256))))
                       bs)
                :cljs (let [bs (js/Uint8Array. 32)]
                        (dotimes [i 32] (aset bs i (mod (+ b (* i 17)) 256)))
                        bs))
        kp (crypto/generate-keypair seed)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(deftest sign-record-pointer-retention-exclusion-and-verify-test
  (let [kp (kp-from-seed 19)]
    (testing "Prism 147: :pointer/retention-policy is NEVER injected into v1 signed canonical bytes"
      (let [base {:pointer/authority (:pub-hex kp)
                  :pointer/subnet subnet-id
                  :pointer/path "plans/test.edn"
                  :pointer/seq 3
                  :pointer/target cid-a
                  :pointer/leader-term 2
                  :pointer/proof {:proof/type :self}}
            with-ret (assoc base :pointer/retention-policy :retention/archive
                            :retention-policy :retention/archive)
            r1 (rc/sign-record-pointer (:private kp) base)
            r2 (rc/sign-record-pointer (:private kp) with-ret)
            canon1 (data/canonical-pointer-map (:pointer r1))
            canon2 (data/canonical-pointer-map (:pointer r2))]
        (is (true? (:ok? r1)))
        (is (true? (:ok? r2)))
        (is (not (contains? canon1 :pointer/retention-policy)))
        (is (not (contains? canon2 :pointer/retention-policy)))
        (is (not (contains? (:pointer r2) :pointer/retention-policy)))
        (is (= canon1 canon2))
        (is (= (:pointer/sig (:pointer r1)) (:pointer/sig (:pointer r2))))
        (is (true? (:ok? (data/verify-pointer (:pointer r1)))))
        (is (true? (:ok? (data/verify-pointer (:pointer r2)))))))

    (testing "Explicit :pointer/leader-term defaults to 0 and rejects negative/non-integer values"
      (let [no-term {:pointer/authority (:pub-hex kp)
                     :pointer/subnet subnet-id
                     :pointer/path "plans/no-term.edn"
                     :pointer/seq 1
                     :pointer/target cid-a
                     :pointer/proof {:proof/type :self}}
            r-def (rc/sign-record-pointer (:private kp) no-term)
            r-opt (rc/sign-record-pointer (:private kp) no-term {:leader-term 4})
            r-neg (rc/sign-record-pointer (:private kp) (assoc no-term :pointer/leader-term -1))
            r-str (rc/sign-record-pointer (:private kp) no-term {:leader-term "4"})]
        (is (true? (:ok? r-def)))
        (is (= 0 (get-in r-def [:pointer :pointer/leader-term])))
        (is (true? (:ok? (data/verify-pointer (:pointer r-def)))))
        (is (true? (:ok? r-opt)))
        (is (= 4 (get-in r-opt [:pointer :pointer/leader-term])))
        (is (false? (:ok? r-neg)))
        (is (= :invalid-leader-term (:error r-neg)))
        (is (false? (:ok? r-str)))
        (is (= :invalid-leader-term (:error r-str)))))

    (testing "Durable subnet policy strictly governs effective-retention-policy"
      (is (= :retention/archive (rc/effective-retention-policy :retention/archive :retention/latest)))
      (is (= :retention/latest (rc/effective-retention-policy :retention/latest :retention/archive)))
      (is (= :retention/archive (rc/effective-retention-policy nil :retention/archive)))
      (is (= :retention/latest (rc/effective-retention-policy nil :invalid-policy))))))

(deftest pointer-record-put-roundtrip-and-validation-test
  (let [kp (kp-from-seed 29)]
    (testing ":full, :delta, and tombstone roundtrip losslessly between :pointer/* and :record/put"
      (let [full-ptr {:pointer/authority (:pub-hex kp)
                      :pointer/subnet subnet-id
                      :pointer/path "docs/readme.md"
                      :pointer/seq 5
                      :pointer/target cid-a
                      :pointer/leader-term 2
                      :pointer/mode :full
                      :pointer/expires 500
                      :pointer/issued-epoch 10
                      :pointer/expires-epoch 20
                      :pointer/proof {:proof/type :self}}
            delta-ptr {:pointer/authority (:pub-hex kp)
                       :pointer/subnet subnet-id
                       :pointer/path "docs/readme.md"
                       :pointer/seq 6
                       :pointer/target cid-b
                       :pointer/mode :delta
                       :pointer/prev-cid cid-a
                       :pointer/anchor-cid cid-a
                       :pointer/chain-depth 1
                       :pointer/leader-term 2
                       :pointer/proof {:proof/type :self}}
            tomb-ptr {:pointer/authority (:pub-hex kp)
                      :pointer/subnet subnet-id
                      :pointer/path "docs/readme.md"
                      :pointer/seq 7
                      :pointer/target nil
                      :pointer/leader-term 3
                      :pointer/proof {:proof/type :self}}]
        (doseq [p [full-ptr delta-ptr tomb-ptr]]
          (let [to-res (rc/pointer->record-put p {:retention-policy :retention/archive})
                _ (is (true? (:ok? to-res)))
                rp (:record-put to-res)
                back-res (rc/record-put->pointer rp)
                _ (is (true? (:ok? back-res)))
                back (:pointer back-res)]
            (is (= :retention/archive (:retention-policy rp)))
            (is (not (contains? back :pointer/retention-policy)))
            (is (= (:pointer/subnet p) (:pointer/subnet back)))
            (is (= (:pointer/path p) (:pointer/path back)))
            (is (= (:pointer/seq p) (:pointer/seq back)))
            (is (= (:pointer/target p) (:pointer/target back)))
            (is (= (or (:pointer/mode p) :full) (:pointer/mode back)))
            (is (= (:pointer/leader-term p) (:pointer/leader-term back)))
            (when (= :delta (:pointer/mode p))
              (is (= (:pointer/prev-cid p) (:pointer/prev-cid back)))
              (is (= (:pointer/anchor-cid p) (:pointer/anchor-cid back)))
              (is (= (:pointer/chain-depth p) (:pointer/chain-depth back))))))))

    (testing "Invalid path, mode, retention-policy, or leader-term fail closed"
      (is (false? (:ok? (rc/sign-record-pointer (:private kp)
                                                {:pointer/authority (:pub-hex kp)
                                                 :pointer/subnet subnet-id
                                                 :pointer/path "../escape"
                                                 :pointer/seq 1
                                                 :pointer/target cid-a}))))
      (is (= :invalid-record-mode
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid cid-a :mode :put}))))
      (is (= :invalid-retention-policy
             (:error (rc/pointer->record-put {:pointer/subnet subnet-id :pointer/path "a/b"
                                              :pointer/seq 1 :pointer/target cid-a}
                                             {:retention-policy :forever}))))
      (is (= :invalid-pointer-numeric-field
             (:error (rc/pointer->record-put {:pointer/subnet subnet-id :pointer/path "a/b"
                                              :pointer/seq 1 :pointer/target cid-a
                                              :size-bytes "not-an-int"}))))
      (is (= :invalid-pointer-numeric-field
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid cid-a :expires "soon"}))))
      (is (= :invalid-pointer-target
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid 12345}))))
      (is (= :invalid-pointer-authority
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid cid-a :authority "not-a-principal"}))))
      (is (= :invalid-pointer-prev-cid
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 2
                                              :target-cid cid-a :mode :delta
                                              :prev-cid "short" :anchor-cid cid-a :chain-depth 1})))))))

(deftest prop-record-codec-roundtrip-and-term-ordering-test
  (let [kp (kp-from-seed 37)]
    (testing "test.check: sign-record-pointer -> verify -> apply-record & omitted leader-term never beats higher term"
      (let [res (tc/quick-check
                 30
                 (prop/for-all [low-seq (gen/choose 1 100)
                                hi-term (gen/choose 1 20)
                                hi-seq (gen/choose 1 50)]
                               (let [p-hi {:pointer/authority (:pub-hex kp)
                                           :pointer/subnet subnet-id
                                           :pointer/path "prop/key"
                                           :pointer/seq hi-seq
                                           :pointer/target cid-a
                                           :pointer/leader-term hi-term
                                           :pointer/proof {:proof/type :self}}
                                     p-omitted {:pointer/authority (:pub-hex kp)
                                                :pointer/subnet subnet-id
                                                :pointer/path "prop/key"
                                                :pointer/seq (+ hi-seq low-seq)
                                                :pointer/target cid-b
                                                :pointer/proof {:proof/type :self}}
                                     s-hi (rc/sign-record-pointer (:private kp) p-hi)
                                     s-om (rc/sign-record-pointer (:private kp) p-omitted)
                                     t0 (record/init-record-table)
                                     a1 (record/apply-record t0 (:pointer s-hi) {:principal-type :leader})
                                     a2 (record/apply-record (:table a1) (:pointer s-om) {:principal-type :leader})
                                     n-hi (:record (record/normalize-record (:pointer s-hi)))
                                     n-om (:record (record/normalize-record (:pointer s-om)))]
                                 (and (:ok? s-hi)
                                      (:ok? s-om)
                                      (true? (:ok? (data/verify-pointer (:pointer s-hi))))
                                      (true? (:ok? (data/verify-pointer (:pointer s-om))))
                                      (= 0 (:pointer/leader-term (:pointer s-om)))
                                      (= :advance (record/compare-record-order n-om n-hi {:principal-type :leader}))
                                      (= :stale (record/compare-record-order n-hi n-om {:principal-type :leader}))
                                      (true? (:applied? a1))
                                      (true? (:stale? a2))))))]
        (is (:pass? res) (pr-str res))))))

#?(:clj
   (deftest record-codec-purity-and-leaf-test
     (testing "record_codec.cljc stays pure Sans-IO and core/record.cljc remains crypto-free"
       (let [codec-src (slurp (io/file "src/bitecho/core/record_codec.cljc"))
             leaf-src (slurp (io/file "src/bitecho/core/record.cljc"))]
         (is (not (re-find #"\(atom\b" codec-src)))
         (is (not (re-find #"System/currentTimeMillis|js/Date\.now" codec-src)))
         (is (not (re-find #"update-in .* :diagnostics" codec-src)))
         (is (not (re-find #"sci\.core|edamame\.core|bitecho\.economy\.puzzle" codec-src)))
         (is (not (re-find #"bitecho\.crypto" leaf-src)))
         (is (= 1 (count (re-seq #"\(long\s+[a-zA-Z(]" codec-src))))
         (let [subnet-src (slurp (io/file "src/bitecho/core/subnet.cljc"))
               stray-sign-sites (->> (file-seq (io/file "src"))
                                     (filter #(let [norm-path (.replace (.getPath ^java.io.File %) "\\" "/")]
                                                (and (.isFile ^java.io.File %)
                                                     (not= norm-path "src/bitecho/core/record_codec.cljc")
                                                     (re-find #"\.cljc?s?$" (.getName ^java.io.File %)))))
                                     (filter #(re-find #"data/sign-pointer\b" (slurp %)))
                                     (map #(.getPath ^java.io.File %))
                                     vec)]
           (is (not (re-find #"Invalid record pointer" subnet-src)))
           (is (empty? stray-sign-sites) (pr-str stray-sign-sites)))))))
