(ns bitecho.bip059-s5b3-tracker-marker-test
  "BIP-059-S5b-3 TDD invariants:
   - Ed25519, ML-DSA-65, and Hybrid Ed25519+ML-DSA-65 `sign-epoch-marker` roundtrips
     against `fold-actor-logs` under strict pinned-pubkey verification.
   - Forgery, authority mismatch, Era-0 digest tampering, hybrid binding tampering,
     and future `cutover-chain-epoch` fail closed with counted diagnostics.
   - Pure `mint-actor-epoch-marker` preserves Era-0 events verbatim and rejects invalid
     logs, backdated cutovers, future epochs, non-integer timestamps, and existing Era-1 events.
   - Property check: mixed-era fold across Ed25519 + ML-DSA-65 + Hybrid + Era-0 actors is
     byte-identical across random actor-log and event permutations.
   - JVM `tracker-fold/parse-args` parses `--finalized-epoch`, `--max-chain-epoch`,
     and `--prev-marker-epochs` strictly (fail-closed on missing/malformed inputs)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.index.tracker :as tracker]
            #?(:clj [bitecho.shell.tracker-fold :as tracker-fold])
            [clojure.edn :as edn]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- permute-vec
  [xs swaps]
  (let [n (count xs)]
    (if (<= n 1)
      (vec xs)
      (loop [v (vec xs)
             idx 0
             ss swaps]
        (if (or (empty? ss) (>= idx (dec n)))
          v
          (let [j (+ idx (mod (Math/abs (long (first ss))) (- n idx)))
                a (nth v idx)
                b (nth v j)]
            (recur (-> v (assoc idx b) (assoc j a)) (inc idx) (rest ss))))))))

(defn- make-era0-events
  [prefix item-id base-ts]
  [{:event-id (str prefix "-pre-1")
    :ts-ms base-ts
    :op :upsert
    :item-id item-id
    :fields {:title (str "Init " item-id) :state :open}}])

(deftest s5b3-pqc-epoch-marker-roundtrips-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        ed-kp (crypto/generate-keypair)
        ed-pk (fressian/bytes->hex (:public ed-kp))
        ed-sk (:private ed-kp)
        dsa-kp (pqc/mldsa65-keygen dsa-prov)
        dsa-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        hyb-ed (crypto/generate-keypair)
        hyb-ed-pk (fressian/bytes->hex (:public hyb-ed))
        hyb-ed-sk (:private hyb-ed)
        hyb-dsa (pqc/mldsa65-keygen dsa-prov)
        other-dsa (pqc/mldsa65-keygen dsa-prov)
        other-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key other-dsa)))]

    (testing "Ed25519 3-arity backwards-compatible roundtrip"
      (let [pre (make-era0-events "l" "ITEM-ED" 1000)
            post [{:event-id "l-post-1" :ts-ms 2000 :op :upsert :item-id "ITEM-ED"
                   :event-seq 1 :chain-epoch 505 :fields {:state :implementing}}]
            m (tracker/sign-epoch-marker ed-sk
                                         {:actor :lumen :authority ed-pk
                                          :marker-epoch 1 :cutover-ts-ms 1500
                                          :cutover-chain-epoch 500 :seq-start 1}
                                         pre)
            log {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 1
                 :epoch-marker m :events (into pre post)}
            res (tracker/fold-actor-logs [log] {:pinned-pubkeys {:lumen ed-pk} :finalized-epoch 510})]
        (is (= :ed25519 (:sig-alg m)))
        (is (empty? (:diagnostics res)))
        (is (= :implementing (:state (first (get-in res [:snapshot :items])))))))

    (testing "ML-DSA-65 marker derives echp1 authority, roundtrips strict pin, and rejects tampered digest/wrong pin"
      (let [pre (make-era0-events "v" "ITEM-PQC" 1000)
            post [{:event-id "v-post-1" :ts-ms 2000 :op :upsert :item-id "ITEM-PQC"
                   :event-seq 1 :chain-epoch 506 :fields {:state :review}}]
            m (tracker/sign-epoch-marker dsa-kp
                                         {:actor :vector :sig-alg :mldsa65
                                          :marker-epoch 1 :cutover-ts-ms 1500
                                          :cutover-chain-epoch 500 :seq-start 1}
                                         pre
                                         {:dsa-provider dsa-prov})
            log-raw {:schema "bitecho/tracker-actor-log-v1" :actor :vector :seq 1
                     :epoch-marker m :events (into pre post)}
            log (edn/read-string (pr-str log-raw))
            ok-res (tracker/fold-actor-logs [log] {:pinned-pubkeys {:vector dsa-pid} :finalized-epoch 510 :dsa-provider dsa-prov})
            bad-pin (tracker/fold-actor-logs [log] {:pinned-pubkeys {:vector other-pid} :finalized-epoch 510 :dsa-provider dsa-prov})
            bad-pre (assoc-in log [:events 0 :fields :title] "Tampered")
            bad-dig (tracker/fold-actor-logs [bad-pre] {:pinned-pubkeys {:vector dsa-pid} :finalized-epoch 510 :dsa-provider dsa-prov})
            bad-sig (assoc-in log [:epoch-marker :marker-epoch] 2)
            bad-sig-res (tracker/fold-actor-logs [bad-sig] {:pinned-pubkeys {:vector dsa-pid} :finalized-epoch 510 :dsa-provider dsa-prov})]
        (is (= :mldsa65 (:sig-alg m)))
        (is (= dsa-pid (:authority m)))
        (is (map? (:principal-proof m)))
        (is (string? (get-in m [:principal-proof :signer-pk])))
        (is (string? (get-in m [:principal-proof :sig])))
        (is (empty? (:diagnostics ok-res)))
        (is (= :review (:state (first (get-in ok-res [:snapshot :items])))))
        (is (some #(= :tracker-epoch-marker-authority-mismatch (:reason %)) (:diagnostics bad-pin)))
        (is (some #(= :tracker-grandfathered-digest-mismatch (:reason %)) (:diagnostics bad-dig)))
        (is (some #(= :tracker-epoch-marker-sig-invalid (:reason %)) (:diagnostics bad-sig-res)))))

    (testing "Hybrid Ed25519+ML-DSA-65 marker roundtrips and rejects tampered pk-binding"
      (let [pre (make-era0-events "n" "ITEM-HYB" 1000)
            post [{:event-id "n-post-1" :ts-ms 2000 :op :upsert :item-id "ITEM-HYB"
                   :event-seq 1 :chain-epoch 507 :fields {:state :merged}}]
            m (tracker/sign-epoch-marker {:ed25519-sk hyb-ed-sk
                                          :mldsa65-pk (:public-key hyb-dsa)
                                          :mldsa65-sk (:private-key hyb-dsa)}
                                         {:actor :nexus :authority hyb-ed-pk
                                          :sig-alg :hybrid-ed25519-mldsa65
                                          :marker-epoch 1 :cutover-ts-ms 1500
                                          :cutover-chain-epoch 500 :seq-start 1}
                                         pre
                                         {:dsa-provider dsa-prov})
            log {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 1
                 :epoch-marker m :events (into pre post)}
            ok-res (tracker/fold-actor-logs [log] {:pinned-pubkeys {:nexus hyb-ed-pk} :finalized-epoch 510 :dsa-provider dsa-prov})
            tampered-bind (update-in log [:epoch-marker :mldsa65-pk-sig] #(str (if (= \a (first %)) "b" "a") (subs % 1)))
            bad-bind (tracker/fold-actor-logs [tampered-bind] {:pinned-pubkeys {:nexus hyb-ed-pk} :finalized-epoch 510 :dsa-provider dsa-prov})]
        (is (= :hybrid-ed25519-mldsa65 (:sig-alg m)))
        (is (= 128 (count (:mldsa65-pk-sig m))))
        (is (empty? (:diagnostics ok-res)))
        (is (= :merged (:state (first (get-in ok-res [:snapshot :items])))))
        (is (some #(= :tracker-epoch-marker-sig-invalid (:reason %)) (:diagnostics bad-bind)))))

    (testing "Unsupported :sig-alg and mismatched ML-DSA-65 authority fail closed"
      (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                   (tracker/sign-epoch-marker ed-sk {:actor :lumen :authority ed-pk :sig-alg :rsa-2048
                                                     :cutover-ts-ms 1500 :cutover-chain-epoch 500} [])))
      (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                   (tracker/sign-epoch-marker dsa-kp {:actor :vector :authority other-pid :sig-alg :mldsa65
                                                      :cutover-ts-ms 1500 :cutover-chain-epoch 500} []
                                              {:dsa-provider dsa-prov}))))))

(deftest s5b3-mint-actor-epoch-marker-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        dsa-kp (pqc/mldsa65-keygen dsa-prov)
        dsa-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        pre [{:event-id "p1" :ts-ms 1000 :op :upsert :item-id "I1" :fields {:title "T1" :state :open}}
             {:event-id "p2" :ts-ms 2500 :op :upsert :item-id "I2" :fields {:title "T2" :state :open}}]
        era0-log {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 5 :events pre}]

    (testing "Happy path preserves Era-0 events verbatim and passes strict fold"
      (let [res (tracker/mint-actor-epoch-marker
                 era0-log dsa-kp
                 {:sig-alg :mldsa65 :marker-epoch 1 :cutover-ts-ms 3000
                  :cutover-chain-epoch 500 :finalized-epoch 510 :seq-start 1}
                 {:dsa-provider dsa-prov})]
        (is (true? (:ok? res)))
        (is (= pre (:events (:log res))))
        (is (= dsa-pid (get-in res [:marker :authority])))
        (let [log-rt (edn/read-string (pr-str (:log res)))
              folded (tracker/fold-actor-logs [log-rt]
                                              {:pinned-pubkeys {:lumen dsa-pid}
                                               :finalized-epoch 510
                                               :dsa-provider dsa-prov})]
          (is (empty? (:diagnostics folded))))))

    (testing "Fail-closed guardrails"
      (is (= :tracker-epoch-marker-invalid (:error (tracker/mint-actor-epoch-marker "not-a-map" dsa-kp {:cutover-ts-ms 3000 :cutover-chain-epoch 500}))))
      (is (= :tracker-pre-marker-ts-exceeds-cutover
             (:error (tracker/mint-actor-epoch-marker era0-log dsa-kp
                                                      {:sig-alg :mldsa65 :cutover-ts-ms 2000 :cutover-chain-epoch 500}
                                                      {:dsa-provider dsa-prov}))))
      (is (= :tracker-future-chain-epoch
             (:error (tracker/mint-actor-epoch-marker era0-log dsa-kp
                                                      {:sig-alg :mldsa65 :cutover-ts-ms 3000 :cutover-chain-epoch 999 :finalized-epoch 500}
                                                      {:dsa-provider dsa-prov}))))
      (is (= :tracker-existing-era1-events
             (:error (tracker/mint-actor-epoch-marker
                      (update era0-log :events conj {:event-id "e1" :ts-ms 3000 :event-seq 1 :chain-epoch 501 :op :upsert :item-id "I1" :fields {:state :review}})
                      dsa-kp
                      {:sig-alg :mldsa65 :cutover-ts-ms 3000 :cutover-chain-epoch 500}
                      {:dsa-provider dsa-prov}))))
      (is (= :tracker-epoch-marker-invalid
             (:error (tracker/mint-actor-epoch-marker
                      (assoc-in era0-log [:events 0 :ts-ms] "bad")
                      dsa-kp
                      {:sig-alg :mldsa65 :cutover-ts-ms 3000 :cutover-chain-epoch 500}
                      {:dsa-provider dsa-prov})))))))

(deftest prop-s5b3-mixed-pqc-permutation-confluence
  (testing "Ed25519 + ML-DSA-65 + Hybrid + unmigrated Era-0 logs fold byte-identically under random permutations"
    (let [dsa-prov (pqc/default-mldsa65-provider)
          ed-kp (crypto/generate-keypair)
          ed-pk (fressian/bytes->hex (:public ed-kp))
          dsa-kp (pqc/mldsa65-keygen dsa-prov)
          dsa-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
          hyb-ed (crypto/generate-keypair)
          hyb-ed-pk (fressian/bytes->hex (:public hyb-ed))
          hyb-dsa (pqc/mldsa65-keygen dsa-prov)
          pins {:lumen ed-pk :vector dsa-pid :nexus hyb-ed-pk :axiom ed-pk}
          pre-l (make-era0-events "l" "SHARED" 1000)
          pre-v (make-era0-events "v" "SHARED" 1100)
          pre-n (make-era0-events "n" "SHARED" 1200)
          m-l (tracker/sign-epoch-marker (:private ed-kp)
                                         {:actor :lumen :authority ed-pk :marker-epoch 1 :cutover-ts-ms 2000 :cutover-chain-epoch 500 :seq-start 1}
                                         pre-l)
          m-v (tracker/sign-epoch-marker dsa-kp
                                         {:actor :vector :sig-alg :mldsa65 :marker-epoch 1 :cutover-ts-ms 2000 :cutover-chain-epoch 500 :seq-start 1}
                                         pre-v {:dsa-provider dsa-prov})
          m-n (tracker/sign-epoch-marker {:ed25519-sk (:private hyb-ed) :mldsa65-pk (:public-key hyb-dsa) :mldsa65-sk (:private-key hyb-dsa)}
                                         {:actor :nexus :authority hyb-ed-pk :sig-alg :hybrid-ed25519-mldsa65 :marker-epoch 1 :cutover-ts-ms 2000 :cutover-chain-epoch 500 :seq-start 1}
                                         pre-n {:dsa-provider dsa-prov})
          log-l {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 1 :epoch-marker m-l
                 :events (conj pre-l {:event-id "l-p1" :ts-ms 2100 :op :upsert :item-id "SHARED" :event-seq 1 :chain-epoch 510 :fields {:state :implementing}})}
          log-v {:schema "bitecho/tracker-actor-log-v1" :actor :vector :seq 1 :epoch-marker m-v
                 :events (conj pre-v {:event-id "v-p1" :ts-ms 2200 :op :upsert :item-id "SHARED" :event-seq 1 :chain-epoch 512 :fields {:state :review}})}
          log-n {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 1 :epoch-marker m-n
                 :events (conj pre-n {:event-id "n-p1" :ts-ms 2300 :op :upsert :item-id "SHARED" :event-seq 1 :chain-epoch 511 :fields {:state :merged}})}
          log-a {:schema "bitecho/tracker-actor-log-v1" :actor :axiom :seq 1
                 :events [{:event-id "a-pre" :ts-ms 9999999999999 :op :upsert :item-id "SHARED" :fields {:state :backlog}}]}
          base-logs [log-l log-v log-n log-a]
          fold-opts {:pinned-pubkeys pins :finalized-epoch 520 :dsa-provider dsa-prov}
          expected (fressian/bytes->hex (fressian/encode-canonical (:snapshot (tracker/fold-actor-logs base-logs fold-opts))))
          res (tc/quick-check
               25
               (prop/for-all [swaps-logs (gen/vector (gen/choose 0 50) 5)
                              swaps-ev (gen/vector (gen/choose 0 50) 4)]
                             (let [perm (permute-vec (mapv #(update % :events permute-vec swaps-ev) base-logs) swaps-logs)
                                   r (tracker/fold-actor-logs perm fold-opts)
                                   actual (fressian/bytes->hex (fressian/encode-canonical (:snapshot r)))
                                   shared (some #(when (= "SHARED" (:item-id %)) %) (get-in r [:snapshot :items]))]
                               (and (= expected actual)
                                    (= :review (:state shared))
                                    (= :vector (:last-actor shared))
                                    (some #(= :tracker-mixed-era-fold (:reason %)) (:diagnostics r))))))]
      (is (:pass? res) (pr-str res)))))

#?(:clj
   (deftest s5b3-tracker-fold-cli-flags-test
     (testing "parse-args accepts --finalized-epoch, --max-chain-epoch, and --prev-marker-epochs"
       (let [opts (tracker-fold/parse-args ["--finalized-epoch" "520"
                                            "--max-chain-epoch" "584"
                                            "--prev-marker-epochs" "{:axiom 2 \"lumen\" 1}"
                                            "--burn" "0"
                                            "--dry-run"])]
         (is (= 520 (:finalized-epoch opts)))
         (is (= 584 (:max-chain-epoch opts)))
         (is (= {:axiom 2 :lumen 1} (:prev-marker-epochs opts)))
         (is (= 0 (:burn opts)))
         (is (true? (:dry-run? opts)))))

     (testing "parse-args fails closed on negative, non-integer, malformed EDN, and missing values"
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--finalized-epoch" "-1"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--max-chain-epoch" "abc"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "[:not-a-map]"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{:lumen 0}"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{:axiom 1 \"axiom\" 2}"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{:lumen 9223372036854775808}"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{broken"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--finalized-epoch"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs"]))))))
