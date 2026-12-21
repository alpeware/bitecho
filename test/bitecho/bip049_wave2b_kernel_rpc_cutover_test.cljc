(ns bitecho.bip049-wave2b-kernel-rpc-cutover-test
  "BIP-049 Wave 2B Strict-TDD Generative & Contract Suite:
   - `bitecho.schema` + `bitecho.kernel`: `:storage/{put,get,list}` and `:stream/{open,send,close}`
     routed through `physics/storage` and `physics/stream` with strict `SC-3` diagnostic conservation.
   - `bitecho.transport.rpc`: `compute-storage-rpc-cost` and `reduce-storage-rpc-metering` cut over
     to `bitecho.physics.receipt` (`meter-padded-wire-bytes` + optional `split-rollup-charge`)."
  (:require [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.physics.receipt :as receipt]
            [bitecho.schema :as schema]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-genesis
  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(def ^:private sample-treasury
  "echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj")

(deftest test-bip049-wave2b-verb-inventory
  (testing "schema/verb-registry exposes :storage/{put,get,list} and :stream/{open,send,close}"
    (doseq [op [:storage/put :storage/get :storage/list
                :stream/open :stream/send :stream/close]]
      (is (contains? schema/verb-registry op) (str "Missing verb in schema/verb-registry: " op)))))

(deftest test-bip049-wave2b-kernel-storage-put-get-list
  (testing "kernel/step routes :storage/{put,get,list} through physics/storage with archival retention and equivocation rejection"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          sk (:private kp)
          mk-ptr (fn [cid seq-n]
                   (data/sign-pointer sk {:pointer/subnet "bitecho.org/obs"
                                          :pointer/path "telemetry/ns1"
                                          :pointer/target cid
                                          :pointer/seq seq-n
                                          :pointer/leader-term 1
                                          :pointer/authority pk}))
          b1 (fressian/utf8->bytes "snap-one")
          b2 (fressian/utf8->bytes "snap-two")
          c1 (crypto/sha256-hex b1)
          c2 (crypto/sha256-hex b2)
          s0 (kernel/seed-subnet-policies
              (kernel/init-kernel-state)
              {"bitecho.org/obs" {:path-acl [{:pattern "telemetry/*"
                                              :principal {:type :pubkey :pubkey pk}}]
                                  :retention-policy :retention/archive}})
          [s1 fx1] (kernel/step-one s0 {:op :storage/put
                                        :genesis-cid sample-genesis
                                        :subnet-uri "bitecho.org/obs"
                                        :path "telemetry/ns1"
                                        :cid c1
                                        :bytes b1
                                        :mode :full
                                        :leader-term 1
                                        :seq 1
                                        :pointer (mk-ptr c1 1)
                                        :retention-policy :retention/archive})
          [s2 fx2] (kernel/step-one s1 {:op :storage/put
                                        :genesis-cid sample-genesis
                                        :subnet-uri "bitecho.org/obs"
                                        :path "telemetry/ns1"
                                        :cid c2
                                        :bytes b2
                                        :mode :full
                                        :leader-term 1
                                        :seq 2
                                        :pointer (mk-ptr c2 2)
                                        :retention-policy :retention/archive})
          [_ fx-get] (kernel/step-one s2 {:op :storage/get
                                          :genesis-cid sample-genesis
                                          :subnet-uri "bitecho.org/obs"
                                          :path "telemetry/ns1"})
          [_ fx-list] (kernel/step-one s2 {:op :storage/list
                                           :genesis-cid sample-genesis
                                           :subnet-uri "bitecho.org/obs"})
          ;; Equivocation at same (leader-term=1, seq=2) with divergent CID c1
          [s-eq fx-eq] (kernel/step-one s2 {:op :storage/put
                                            :genesis-cid sample-genesis
                                            :subnet-uri "bitecho.org/obs"
                                            :path "telemetry/ns1"
                                            :cid c1
                                            :bytes b1
                                            :mode :full
                                            :leader-term 1
                                            :seq 2
                                            :pointer (mk-ptr c1 2)
                                            :retention-policy :retention/archive})]
      (is (some #(= :fx/cas (:fx/type %)) fx1))
      (is (some #(= :fx/persist (:fx/type %)) fx2))
      (is (contains? (get-in s2 [:durable :physics/storage :pinned-cids]) c1))
      (is (contains? (get-in s2 [:durable :physics/storage :pinned-cids]) c2))
      (is (= c2 (get-in (first fx-get) [:payload :cid])))
      (is (= 1 (count (get-in (first fx-list) [:payload :pointers]))))
      (is (some #(= :remote-pointer-equivocation (:code %)) fx-eq))
      (is (= (get-in s-eq [:diagnostics :dropped])
             (reduce + 0 (vals (get-in s-eq [:diagnostics :causes]))))))))

(deftest test-bip049-wave2b-kernel-stream-open-send-close
  (testing "kernel/step routes :stream/{open,send,close} through physics/stream with L1-G5 padded-wire-bytes and stale generation drop"
    (let [s0 (kernel/init-kernel-state)
          [s1 fx-open1] (kernel/step-one s0 {:op :stream/open
                                             :genesis-cid sample-genesis
                                             :stream-id "s1"
                                             :transport :wire})
          [s2 _] (kernel/step-one s1 {:op :stream/open
                                      :genesis-cid sample-genesis
                                      :stream-id "s1"
                                      :transport :wire})
          [s3 fx-send] (kernel/step-one s2 {:op :stream/send
                                            :genesis-cid sample-genesis
                                            :stream-id "s1"
                                            :generation 2
                                            :payload (fressian/utf8->bytes "hello")})
          [s-stale fx-stale] (kernel/step-one s3 {:op :stream/send
                                                  :genesis-cid sample-genesis
                                                  :stream-id "s1"
                                                  :generation 1
                                                  :payload (fressian/utf8->bytes "stale")})
          [s-closed fx-close] (kernel/step-one s-stale {:op :stream/close
                                                        :genesis-cid sample-genesis
                                                        :stream-id "s1"
                                                        :generation 2})]
      (is (some #(= :fx/stream (:fx/type %)) fx-open1))
      (is (= 296 (:padded-wire-bytes (first fx-send))))
      (is (some #(= :stale-generation-ignored (:code %)) fx-stale))
      (is (= (get-in s-stale [:diagnostics :dropped])
             (reduce + 0 (vals (get-in s-stale [:diagnostics :causes])))))
      (is (some #(= :close (:op %)) fx-close))
      (is (= :closed (get-in s-closed [:ephemeral :physics/streams :streams [sample-genesis "s1"] :phase]))))))

(deftest prop-bip049-wave2b-rpc-cost-and-receipt-split-parity
  (testing "Generative test.check: rpc/compute-storage-rpc-cost matches receipt/meter-padded-wire-bytes and reduce-storage-rpc-metering preserves exact conservation"
    (let [split-policy {:burn-bps 5000
                        :operator-bps 4000
                        :subnet-bps 1000
                        :treasury-principal sample-treasury}
          prop-fn
          (prop/for-all
           [n-bytes (gen/choose 0 500000)
            rate (gen/choose 0 25)
            op (gen/elements [:blob-put-chunk :blob-put :blob-get-chunk])]
           (let [rpc-cost (rpc/compute-storage-rpc-cost op n-bytes
                                                        {:write-ech-per-kib rate
                                                         :read-ech-per-kib rate})
                 phys-cost (receipt/meter-padded-wire-bytes n-bytes {:rate-per-kib rate})
                 [_ res] (rpc/reduce-storage-rpc-metering
                          (rpc/init-storage-metering-state)
                          {:op op
                           :sender "aa"
                           :cid "bb"
                           :bytes-count n-bytes
                           :voucher-balance (+ rpc-cost 100)
                           :voucher-present? true
                           :voucher-verified? true}
                          {:metering-mode :enforce
                           :write-ech-per-kib rate
                           :read-ech-per-kib rate
                           :asset-id :ECHO
                           :split-policy split-policy})
                 sp (:receipt-split res)]
             (and (= rpc-cost phys-cost)
                  (true? (:ok? res))
                  (true? (:ok? sp))
                  (= rpc-cost (+ (:burned sp) (:operator-credit sp) (:subnet-credit sp))))))
          res (tc/quick-check 60 prop-fn)]
      (is (:pass? res) (pr-str res))))
  (testing "Axiom/Lumen 2B M1 & L2: :storage/get falls back to :fx/cas when blob missing or CID differs, and invalid :split-policy increments diagnostic"
    (let [bs #?(:clj (.getBytes "wave2c-blob" "UTF-8") :cljs (.encode (js/TextEncoder.) "wave2c-blob"))
          cid (str/lower-case (crypto/sha256-hex bs))
          other-cid (apply str (repeat 64 "f"))
          k0 (kernel/init-kernel-state)
          [k1 _] (kernel/step-one k0 {:op :storage/put :genesis-cid sample-genesis :subnet-uri "bitecho.org/obs" :path "p/1" :cid cid :bytes bs :seq 1})
          ;; Missing local blob (pointer only) -> must emit :fx/cas :get-chunk, NOT telemetry with nil :size-bytes
          k-no-blob (assoc-in k1 [:durable :physics/storage :blobs] {})
          [_ fx-missing] (kernel/step-one k-no-blob {:op :storage/get :genesis-cid sample-genesis :subnet-uri "bitecho.org/obs" :path "p/1"})
          ;; Explicit :cid differing from cached pointer -> must emit :fx/cas :get-chunk for requested cid
          [_ fx-mismatch] (kernel/step-one k1 {:op :storage/get :genesis-cid sample-genesis :subnet-uri "bitecho.org/obs" :path "p/1" :cid other-cid})
          ;; Invalid split-policy (< 2500 burn-bps) -> counted :invalid-receipt-split-policy diagnostic
          [st-bad res-bad] (rpc/reduce-storage-rpc-metering
                            (rpc/init-storage-metering-state)
                            {:op :blob-put-chunk :sender "aa" :cid cid :bytes-count 1024
                             :voucher-balance 100 :voucher-present? true :voucher-verified? true}
                            {:metering-mode :enforce :write-ech-per-kib 1 :asset-id :ECHO
                             :split-policy {:burn-bps 100 :operator-bps 9900 :subnet-bps 0}})]
      (is (= :fx/cas (:fx/type (first fx-missing))))
      (is (= :get-chunk (:op (first fx-missing))))
      (is (= :fx/cas (:fx/type (first fx-mismatch))))
      (is (= other-cid (:cid (first fx-mismatch))))
      (is (false? (get-in res-bad [:receipt-split :ok?])))
      (is (= 1 (get-in st-bad [:diagnostics :invalid-receipt-split-policy]))))))
