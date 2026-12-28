(ns bitecho.p6b-v2-native-ingress-and-r4-test
  "Strict-TDD suite for Slice P6-B — v2-Native Ingress, Delete v2-to-v1 event shim,
   & `R4` Replication Ordering Parity (`GAP2-P6-ENVELOPE-RULE5-AND-V2-INGRESS`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- det-bytes
  [seed-offset n]
  #?(:clj (let [bs (byte-array n)]
            (dotimes [i n] (aset bs i (unchecked-byte (mod (+ seed-offset (* i 19)) 256))))
            bs)
     :cljs (let [bs (js/Uint8Array. n)]
             (dotimes [i n] (aset bs i (mod (+ seed-offset (* i 19)) 256)))
             bs)))

(defn- make-mldsa65-signer
  [seed-offset]
  (let [prov (pqc/default-mldsa65-provider)
        ed-kp (crypto/generate-keypair (det-bytes (+ seed-offset 100) 32))
        ed-pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        bundle (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-pub-hex
                 :ed25519-privkey-bytes (:private ed-kp)
                 :mldsa65-seed-bytes (det-bytes seed-offset 32)
                 :epoch 240800}
                prov)]
    {:signer-alg :mldsa65
     :signer-pk (:public-key bundle)
     :signer-sk (:private-key bundle)
     :principal-id (:principal-id bundle)
     :ed-kp ed-kp
     :ed-pub-hex ed-pub-hex}))

(defn- make-signed-ptr-and-blob
  [ed-kp subnet path seq-n term payload-tag]
  (let [pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        blob (when (some? payload-tag)
               (data/make-blob (fressian/encode-wire {:tag payload-tag}) "application/octet-stream"))
        base-ptr (cond-> {:pointer/subnet subnet
                          :pointer/path path
                          :pointer/seq seq-n
                          :pointer/target (when blob (:blob/cid blob))
                          :pointer/authority pub-hex}
                   (some? term) (assoc :pointer/leader-term term))
        signed (data/sign-pointer (:private ed-kp) base-ptr)]
    {:ptr signed :blob blob}))

(defn- diag-cause
  [res]
  (some #(when (= "diagnostic" (get % "event")) (get % "cause")) (:stdout-events res)))

(defn- classify-wire-res
  [res prev-ptr]
  (let [cause (diag-cause res)
        ev-names (set (map #(get % "event") (:stdout-events res)))]
    (cond
      (= "remote-pointer-equivocation" cause) :equivocation
      (= "stale-sequence" cause) :stale
      (some ev-names #{"storage-replicated" "artifact-replicated" "artifact-revoked" "capability-published"}) :advance
      (and (empty? (:stdout-events res)) (some? prev-ptr)) :idempotent
      :else :other)))

;; =============================================================================
;; 1. R4 Differential Parity: All 3 Replication Handlers vs record/compare-record-order
;; =============================================================================

(deftest r4-differential-parity-all-replication-handlers-test
  (let [ed-kp (crypto/generate-keypair (det-bytes 31 32))
        pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        subnet "devnet.bitecho.org"
        gen-step (gen/hash-map
                  :seq (gen/choose 1 4)
                  :term (gen/choose 0 3)
                  :tag (gen/elements [:a :b :c]))
        gen-seq (gen/vector gen-step 2 6)
        prop-parity
        (prop/for-all
         [steps gen-seq]
         (every?
          (fn [kind]
            (let [path (case kind
                         :storage (str "storage/" pub-hex "/slot-r4")
                         :artifact (str "artifacts/" pub-hex "/doc-r4")
                         :capability (str "capabilities/" pub-hex "/cap-r4"))
                  handler (case kind
                            :storage wire-ingress/handle-wire-storage-replicate
                            :artifact wire-ingress/handle-wire-artifact-replicate
                            :capability wire-ingress/handle-wire-capability-replicate)
                  ptr-key (case kind
                            :storage :storage-pointers
                            :artifact :artifact-pointers
                            :capability :capabilities)]
              (loop [rem steps
                     w-st {}
                     d-st {:blobs {} :pointers {} :pointer-chains {}}]
                (if-not (seq rem)
                  true
                  (let [{:keys [seq term tag]} (first rem)
                        {:keys [ptr blob]} (make-signed-ptr-and-blob ed-kp subnet path seq term tag)
                        existing (get-in w-st [ptr-key [subnet path]])
                        cur-seq (long (or (when existing (:pointer/seq existing)) 0))
                        ptr-ver (data/verify-pointer ptr nil)
                        expected-ord (record/compare-record-order existing ptr
                                                                  {:principal-type (:principal-type ptr-ver)
                                                                   :min-floor cur-seq})
                        w-res (handler w-st {:subnet-id subnet :path path :pointer ptr :blob blob})
                        actual-ord (classify-wire-res w-res existing)
                        d-st0 (if blob (assoc-in d-st [:blobs (:blob/cid blob)] blob) d-st)
                        d-res (data/apply-pointer d-st0 ptr nil)
                        d-ord (cond
                                (= :remote-pointer-equivocation (:error d-res)) :equivocation
                                (:applied? d-res) :advance
                                (:stale? d-res) (if (= expected-ord :idempotent) :idempotent :stale)
                                :else :other)
                        equiv-diag-ok? (if (= :equivocation expected-ord)
                                         (= (inc (long (get-in w-st [:diagnostics :replication-equivocation] 0)))
                                            (long (get-in (:state w-res) [:diagnostics :replication-equivocation] 0)))
                                         true)]
                    (if (and (= expected-ord actual-ord)
                             (= expected-ord d-ord)
                             equiv-diag-ok?)
                      (recur (rest rem) (:state w-res) (:state d-res))
                      false))))))
          [:storage :artifact :capability]))
        res (tc/quick-check 25 prop-parity)]
    (is (:pass? res) (pr-str res))))

;; =============================================================================
;; 2. R4 Non-Leader Term Bump & Tombstone Equivocation Edge Cases
;; =============================================================================

(deftest r4-non-leader-term-bump-and-equivocation-test
  (let [ed-kp (crypto/generate-keypair (det-bytes 41 32))
        pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        subnet "devnet.bitecho.org"]
    (testing "Non-leader cannot advance by bumping :pointer/leader-term without increasing :pointer/seq"
      (doseq [[label handler path]
              [[:storage wire-ingress/handle-wire-storage-replicate (str "storage/" pub-hex "/nl")]
               [:artifact wire-ingress/handle-wire-artifact-replicate (str "artifacts/" pub-hex "/nl")]
               [:capability wire-ingress/handle-wire-capability-replicate (str "capabilities/" pub-hex "/nl")]]]
        (let [p1 (make-signed-ptr-and-blob ed-kp subnet path 5 0 :v1)
              r1 (handler {} {:subnet-id subnet :path path :pointer (:ptr p1) :blob (:blob p1)})
              st1 (:state r1)
              ;; Higher term=9, LOWER seq=4 -> MUST be stale-sequence
              p-low (make-signed-ptr-and-blob ed-kp subnet path 4 9 :v2)
              r-low (handler st1 {:subnet-id subnet :path path :pointer (:ptr p-low) :blob (:blob p-low)})
              ;; Higher term=9, EQUAL seq=5, DIFFERENT target -> MUST be remote-pointer-equivocation
              p-eq-diff (make-signed-ptr-and-blob ed-kp subnet path 5 9 :v2)
              r-eq-diff (handler st1 {:subnet-id subnet :path path :pointer (:ptr p-eq-diff) :blob (:blob p-eq-diff)})
              ;; Higher term=9, EQUAL seq=5, SAME target -> MUST be idempotent
              p-eq-same (make-signed-ptr-and-blob ed-kp subnet path 5 9 :v1)
              r-eq-same (handler st1 {:subnet-id subnet :path path :pointer (:ptr p-eq-same) :blob (:blob p-eq-same)})]
          (is (= "stale-sequence" (diag-cause r-low)) (str label " lower seq + higher term"))
          (is (= "remote-pointer-equivocation" (diag-cause r-eq-diff)) (str label " equal seq + diff target"))
          (is (= 1 (get-in (:state r-eq-diff) [:diagnostics :replication-equivocation])) (str label " equiv diag"))
          (is (= 1 (get-in (:state r-eq-diff) [:diagnostics :replication-rejected])) (str label " rej diag"))
          (is (empty? (:stdout-events r-eq-same)) (str label " idempotent no-op")))))

    (testing "Equal (term, seq) live CID vs nil tombstone on artifact-replicate is remote-pointer-equivocation"
      (let [path (str "artifacts/" pub-hex "/tomb")
            p-live (make-signed-ptr-and-blob ed-kp subnet path 2 0 :live)
            st1 (:state (wire-ingress/handle-wire-artifact-replicate
                         {} {:subnet-id subnet :path path :pointer (:ptr p-live) :blob (:blob p-live)}))
            p-tomb (make-signed-ptr-and-blob ed-kp subnet path 2 0 nil)
            r-tomb (wire-ingress/handle-wire-artifact-replicate
                    st1 {:subnet-id subnet :path path :pointer (:ptr p-tomb)})]
        (is (= "remote-pointer-equivocation" (diag-cause r-tomb)))
        (is (= 1 (get-in (:state r-tomb) [:diagnostics :replication-equivocation])))
        (is (= 1 (get-in (:state r-tomb) [:diagnostics :replication-rejected])))))))

;; =============================================================================
;; 3. v2-Native Ingress Round-Trips & Axiom L2 :session/msg :kind Allowlist
;; =============================================================================

(deftest v2-native-ingress-and-axiom-l2-test
  (let [signer (make-mldsa65-signer 51)
        sign-env (fn [env]
                   (let [s-res (env2/sign-envelope-v2 env signer)]
                     (is (true? (:ok? s-res)) (pr-str s-res))
                     (:envelope s-res)))]
    (testing "decode-inbound-wire-v1-or-v2 omits :v1-message on v2 frames and preserves :envelope"
      (let [rpc-env (sign-env {:v 2 :t :rpc/call :id "p6b-rpc-1" :net env2/default-net-uri
                               :from (:principal-id signer) :to {:kind :validator :id "ns1"}
                               :cap {:min-v 1 :max-v 2}
                               :body {:id "p6b-rpc-1" :op :chain-state :payload {:local-only? true}}})
            dec (env2/decode-inbound-wire-v1-or-v2 (fressian/encode-canonical rpc-env) {:net-uri env2/default-net-uri})]
        (is (true? (:ok? dec)))
        (is (= 2 (:wire-version dec)))
        (is (= :rpc/call (:type dec)))
        (is (not (contains? dec :v1-message)))
        (is (= :chain-state (get-in dec [:envelope :body :op])))))

    (testing "unwrap-authenticated-agent-event-detailed round-trips :rpc/call and :gossip/msg v2-natively"
      (let [rpc-env (sign-env {:v 2 :t :rpc/call :id "p6b-rpc-2" :net env2/default-net-uri
                               :from (:principal-id signer) :to {:kind :validator :id "ns1"}
                               :cap {:min-v 1 :max-v 2}
                               :body {:id "p6b-rpc-2" :op :chain-state :payload {:local-only? true}}})
            u-rpc (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/encode-canonical rpc-env))
            g-wrapped (core-mesh/wrap-agent-event-detailed
                       {:type :receive-gossip :subnet-id "devnet.bitecho.org"
                        :message {:id "g-p6b-1" :payload (det-bytes 7 8)}}
                       (:ed-pub-hex signer) (:private (:ed-kp signer)) nil
                       {:mldsa65-signer signer :envelope-v2-emit? true})
            u-gossip (core-mesh/unwrap-authenticated-agent-event-detailed
                      (core-mesh/encode-agent-envelope-wire (:envelope g-wrapped)))]
        (is (true? (:ok? u-rpc)) (pr-str u-rpc))
        (is (= :rpc-req (get-in u-rpc [:event :type])))
        (is (= (:principal-id signer) (:verified-sender u-rpc)))
        (is (true? (:ok? u-gossip)) (pr-str u-gossip))
        (is (= :receive-gossip (get-in u-gossip [:event :type])))
        (is (= "devnet.bitecho.org" (get-in u-gossip [:event :subnet-id])))))

    (testing "project-relay-forward-envelope reads v2 :gossip/msg and :rpc/call directly"
      (let [g-env {:v 2 :t :gossip/msg :subnet "sub-outer"
                   :body {:kind :receive-gossip :subnet "sub-inner" :body {:id "m1"}}}
            p-g (server-shared/project-relay-forward-envelope g-env)
            a-env {:v 2 :t :rpc/call :subnet "sub-rpc"
                   :body {:op :bitecho.env2/agent-event
                          :payload {:event {:type :p2p-offer :message {:id "m2"}}}}}
            p-a (server-shared/project-relay-forward-envelope a-env)]
        (is (= :receive-gossip (:ev-type p-g)))
        (is (= {:id "m1"} (:gossip-msg p-g)))
        (is (= "sub-inner" (:sub-id p-g)))
        (is (= :p2p-offer (:ev-type p-a)))
        (is (= {:id "m2"} (:gossip-msg p-a)))
        (is (= "sub-rpc" (:sub-id p-a)))))

    (testing "Valid :session/msg decodes v2-natively; disallowed :session/msg :kind (Axiom L2) fails closed with :diagnose"
      (let [good-sess (sign-env {:v 2 :t :session/msg :id "p6b-s-1" :net env2/default-net-uri
                                 :from (:principal-id signer) :to {:kind :peer :id "peer-1"}
                                 :cap {:min-v 1 :max-v 2}
                                 :body {:session-id "s1" :counter 1 :kind :offer :ciphertext (det-bytes 9 16)}})
            dec-good (env2/decode-inbound-wire-v1-or-v2 (fressian/encode-canonical good-sess) {:net-uri env2/default-net-uri})
            bad-sess {:v 2 :t :session/msg :id "p6b-s-2" :net env2/default-net-uri
                      :from (:principal-id signer) :to {:kind :peer :id "peer-1"}
                      :cap {:min-v 1 :max-v 2}
                      :body {:session-id "s1" :counter 1 :kind :reconfigure-membership :ciphertext (det-bytes 9 16)}}
            u-bad (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/encode-canonical bad-sess))]
        (is (true? (:ok? dec-good)))
        (is (= :session/msg (:type dec-good)))
        (is (= :offer (get-in dec-good [:envelope :body :kind])))
        (is (false? (:ok? u-bad)))
        (is (= :env2-invalid-body (:error u-bad)))
        (is (some? (:diagnose u-bad)))
        (is (seq (:effects u-bad)))))))

;; =============================================================================
;; 4. Static Source Assertion: Zero Occurrences of Deleted v2->v1 Shim in src/
;; =============================================================================

#?(:clj
   (deftest static-zero-envelope-v2-to-v1-event-in-src-test
     (let [needle (str "envelope-v2" "->" "v1-event")
           src-files (->> (file-seq (io/file "src"))
                          (filter #(.isFile ^java.io.File %))
                          (filter #(re-find #"\.clj[cs]?$" (.getName ^java.io.File %))))
           hits (keep (fn [^java.io.File f]
                        (when (str/includes? (slurp f) needle)
                          (.getPath f)))
                      src-files)]
       (is (empty? hits) (str "Found forbidden " needle " in src/: " (pr-str hits))))))
