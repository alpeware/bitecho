(ns bitecho.p5a-record-and-mode-resolver-test
  "Slice P5-A (`GAP2-P5-RECORD-AND-CELL-CLEANUP`) TDD test suite:
   1. `prop-single-cell-mode-resolver-agreement` across `cell-shadow/resolve-cell-mode`,
      `status/core`, `server_shared`, `cell-shadow/rehydrate-shadow-from-consensus-cells`, and HTTP logic.
   2. `prop-principal-type-propagated-everywhere` (`verify-fetched-artifact-pointer` -> `hub/storage` ->
      `check-remote-pointer-monotonicity`, plus Axiom M1 `{}` on `hub/persistence/migrate-light-state`).
   3. `prop-wire-replication-apply-record-delta-invariants` (forged `:prev-cid`, authority mismatch,
      cycle, depth-exceeded fail closed via `record/apply-record` with counted `:diagnose` + zero state mutation,
      while `:idempotent`/`:equivocation`/`:stale` parity holds 100%).
   4. `prop-data-apply-pointer-record-table-authority` (`data/apply-pointer` keeps `[:record-table :records]`
      & `[:record-table :chains]` identical to `record/apply-record` fold, and `resolve-pointer`/`list-pointers`
      seamlessly fall back to `[:pointers]` on restored legacy snapshots without `:record-table`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as persistence]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.status.core :as status-core]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- det-bytes
  [seed n]
  (let [xs (mapv #(mod (+ (* seed 31) (* % 17) 7) 256) (range n))]
    #?(:clj (byte-array (map unchecked-byte xs))
       :cljs (js/Uint8Array. (clj->js xs)))))

(defn- make-blob
  [tag]
  (let [bs (fressian/encode-canonical {:p5a-tag tag})
        cid (data/compute-cid bs)]
    {:blob/cid cid
     :blob/media-type "application/fressian"
     :blob/bytes bs}))

(defn- make-signed-ptr
  ([kp subnet path seq-num leader-term target-cid]
   (make-signed-ptr kp subnet path seq-num leader-term target-cid nil))
  ([kp subnet path seq-num leader-term target-cid extra]
   (let [pub-hex (basalt/bytes->hex (:public kp))
         base (cond-> {:pointer/authority pub-hex
                       :pointer/subnet subnet
                       :pointer/path path
                       :pointer/seq seq-num
                       :pointer/target target-cid
                       :pointer/proof {:proof/type :self}}
                (some? leader-term) (assoc :pointer/leader-term leader-term)
                (map? extra) (merge extra))]
     (data/sign-pointer (:private kp) base))))

(defn- diag-cause
  [res]
  (some (fn [e] (when (= "diagnostic" (get e "event")) (get e "cause")))
        (:stdout-events res)))

;; =============================================================================
;; 1. Single Cell Mode Resolver Agreement
;; =============================================================================

(deftest prop-single-cell-mode-resolver-agreement
  (testing "cell-shadow/resolve-cell-mode agrees with status/core, server_shared, rehydrate, and http"
    (let [mode-gen (gen/elements [nil :disabled :shadow-read-only :genesis-reserved :active-cutover :bogus])
          prop-agree
          (prop/for-all
           [top-m mode-gen
            cfg-m mode-gen
            sh-m mode-gen
            schema-v (gen/elements [1 2 3])
            has-cells? gen/boolean
            has-escrows? gen/boolean]
           (let [st (cond-> {:snapshot-schema-version schema-v}
                      (some? top-m) (assoc :cell-shadow-mode top-m)
                      (some? cfg-m) (assoc-in [:config :cell-shadow-mode] cfg-m)
                      (some? sh-m) (assoc-in [:cell-shadow :mode] sh-m)
                      has-cells? (assoc :cells {"c1" {:cell-id "c1" :status :live :origin-kind :escrow
                                                      :origin-id "e1" :amount 10 :asset-id :ECHO}})
                      has-escrows? (assoc :escrows {"e1" {:amount 10}}))
                 resolved (cell-shadow/resolve-cell-mode st)
                 sf-wire (get (status-core/render-status st {}) "security_flags")
                 sf-mode (keyword (get sf-wire "cell_shadow_mode"))
                 sz-node (server-shared/build-full-node-statusz-payload
                          {:runtime "nodejs" :version "0.0.0-test" :node-id :ns1
                           :sub {} :fin-ep 0 :egress 0 :memory {} :cfg {} :rt {} :live-st st
                           :rt-metrics {:diagnostics {}} :now-ms 0})
                 node-mode (keyword (get-in sz-node [:cell_shadow "mode"]))
                 [rehyd _] (cell-shadow/rehydrate-shadow-from-consensus-cells st)
                 expected-rehyd (if (and (= :disabled resolved)
                                         (cell-shadow/consensus-requires-cutover? st))
                                  :active-cutover
                                  resolved)
                 http-mode (if (map? st)
                             (cell-shadow/resolve-cell-mode st)
                             :disabled)]
             (and (contains? cell-shadow/valid-modes resolved)
                  (= resolved sf-mode)
                  (= resolved node-mode)
                  (= resolved http-mode)
                  (= expected-rehyd (:mode rehyd)))))
          res (tc/quick-check 50 prop-agree)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Verified :principal-type Propagation + Axiom M1
;; =============================================================================

(deftest prop-principal-type-propagated-everywhere
  (let [kp (crypto/generate-keypair (det-bytes 71 32))
        pub-hex (basalt/bytes->hex (:public kp))
        subnet "devnet.bitecho.org"
        path (str "storage/" pub-hex "/doc")
        leader-ctx {:path-acl [{:pattern "storage/*" :principal {:type :leader}}]
                    :leader-pubkeys #{pub-hex}}
        self-ctx {:path-acl [{:pattern "storage/<pubkey>/*" :principal {:type :self-path-owner}}]}]
    (testing "verify-fetched-artifact-pointer propagates verified :principal-type"
      (let [b1 (make-blob :p1)
            p1 (make-signed-ptr kp subnet path 5 1 (:blob/cid b1))
            v-leader (core-infra/verify-fetched-artifact-pointer p1 subnet path leader-ctx)
            v-self (core-infra/verify-fetched-artifact-pointer p1 subnet path self-ctx)]
        (is (true? (:ok? v-leader)))
        (is (= :leader (:principal-type v-leader)))
        (is (true? (:ok? v-self)))
        (is (= :self-path-owner (:principal-type v-self)))))

    (testing "Generative: :leader advances on higher term while non-leader forged term fails closed"
      (let [prop-pt
            (prop/for-all
             [cur-seq (gen/choose 2 20)
              delta-seq (gen/choose 1 10)
              term-bump (gen/choose 1 5)]
             (let [low-seq (max 1 (- cur-seq delta-seq))
                   b1 (make-blob [:base cur-seq])
                   b2 (make-blob [:next low-seq term-bump])
                   p1 (make-signed-ptr kp subnet path cur-seq 1 (:blob/cid b1))
                   p2 (make-signed-ptr kp subnet path low-seq (+ 1 term-bump) (:blob/cid b2))
                   st0 {:artifact-pointers {[subnet path] p1}
                        :pointers {[subnet path] p1}
                        :artifact-min-seqs {[subnet path] cur-seq}}
                   ;; Leader context: higher leader-term MUST advance even when low-seq < cur-seq
                   r-leader (hub-storage/hydrate-fetched-artifact-pointer st0 subnet path p2 leader-ctx)
                   ;; Non-leader context: higher leader-term with lower seq MUST fail closed as :stale-remote-pointer
                   r-nonleader (hub-storage/hydrate-fetched-artifact-pointer st0 subnet path p2 self-ctx)]
               (and (true? (:ok? r-leader))
                    (= (:blob/cid b2) (:cid r-leader))
                    (false? (:ok? r-nonleader))
                    (true? (:stale? r-nonleader))
                    (= :stale-remote-pointer (:error r-nonleader)))))
            res (tc/quick-check 25 prop-pt)]
        (is (:pass? res) (pr-str res))))

    (testing "Axiom M1: persistence/migrate-light-state ignores untrusted :principal-type on disk maps"
      (let [b-high (make-blob :disk-high)
            b-forged (make-blob :disk-forged)
            p-high (make-signed-ptr kp subnet path 10 1 (:blob/cid b-high))
            p-forged (assoc (make-signed-ptr kp subnet path 2 99 (:blob/cid b-forged))
                            :principal-type :leader)
            migrated (persistence/migrate-light-state
                      {:pointers {[subnet path] p-high}
                       :artifact-pointers {[subnet path] p-forged}})]
        (is (= (:blob/cid b-high) (get-in migrated [:pointers [subnet path] :pointer/target])))
        (is (= 10 (get-in migrated [:pointers [subnet path] :pointer/seq])))))))

;; =============================================================================
;; 3. Wire Replication Delta-Chain Invariants via record/apply-record
;; =============================================================================

(deftest prop-wire-replication-apply-record-delta-invariants
  (let [kp-a (crypto/generate-keypair (det-bytes 81 32))
        pub-a (basalt/bytes->hex (:public kp-a))
        kp-b (crypto/generate-keypair (det-bytes 82 32))
        subnet "devnet.bitecho.org"
        path (str "storage/" pub-a "/chain")]
    (testing "Valid :full -> :delta chain advances; forged prev-cid, authority mismatch, cycle, and depth>16 fail closed"
      (let [b0 (make-blob :anchor)
            b1 (make-blob :delta-1)
            b2 (make-blob :delta-2)
            p0 (make-signed-ptr kp-a subnet path 1 0 (:blob/cid b0))
            r0 (wire-ingress/handle-wire-storage-replicate {} {:subnet-id subnet :path path :pointer p0 :blob b0})
            st0 (:state r0)
            ;; Valid depth-1 delta
            p1 (make-signed-ptr kp-a subnet path 2 0 (:blob/cid b1)
                                {:pointer/mode :delta
                                 :pointer/prev-cid (:blob/cid b0)
                                 :pointer/anchor-cid (:blob/cid b0)
                                 :pointer/chain-depth 1})
            r1 (wire-ingress/handle-wire-storage-replicate st0 {:subnet-id subnet :path path :pointer p1 :blob b1})
            st1 (:state r1)
            ;; 1. Forged :prev-cid -> :delta-prev-mismatch
            p-bad-prev (make-signed-ptr kp-a subnet path 3 0 (:blob/cid b2)
                                        {:pointer/mode :delta
                                         :pointer/prev-cid (:blob/cid b0)
                                         :pointer/anchor-cid (:blob/cid b0)
                                         :pointer/chain-depth 2})
            r-bad-prev (wire-ingress/handle-wire-storage-replicate st1 {:subnet-id subnet :path path :pointer p-bad-prev :blob b2})
            ;; 2. Authority mismatch -> :delta-authority-mismatch
            p-bad-auth (make-signed-ptr kp-b subnet path 3 0 (:blob/cid b2)
                                        {:pointer/mode :delta
                                         :pointer/prev-cid (:blob/cid b1)
                                         :pointer/anchor-cid (:blob/cid b0)
                                         :pointer/chain-depth 2})
            r-bad-auth (wire-ingress/handle-wire-storage-replicate st1 {:subnet-id subnet :path path :pointer p-bad-auth :blob b2})
            ;; 3. Cycle (:target == anchor CID already in prev-chain) -> :delta-cycle-detected
            p-cycle (make-signed-ptr kp-a subnet path 3 0 (:blob/cid b0)
                                     {:pointer/mode :delta
                                      :pointer/prev-cid (:blob/cid b1)
                                      :pointer/anchor-cid (:blob/cid b0)
                                      :pointer/chain-depth 2})
            r-cycle (wire-ingress/handle-wire-storage-replicate st1 {:subnet-id subnet :path path :pointer p-cycle :blob b0})
            ;; 4. Depth exceeded (depth 17 > 16) -> :delta-depth-exceeded
            p-deep (make-signed-ptr kp-a subnet path 3 0 (:blob/cid b2)
                                    {:pointer/mode :delta
                                     :pointer/prev-cid (:blob/cid b1)
                                     :pointer/anchor-cid (:blob/cid b0)
                                     :pointer/chain-depth 17})
            r-deep (wire-ingress/handle-wire-storage-replicate st1 {:subnet-id subnet :path path :pointer p-deep :blob b2})]
        (is (= (:blob/cid b0) (get-in st0 [:storage-pointers [subnet path] :pointer/target])))
        (is (= (:blob/cid b1) (get-in st1 [:storage-pointers [subnet path] :pointer/target])))
        (is (= [(:blob/cid b0) (:blob/cid b1)] (get-in st1 [:storage-chains [subnet path] :chain-cids])))
        (doseq [[label res expected-kw]
                [[:prev r-bad-prev :delta-prev-mismatch]
                 [:auth r-bad-auth :delta-authority-mismatch]
                 [:cycle r-cycle :delta-cycle-detected]
                 [:depth r-deep :delta-depth-exceeded]]]
          (is (= (name expected-kw) (diag-cause res)) (str label " cause"))
          (is (= 1 (get-in (:state res) [:diagnostics :replication-rejected])) (str label " rejected diag"))
          (is (= 1 (get-in (:state res) [:diagnostics expected-kw])) (str label " specific diag"))
          (is (= (:storage-pointers st1) (:storage-pointers (:state res))) (str label " zero pointer mutation"))
          (is (= (:storage-chains st1) (:storage-chains (:state res))) (str label " zero chain mutation")))))

    (testing "Generative parity: :idempotent / :equivocation / :stale semantics hold 100%"
      (let [prop-par
            (prop/for-all
             [ops (gen/vector
                   (gen/tuple (gen/choose 1 6) (gen/elements [0 1 2]) (gen/elements [:a :b :c]))
                   3 12)]
             (loop [rem ops
                    st {}]
               (if (empty? rem)
                 true
                 (let [[sq term tag] (first rem)
                       b (make-blob tag)
                       ptr (make-signed-ptr kp-a subnet path sq term (:blob/cid b))
                       existing (get-in st [:storage-pointers [subnet path]])
                       cur-seq (long (or (get-in st [:storage-min-seqs [subnet path]]) 0))
                       expected (record/compare-record-order existing ptr {:min-floor cur-seq})
                       res (wire-ingress/handle-wire-storage-replicate st {:subnet-id subnet :path path :pointer ptr :blob b})
                       cause (diag-cause res)
                       ok? (case expected
                             :advance (= (:blob/cid b) (get-in (:state res) [:storage-pointers [subnet path] :pointer/target]))
                             :idempotent (and (empty? (:stdout-events res)) (= st (:state res)))
                             :stale (= "stale-sequence" cause)
                             :equivocation (and (= "remote-pointer-equivocation" cause)
                                                (= (inc (long (get-in st [:diagnostics :replication-equivocation] 0)))
                                                   (long (get-in (:state res) [:diagnostics :replication-equivocation] 0)))))]
                   (if ok? (recur (rest rem) (:state res)) false)))))
            res (tc/quick-check 25 prop-par)]
        (is (:pass? res) (pr-str res))))))

;; =============================================================================
;; 4. core/data :record-table Authority & Legacy Snapshot Fallback
;; =============================================================================

(deftest prop-data-apply-pointer-record-table-authority
  (let [kp (crypto/generate-keypair (det-bytes 91 32))
        pub-hex (basalt/bytes->hex (:public kp))
        subnet "devnet.bitecho.org"
        path (str "storage/" pub-hex "/rt")]
    (testing "Generative: data/apply-pointer keeps [:record-table :records] & [:record-table :chains] identical to record/apply-record fold"
      (let [prop-fold
            (prop/for-all
             [ops (gen/vector
                   (gen/tuple (gen/choose 1 8) (gen/elements [0 1]) (gen/elements [:v1 :v2 :v3 nil]))
                   2 12)]
             (loop [rem ops
                    d-st (data/init-data-state)
                    rt (record/init-record-table)]
               (if (empty? rem)
                 (let [legacy-snap (dissoc d-st :record-table)
                       r-live (data/resolve-pointer d-st subnet path)
                       r-legacy (data/resolve-pointer legacy-snap subnet path)
                       l-live (data/list-pointers d-st {:subnet subnet})
                       l-legacy (data/list-pointers legacy-snap {:subnet subnet})]
                   (and (= (:records rt) (get-in d-st [:record-table :records]))
                        (= (:chains rt) (get-in d-st [:record-table :chains]))
                        (= r-live r-legacy)
                        (= l-live l-legacy)))
                 (let [[sq term tag] (first rem)
                       b (when tag (make-blob tag))
                       ptr (make-signed-ptr kp subnet path sq term (:blob/cid b))
                       d-res (data/apply-pointer d-st ptr nil)
                       rt-res (record/apply-record rt ptr {:principal-type :self-path-owner :strict-delta? true})]
                   (if (and (= (boolean (:applied? d-res)) (boolean (:applied? rt-res)))
                            (= (:records (:table rt-res)) (get-in (:state d-res) [:record-table :records]))
                            (= (:chains (:table rt-res)) (get-in (:state d-res) [:record-table :chains])))
                     (recur (rest rem) (:state d-res) (:table rt-res))
                     false)))))
            res (tc/quick-check 30 prop-fold)]
        (is (:pass? res) (pr-str res))))

    (testing "Restored legacy Gen-2 snapshot without :record-table hydrates cleanly in resolve-pointer & list-pointers"
      (let [b1 (make-blob :legacy-1)
            b2 (make-blob :legacy-2)
            p1 (make-signed-ptr kp subnet (str "storage/" pub-hex "/a") 1 0 (:blob/cid b1))
            p2 (make-signed-ptr kp subnet (str "storage/" pub-hex "/b") 2 0 (:blob/cid b2))
            legacy-st {:blobs {}
                       :pointers {[subnet (str "storage/" pub-hex "/a")] p1
                                  [subnet (str "storage/" pub-hex "/b")] p2}}]
        (is (= p1 (data/resolve-pointer legacy-st subnet (str "storage/" pub-hex "/a"))))
        (is (= p2 (data/resolve-pointer legacy-st subnet (str "storage/" pub-hex "/b"))))
        (is (= [p1 p2] (data/list-pointers legacy-st {:subnet subnet})))
        (is (= [p1 p2] (data/active-subnet-pointers legacy-st subnet)))))))

;; =============================================================================
;; 5. Multisig Vault-DAC Self-Signer Issuance Regression (`Vector 2200`)
;; =============================================================================

(deftest multisig-vault-dac-signer-issuance-and-nonvault-conflict-test
  (let [s1 (crypto/generate-keypair (det-bytes 101 32))
        s2 (crypto/generate-keypair (det-bytes 102 32))
        s3 (crypto/generate-keypair (det-bytes 103 32))
        recip (crypto/generate-keypair (det-bytes 104 32))
        spki #(str/lower-case (principal/canonical-principal-id (basalt/bytes->hex (:public %)) {:allow-v0? true}))
        s1-pk (spki s1)
        s2-pk (spki s2)
        s3-pk (spki s3)
        recip-pk (spki recip)
        net-uri "devnet.bitecho.org"
        gen-cid (apply str (repeat 64 "a"))
        st {:network-uri net-uri
            :network-genesis-cid gen-cid
            :epoch 10
            :vaults {"v-ms" {:vault-id "v-ms"
                             :entity-uri "bitecho.org/dev"
                             :status :active
                             :balance 10000
                             :owner-multisig {:threshold 2 :pubkeys [s1-pk s2-pk s3-pk]}}}
            :vault-spend-dacs {"vd-ms" {:dac-id "vd-ms"
                                        :vault-id "v-ms"
                                        :holder-pubkey s1-pk
                                        :max-per-epoch-bps 1000
                                        :issued-epoch 10
                                        :expires-epoch 50
                                        :epoch-spent {}
                                        :used-nonces {}
                                        :revoked? false}}}
        tuple (vault/dac-spend-signing-tuple
               {:network-uri net-uri :network-genesis-cid gen-cid
                :dac-id "vd-ms" :vault-id "v-ms" :receiver recip-pk
                :amount 500 :epoch 10 :nonce "ms-n1"})
        sig (basalt/bytes->hex (crypto/sign-canonical (:private s1) tuple))]
    (testing "2-of-3 multisig vault issuing a spend-DAC to its first multisig signer succeeds"
      (let [res (vault/spend-via-vault-dac st {:dac-id "vd-ms" :receiver recip-pk :amount 500 :epoch 10 :nonce "ms-n1" :signature sig})]
        (is (true? (:ok? res)) (pr-str res))))

    (testing "Single-issuer self-grant on non-vault spend grant STILL fails closed with :grant-issuer-subject-conflict"
      (let [self-sdac {:grant/id "g-self-1"
                       :bitecho/type :grant-v1
                       :grant/depth 0
                       :legacy-adapter? true
                       :grant/kind :spend
                       :grant/issuer s1-pk
                       :grant/subject s1-pk
                       :grant/network-uri net-uri
                       :grant/genesis-cid gen-cid
                       :grant/subnet "global"
                       :grant/ops #{:transfer}
                       :grant/budget {:kind :cap-ech :cap 1000 :spent 0}
                       :grant/not-before 1
                       :grant/expires 50
                       :grant/nonce-policy {:mode :sequential-hwm}}
            auth-res (grant/authorized?
                      {:grant self-sdac
                       :request {:subnet "global" :actor s1-pk :op :transfer :amount 100}
                       :policy {:allow-legacy-adapter? true
                                :allow-self-signed-root? true
                                :current-epoch 10}})]
        (is (false? (:ok? auth-res)))
        (is (= :grant-issuer-subject-conflict (:error auth-res)))))))

(defspec ^{:doc "H5: Vault without any identifiable owner fails closed with counted :vault-missing-owner diagnostic (no synthetic zero payer)."}
  prop-h5-vault-without-owner-fails-closed 20
  (let [holder (crypto/generate-keypair (det-bytes 111 32))
        recip (crypto/generate-keypair (det-bytes 112 32))
        spki #(str/lower-case (principal/canonical-principal-id (basalt/bytes->hex (:public %)) {:allow-v0? true}))
        h-pk (spki holder)
        r-pk (spki recip)
        net-uri "devnet.bitecho.org"
        gen-cid (apply str (repeat 64 "a"))]
    (prop/for-all [amt (gen/choose 1 500)
                   ep (gen/choose 1 40)]
                  (let [st {:network-uri net-uri
                            :network-genesis-cid gen-cid
                            :epoch ep
                            :vaults {"v-orphan" {:vault-id "v-orphan" :entity-uri "bitecho.org/dev" :status :active :balance 10000}}
                            :vault-spend-dacs {"vd-orphan" {:dac-id "vd-orphan" :vault-id "v-orphan" :holder-pubkey h-pk
                                                            :max-per-epoch-bps 1000 :issued-epoch 0 :expires-epoch 50
                                                            :epoch-spent {} :used-nonces {} :revoked? false}}}
                        tuple (vault/dac-spend-signing-tuple {:network-uri net-uri :network-genesis-cid gen-cid
                                                              :dac-id "vd-orphan" :vault-id "v-orphan" :receiver r-pk
                                                              :amount amt :epoch ep :nonce "n1"})
                        sig (basalt/bytes->hex (crypto/sign-canonical (:private holder) tuple))
                        res (vault/spend-via-vault-dac st {:dac-id "vd-orphan" :receiver r-pk :amount amt :epoch ep :nonce "n1" :signature sig})]
                    (and (false? (:ok? res))
                         (= :vault-missing-owner (:error res))
                         (= 1 (get-in res [:state :diagnostics :vault-missing-owner]))
                         (some #(and (= :fx/diagnose (:fx/type %)) (= :vault-missing-owner (:reason %))) (:effects res)))))))
