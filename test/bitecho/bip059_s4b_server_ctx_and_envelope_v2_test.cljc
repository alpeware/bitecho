(ns bitecho.bip059-s4b-server-ctx-and-envelope-v2-test
  "Rule 1 Strict-TDD generative + adversarial verification for BIP-059 Wave S4b:
   - Unified cross-stack Spend-DAC spend/reserve ledger (`voucher-atom` + `gw-atom`, Bug #9a)
   - Atomic `:enforce` reserve-before-write storage `:per-byte` metering (Bug #9b)
   - Zero-cost public-web chunk-ACL bypass (`6b83c0f`) in `bitecho.rpc.server-ctx`
   - Lossless v1 <-> pre-shaped internal Call/Reply converters
   - Design-only Envelope v2 (`:v 2`) 8-family closed `type-table`, `:dtls-attestation`
     wire-stripping, and 12 cross-runtime golden vectors (`GV-CALL-01..08`, `GV-ENV2-01..04`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])))

;; =============================================================================
;; Test Fixtures
;; =============================================================================

(defn- make-test-kp
  [seed-str]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes seed-str)))]
    {:priv (:private kp)
     :pub (basalt/bytes->hex (:public kp))}))

(defn- make-signed-spend-dac
  [issuer-kp holder-pub dac-id cap expiry-epoch]
  (spend-dac/issue-spend-dac
   (:pub issuer-kp)
   (:priv issuer-kp)
   {:dac-id dac-id
    :holder holder-pub
    :cap (long cap)
    :issued-epoch 1
    :expiry-epoch (long expiry-epoch)
    :allowed-ops #{:blob-put :blob-put-chunk :blob-get-chunk :pointer-put :datalog-query}}))

(defn- make-voucher
  [dac vseq nonce]
  (assoc dac
         :seq vseq
         :nonce nonce))

;; =============================================================================
;; 1. Rule-1 Generative Cross-Stack Spend Conservation (Bug #9a + #9b)
;; =============================================================================

(def ^:private gen-cross-stack-cmd
  (gen/one-of
   [(gen/fmap (fn [[amt write-ok?]]
                {:cmd :storage-write :amount amt :write-ok? write-ok?})
              (gen/tuple (gen/choose 1 40) gen/boolean))
    (gen/fmap (fn [amt]
                {:cmd :storage-reserve-only :amount amt})
              (gen/choose 1 35))
    (gen/return {:cmd :storage-commit-oldest})
    (gen/return {:cmd :storage-release-oldest})
    (gen/fmap (fn [[amt exec-ok?]]
                {:cmd :gw-call :amount amt :exec-ok? exec-ok?})
              (gen/tuple (gen/choose 1 40) gen/boolean))]))

(deftest prop-cross-stack-spend-conservation-test
  (testing "100-trial stateful command model proves zero cross-stack double-spend (Bug #9a) and zero unbilled :enforce writes (Bug #9b)"
    (let [issuer (make-test-kp "s4b-issuer")
          caller (make-test-kp "s4b-caller")
          prov (make-test-kp "s4b-prov")
          dac-id "dac-cross-stack-1"
          res
          (tc/quick-check
           100
           (prop/for-all [raw-cap (gen/choose 20 160)
                          core-spent-frac (gen/choose 0 50)
                          cmds (gen/vector gen-cross-stack-cmd 1 25)]
                         (let [core-spent (quot (* raw-cap core-spent-frac) 100)
                               dac (make-signed-spend-dac issuer (:pub caller) dac-id raw-cap 500)
                               gw0 (let [[g1 _] (gw/transition-gateway
                                                 (gw/init-gateway-state {:provider-principal (:pub prov)
                                                                         :signing-configured? true})
                                                 {:type :register-service
                                                  :service (assoc (gw/make-native-datalog-service-spec
                                                                   {:recipient-principal (:pub prov)
                                                                    :settlement-mode :burn
                                                                    :price-ech 1})
                                                                  :pricing-model :fuel-ceiling)})]
                                     g1)
                               svc (get-in gw0 [:services gw/native-datalog-service-id])
                               init {:v-st (transport-rpc/init-voucher-ledger-state)
                                     :gw-st gw0
                                     :pending-storage []
                                     :next-seq 1
                                     :writes-committed 0
                                     :writes-billed 0
                                     :ok? true}
                               final
                               (reduce
                                (fn [{:keys [v-st gw-st pending-storage next-seq writes-committed writes-billed ok?] :as acc} c]
                                  (if-not ok?
                                    acc
                                    (let [assert-inv
                                          (fn [vs gs wc wb]
                                            (let [tot (server-ctx/effective-cross-stack-used vs gs dac-id core-spent)]
                                              (and (<= tot raw-cap)
                                                   (>= tot core-spent)
                                                   (= wc wb))))]
                                      (case (:cmd c)
                                        :storage-write
                                        (let [v (make-voucher dac next-seq (str "s-" next-seq))
                                              [v1 r1] (server-ctx/reserve-storage-voucher
                                                       v-st gw-st
                                                       {:op :blob-put :voucher v :req-id (str "r-" next-seq)
                                                        :charge-amount (:amount c) :core-spent core-spent}
                                                       {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revoked-dacs #{}})]
                                          (if-not (:ok? r1)
                                            (assoc acc :v-st v1 :ok? (assert-inv v1 gw-st writes-committed writes-billed))
                                ;; Only attempt write AFTER reservation succeeds!
                                            (if (:write-ok? c)
                                              (let [[v2 r2] (server-ctx/commit-storage-voucher v1 (:reserve-id r1)
                                                                                               {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revoked-dacs #{}})]
                                                (if (:ok? r2)
                                                  (assoc acc
                                                         :v-st v2
                                                         :next-seq (inc next-seq)
                                                         :writes-committed (inc writes-committed)
                                                         :writes-billed (inc writes-billed)
                                                         :ok? (assert-inv v2 gw-st (inc writes-committed) (inc writes-billed)))
                                                  (assoc acc :v-st v2 :ok? false)))
                                  ;; Write failed -> release reservation cleanly, 0 billed, 0 written!
                                              (let [[v2 _] (server-ctx/release-storage-voucher v1 (:reserve-id r1))]
                                                (assoc acc
                                                       :v-st v2
                                                       :next-seq (inc next-seq)
                                                       :ok? (assert-inv v2 gw-st writes-committed writes-billed))))))

                                        :storage-reserve-only
                                        (let [v (make-voucher dac next-seq (str "sr-" next-seq))
                                              [v1 r1] (server-ctx/reserve-storage-voucher
                                                       v-st gw-st
                                                       {:op :blob-put :voucher v :req-id (str "rr-" next-seq)
                                                        :charge-amount (:amount c) :core-spent core-spent}
                                                       {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revoked-dacs #{}})]
                                          (if (:ok? r1)
                                            (assoc acc
                                                   :v-st v1
                                                   :pending-storage (conj pending-storage (:reserve-id r1))
                                                   :next-seq (inc next-seq)
                                                   :ok? (assert-inv v1 gw-st writes-committed writes-billed))
                                            (assoc acc :v-st v1 :ok? (assert-inv v1 gw-st writes-committed writes-billed))))

                                        :storage-commit-oldest
                                        (if (empty? pending-storage)
                                          acc
                                          (let [rid (first pending-storage)
                                                [v1 r1] (server-ctx/commit-storage-voucher v-st rid
                                                                                           {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revoked-dacs #{}})]
                                            (assoc acc
                                                   :v-st v1
                                                   :pending-storage (subvec pending-storage 1)
                                                   :writes-committed (if (:ok? r1) (inc writes-committed) writes-committed)
                                                   :writes-billed (if (:ok? r1) (inc writes-billed) writes-billed)
                                                   :ok? (and (:ok? r1)
                                                             (assert-inv v1 gw-st (inc writes-committed) (inc writes-billed))))))

                                        :storage-release-oldest
                                        (if (empty? pending-storage)
                                          acc
                                          (let [rid (first pending-storage)
                                                [v1 _] (server-ctx/release-storage-voucher v-st rid)]
                                            (assoc acc
                                                   :v-st v1
                                                   :pending-storage (subvec pending-storage 1)
                                                   :ok? (assert-inv v1 gw-st writes-committed writes-billed))))

                                        :gw-call
                                        (let [amt (long (:amount c))
                                              rid (str "gw-" next-seq)
                                              payload {:q next-seq}
                                              psha (gw/canonical-payload-sha256 payload)
                                              q {:service-id gw/native-datalog-service-id
                                                 :op :datalog-query
                                                 :manifest-cid (:manifest-cid svc)
                                                 :descriptor-hash (:descriptor-hash svc)
                                                 :settlement-mode :burn
                                                 :recipient-principal (:pub prov)
                                                 :pricing-model :fuel-ceiling
                                                 :max-price-ech amt
                                                 :quoted-epoch 10
                                                 :quote-expires-epoch 50}
                                              qh (gw/compute-quote-hash q)
                                              ca (gw/sign-caller-auth (:priv caller)
                                                                      {:channel-id dac-id
                                                                       :holder (:pub caller)
                                                                       :recipient-principal (:pub prov)
                                                                       :settlement-mode :burn
                                                                       :max-price-ech amt
                                                                       :quote-hash qh
                                                                       :req-id rid
                                                                       :payload-sha256 psha
                                                                       :seq next-seq})
                                              eff-meta (server-ctx/cross-stack-gateway-channel-meta
                                                        v-st
                                                        {:channel-id dac-id
                                                         :channel-cap (max 0 (- raw-cap core-spent))
                                                         :channel-raw-cap raw-cap
                                                         :channel-spent core-spent
                                                         :channel-expiry-epoch 500
                                                         :faucet-dac? false})
                                              seq-ok? (server-ctx/cross-stack-seq-fresh? v-st dac-id next-seq)]
                                          (if-not seq-ok?
                                            (assoc acc :ok? (assert-inv v-st gw-st writes-committed writes-billed))
                                            (let [adm (gw/admit-native-datalog-gateway-request
                                                       gw-st
                                                       {:sender (:pub caller)
                                                        :req-id rid
                                                        :payload payload
                                                        :current-epoch 10
                                                        :now-ms (* next-seq 100)
                                                        :channel-id dac-id
                                                        :channel-cap (:channel-cap eff-meta)
                                                        :channel-raw-cap (:channel-raw-cap eff-meta)
                                                        :channel-spent (:channel-spent eff-meta)
                                                        :channel-expiry-epoch 500
                                                        :faucet-dac? false
                                                        :payment {:dac-id dac-id
                                                                  :max-price-ech amt
                                                                  :quote-binding q
                                                                  :caller-auth ca}})
                                                  gw1 (:gateway adm)]
                                              (if-not (:ok? adm)
                                                (assoc acc :gw-st gw1 :ok? (assert-inv v-st gw1 writes-committed writes-billed))
                                                (let [comp (gw/complete-native-datalog-gateway-request
                                                            gw1
                                                            {:lease-id (:lease-id adm)
                                                             :generation (:generation adm)
                                                             :ok? (:exec-ok? c)
                                                             :result {:rows []}
                                                             :error (when-not (:exec-ok? c) :boom)
                                                             :actual-charge-ech amt
                                                             :now-ms (+ (* next-seq 100) 10)
                                                             :current-epoch 10
                                                             :provider-privkey (:priv prov)})
                                                      gw2 (:gateway comp)]
                                                  (assoc acc
                                                         :gw-st gw2
                                                         :next-seq (inc next-seq)
                                                         :ok? (assert-inv v-st gw2 writes-committed writes-billed)))))))))))
                                init
                                cmds)]
                           (:ok? final))))]
      (is (:pass? res) (str "Cross-stack spend conservation failed: " (pr-str res))))))

;; =============================================================================
;; 2. Rule-1 Generative v1 <-> Internal Call/Reply Lossless Roundtrip
;; =============================================================================

(def ^:private gen-simple-val
  (gen/one-of [gen/small-integer gen/string-alphanumeric gen/boolean]))

(def ^:private gen-simple-map
  (gen/map (gen/elements [:a :b :c :cid :path :offset :length]) gen-simple-val {:max-elements 4}))

(deftest prop-v1-internal-call-reply-lossless-roundtrip-test
  (testing "100-trial lossless roundtrip for :rpc-req, :peer-rpc-req, :rpc-res, :peer-rpc-res"
    (let [res
          (tc/quick-check
           100
           (prop/for-all [kind (gen/elements [:rpc-req :peer-rpc-req])
                          op (gen/elements [:chain-state :blob-get-chunk :blob-put :pointer-get :datalog-query :devops/status :plugin.echo/run])
                          req-id (gen/not-empty gen/string-alphanumeric)
                          payload gen-simple-map
                          ts-ms (gen/choose 1 100000000)
                          ok? gen/boolean]
                         (let [v1-req {:bitecho/type kind
                                       :type kind
                                       :req-id req-id
                                       :op op
                                       :payload payload
                                       :ts-ms ts-ms}
                               ic (env2/v1-req->internal-call v1-req)
                               v1-req' (env2/internal-call->v1-req ic)
                               v1-res (let [rk (if (= kind :rpc-req) :rpc-res :peer-rpc-res)]
                                        (cond-> {:bitecho/type rk
                                                 :type rk
                                                 :req-id req-id
                                                 :op op
                                                 :ok? ok?}
                                          ok? (assoc :data payload)
                                          (not ok?) (assoc :error :rpc-test-err)))
                               ir (env2/v1-res->internal-reply v1-res)
                               v1-res' (env2/internal-reply->v1-res ir)]
                           (and (= :rpc/call (:t ic))
                                (= v1-req v1-req')
                                (= :rpc/reply (:t ir))
                                (= v1-res v1-res')))))]
      (is (:pass? res) (str "v1 <-> internal Call/Reply roundtrip failed: " (pr-str res))))))

;; =============================================================================
;; 3. Rule-1 Generative Envelope v2 Closed Type-Table & `:dtls-attestation` Strip
;; =============================================================================

(deftest prop-envelope-v2-closed-table-and-dtls-strip-test
  (testing "100-trial Envelope v2 closed 8-family validation & :chain/consensus :dtls-attestation wire-stripping"
    (let [res
          (tc/quick-check
           100
           (prop/for-all [fam (gen/elements (vec (keys env2/envelope-v2-type-table)))
                          bad-fam (gen/elements [:unknown/op :evil/type :rpc/legacy nil "rpc/call"])
                          att-str (gen/not-empty gen/string-alphanumeric)
                          epoch (gen/choose 1 1000000)]
                         (let [valid-env (env2/sample-envelope-v2 fam {:epoch epoch})
                               v-ok (env2/validate-envelope-v2 valid-env)
                               v-bad-t (env2/validate-envelope-v2 (assoc valid-env :t bad-fam))
                               v-bad-v (env2/validate-envelope-v2 (assoc valid-env :v 1))
                   ;; Wire-injected :dtls-attestation MUST be rejected by strict wire validation
                   ;; AND stripped identically by canonical-envelope-v2-sha256!
                               cons-env (env2/sample-envelope-v2 :chain/consensus {:epoch epoch})
                               cons-with-att (assoc cons-env :dtls-attestation {:peer-fp att-str})
                               v-att-wire (env2/validate-envelope-v2 cons-with-att {:from-wire? true})
                               h-clean (env2/canonical-envelope-v2-sha256 cons-env)
                               h-att (env2/canonical-envelope-v2-sha256 cons-with-att)]
                           (and (= 8 (count env2/envelope-v2-type-table))
                                (:ok? v-ok)
                                (not (:ok? v-bad-t))
                                (= :env2-unknown-type (:error v-bad-t))
                                (not (:ok? v-bad-v))
                                (= :env2-unsupported-version (:error v-bad-v))
                                (not (:ok? v-att-wire))
                                (= :env2-wire-dtls-attestation-forbidden (:error v-att-wire))
                                (= h-clean h-att)))))]
      (is (:pass? res) (str "Envelope v2 property failed: " (pr-str res))))))

;; =============================================================================
;; 4. 12 Cross-Runtime Golden Vectors (`GV-CALL-01..08` + `GV-ENV2-01..04`)
;; =============================================================================

(deftest envelope-v2-twelve-cross-runtime-golden-vectors-test
  (testing "All 12 golden vectors validate, roundtrip losslessly, and match pinned cross-runtime SHA-256 on JVM & CLJS"
    (let [vecs env2/golden-vectors]
      (is (= 12 (count vecs)))
      (is (= ["GV-CALL-01" "GV-CALL-02" "GV-CALL-03" "GV-CALL-04"
              "GV-CALL-05" "GV-CALL-06" "GV-CALL-07" "GV-CALL-08"
              "GV-ENV2-01" "GV-ENV2-02" "GV-ENV2-03" "GV-ENV2-04"]
             (mapv :id vecs)))
      (doseq [gv vecs]
        (let [res (env2/verify-golden-vector gv)]
          (is (:ok? res) (str "Golden vector failed: " (:id gv) " -> " (pr-str res))))))))

;; =============================================================================
;; 5. End-to-End `build-server-rpc-ctx`: Cross-Stack Exhaustion, `:enforce`
;;    Reserve-Before-Write Rollback, and Public-Web Chunk-ACL Bypass (`6b83c0f`)
;; =============================================================================

(deftest server-ctx-unified-ledger-enforce-and-public-web-acl-test
  (testing "build-server-rpc-ctx enforces cross-stack Spend-DAC cap, atomic reserve-before-write rollback, and 0-ECH public-web chunk bypass"
    (let [issuer (make-test-kp "ctx-issuer")
          caller (make-test-kp "ctx-caller")
          prov (make-test-kp "ctx-prov")
          dac-id "dac-ctx-1"
          dac (make-signed-spend-dac issuer (:pub caller) dac-id 100 500)
          voucher-atom (atom (transport-rpc/init-voucher-ledger-state))
          meter-atom (atom (transport-rpc/init-storage-metering-state))
          gw0 (first (gw/transition-gateway
                      (gw/init-gateway-state {:provider-principal (:pub prov)
                                              :signing-configured? true})
                      {:type :register-service
                       :service (assoc (gw/make-native-datalog-service-spec
                                        {:recipient-principal (:pub prov)
                                         :settlement-mode :burn
                                         :price-ech 1})
                                       :pricing-model :fuel-ceiling)}))
          gw-atom (atom gw0)
          stored-blobs (atom {})
          fail-next-write? (atom false)
          public-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "public-chunk-data")))
          private-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "private-chunk-data")))
          _ (swap! stored-blobs assoc
                   public-cid {:blob/cid public-cid :blob/bytes (fressian/utf8->bytes "public-chunk-data") :blob/media-type "application/javascript"}
                   private-cid {:blob/cid private-cid :blob/bytes (fressian/utf8->bytes "private-chunk-data") :blob/media-type "application/octet-stream"})
          subnet-st {:subnet-id "bitecho.org/dev"
                     :epoch 10
                     :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 100 :spent 0 :expiry-epoch 500}}}
          ctx (server-ctx/build-server-rpc-ctx
               {:runtime-name "test"
                :config {:storage-metering-policy {:metering-mode :enforce
                                                   :write-ech-per-kib 60
                                                   :read-ech-per-kib 10}
                         :paid-reads-enabled? true
                         :trusted-dac-anchors #{(:pub issuer)}
                         :public-blob-cids #{public-cid}}
                :subnet-read-fn (fn [] subnet-st)
                :current-epoch-fn (fn [] 10)
                :now-ms-fn (fn [] 10000)
                :meter-step-fn (fn [f] (let [box (volatile! nil)] (swap! meter-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                :meter-read-fn (fn [] @meter-atom)
                :voucher-step-fn (fn [f] (let [box (volatile! nil)] (swap! voucher-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                :voucher-read-fn (fn [] @voucher-atom)
                :gw-step-fn (fn [f] (let [box (volatile! nil)] (swap! gw-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                :gw-read-fn (fn [] @gw-atom)
                :gw-sign-fn (fn [payload] (crypto/sign (:priv prov) payload))
                :resolve-cid-blob-fn (fn [cid]
                                       (if-let [b (get @stored-blobs cid)]
                                         {:ok? true :blob b}
                                         {:ok? false :error :not-found}))
                :submit-event-fn (fn [ev]
                                   (if @fail-next-write?
                                     {:ok? false :applied? false :error :disk-full}
                                     (do
                                       (when-let [b (:blob ev)]
                                         (swap! stored-blobs assoc (:blob/cid b) b))
                                       {:ok? true :applied? true})))
                :dl-run-fn (fn [_ _] {:ok? true :data {:results [] :fuel-used 10} :charged-ech 0})})
          handlers (:handlers ctx)]

      ;; 1. Public-web allowlisted chunk bypasses voucher in :enforce mode at 0 ECH!
      (let [r-pub ((:blob-get-chunk handlers) {:cid public-cid :offset 0 :length 1024} {:sender nil :req-id "pub-1"})]
        (is (:ok? r-pub))
        (is (= public-cid (get-in r-pub [:data :cid]))))

      ;; 2. Non-allowlisted private chunk FAILS CLOSED without voucher in :enforce mode!
      (let [r-priv ((:blob-get-chunk handlers) {:cid private-cid :offset 0 :length 1024} {:sender nil :req-id "priv-1"})]
        (is (not (:ok? r-priv)))
        (is (= :storage-voucher-insufficient (:error r-priv))))

      ;; 3. Failed storage write rolls back reservation cleanly (Bug #9b — 0 ECH leaked!)
      (reset! fail-next-write? true)
      (let [r-fail ((:blob-put handlers)
                    {:bytes (fressian/utf8->bytes "blob-fail-1")}
                    {:sender (:pub caller) :req-id "bp-fail" :voucher (make-voucher dac 1 "n-fail")})]
        (is (not (:ok? r-fail)))
        (is (= 0 (server-ctx/effective-cross-stack-used @voucher-atom @gw-atom dac-id 0))))

      ;; 4. Successful :blob-put bills 60 ECH in :enforce mode
      (reset! fail-next-write? false)
      (let [r-put ((:blob-put handlers)
                   {:bytes (fressian/utf8->bytes "blob-ok-1")}
                   {:sender (:pub caller) :req-id "bp-ok" :voucher (make-voucher dac 2 "n-ok")})]
        (is (:ok? r-put))
        (is (= 60 (server-ctx/effective-cross-stack-used @voucher-atom @gw-atom dac-id 0))))

      ;; 5. Cross-stack :datalog-query for 50 ECH on SAME dac-id (only 40 ECH left!) MUST FAIL CLOSED (Bug #9a)!
      (let [svc (get-in @gw-atom [:services gw/native-datalog-service-id])
            q-body {:where []}
            psha (gw/canonical-payload-sha256 {:datalog q-body})
            qb {:service-id gw/native-datalog-service-id
                :op :datalog-query
                :manifest-cid (:manifest-cid svc)
                :descriptor-hash (:descriptor-hash svc)
                :settlement-mode :burn
                :recipient-principal (:pub prov)
                :pricing-model :fuel-ceiling
                :max-price-ech 50
                :quoted-epoch 10
                :quote-expires-epoch 50}
            qh (gw/compute-quote-hash qb)
            ca (gw/sign-caller-auth (:priv caller)
                                    {:channel-id dac-id
                                     :holder (:pub caller)
                                     :recipient-principal (:pub prov)
                                     :settlement-mode :burn
                                     :max-price-ech 50
                                     :quote-hash qh
                                     :req-id "dl-over"
                                     :payload-sha256 psha
                                     :seq 3})
            r-dl ((:datalog-query handlers)
                  {:datalog q-body
                   :payment {:dac-id dac-id :max-price-ech 50 :quote-binding qb :caller-auth ca}}
                  {:sender (:pub caller) :req-id "dl-over"})]
        (is (not (:ok? r-dl)))
        (is (= :rpc-insufficient-balance (:error r-dl))))

      ;; 6. Cross-stack :datalog-query with replayed seq 2 (already used by :blob-put!) MUST FAIL CLOSED!
      (let [svc (get-in @gw-atom [:services gw/native-datalog-service-id])
            q-body {:where []}
            psha (gw/canonical-payload-sha256 {:datalog q-body})
            qb {:service-id gw/native-datalog-service-id
                :op :datalog-query
                :manifest-cid (:manifest-cid svc)
                :descriptor-hash (:descriptor-hash svc)
                :settlement-mode :burn
                :recipient-principal (:pub prov)
                :pricing-model :fuel-ceiling
                :max-price-ech 30
                :quoted-epoch 10
                :quote-expires-epoch 50}
            qh (gw/compute-quote-hash qb)
            ca (gw/sign-caller-auth (:priv caller)
                                    {:channel-id dac-id
                                     :holder (:pub caller)
                                     :recipient-principal (:pub prov)
                                     :settlement-mode :burn
                                     :max-price-ech 30
                                     :quote-hash qh
                                     :req-id "dl-replay"
                                     :payload-sha256 psha
                                     :seq 2})
            r-dl ((:datalog-query handlers)
                  {:datalog q-body
                   :payment {:dac-id dac-id :max-price-ech 30 :quote-binding qb :caller-auth ca}}
                  {:sender (:pub caller) :req-id "dl-replay"})]
        (is (not (:ok? r-dl)))
        (is (= :rpc-voucher-replay (:error r-dl)))))))

;; =============================================================================
;; 5b. S4b r2 Regression Tests (Vector H1/H2/M1/M2 + Prism M1/L1/L2)
;; =============================================================================

(deftest s4b-r2-review-fixes-regression-test
  (testing "Vector H1/Prism L1 (read cross-stack cap+seq), Vector H2 (write-fn throw rollback), Vector M1 (gw in-flight seq), Vector M2 (gw-wal-fn fail-closed), Prism M1 (cross-stack lock)"
    (let [issuer (make-test-kp "r2-issuer")
          caller (make-test-kp "r2-caller")
          prov (make-test-kp "r2-prov")
          dac-id "dac-r2-1"
          dac (make-signed-spend-dac issuer (:pub caller) dac-id 100 500)
          voucher-atom (atom (transport-rpc/init-voucher-ledger-state))
          meter-atom (atom (transport-rpc/init-storage-metering-state))
          gw0 (first (gw/transition-gateway
                      (gw/init-gateway-state {:provider-principal (:pub prov)
                                              :signing-configured? true})
                      {:type :register-service
                       :service (assoc (gw/make-native-datalog-service-spec
                                        {:recipient-principal (:pub prov)
                                         :settlement-mode :burn
                                         :price-ech 1})
                                       :pricing-model :fuel-ceiling)}))
          gw-atom (atom gw0)
          svc (get-in @gw-atom [:services gw/native-datalog-service-id])
          lock-calls (atom 0)
          wal-mode (atom :ok)
          throw-write? (atom false)
          priv-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "r2-priv-blob")))
          stored (atom {priv-cid {:blob/cid priv-cid :blob/bytes (fressian/utf8->bytes "r2-priv-blob") :blob/media-type "application/octet-stream"}})
          subnet-st {:subnet-id "bitecho.org/dev"
                     :epoch 10
                     :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 100 :spent 0 :expiry-epoch 500}}}
          mk-ctx (fn []
                   (server-ctx/build-server-rpc-ctx
                    {:runtime-name "test"
                     :config {:storage-metering-policy {:metering-mode :enforce
                                                        :write-ech-per-kib 40
                                                        :read-ech-per-kib 25}
                              :paid-reads-enabled? true
                              :trusted-dac-anchors #{(:pub issuer)}}
                     :subnet-read-fn (fn [] subnet-st)
                     :current-epoch-fn (fn [] 10)
                     :now-ms-fn (fn [] 20000)
                     :cross-stack-lock-fn (fn [f] (swap! lock-calls inc) (f))
                     :meter-step-fn (fn [f] (let [box (volatile! nil)] (swap! meter-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                     :meter-read-fn (fn [] @meter-atom)
                     :voucher-step-fn (fn [f] (let [box (volatile! nil)] (swap! voucher-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                     :voucher-read-fn (fn [] @voucher-atom)
                     :gw-step-fn (fn [f] (let [box (volatile! nil)] (swap! gw-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                     :gw-read-fn (fn [] @gw-atom)
                     :gw-wal-fn (fn [effs]
                                  (let [kinds (set (keep #(get-in % [:record :kind]) effs))]
                                    (cond
                                      (and (= :fail-reserve @wal-mode) (contains? kinds :reserve))
                                      {:ok? false :error :disk-io-reserve}
                                      (and (= :fail-commit @wal-mode) (contains? kinds :commit))
                                      {:ok? false :error :disk-io-commit}
                                      :else {:ok? true})))
                     :gw-sign-fn (fn [payload] (crypto/sign (:priv prov) payload))
                     :resolve-cid-blob-fn (fn [cid]
                                            (if-let [b (get @stored cid)]
                                              {:ok? true :blob b}
                                              {:ok? false :error :not-found}))
                     :submit-event-fn (fn [_]
                                        (when @throw-write?
                                          (throw (ex-info "disk exploded" {:cause :io})))
                                        {:ok? true :applied? true})
                     :dl-run-fn (fn [_ _] {:ok? true :data {:results [] :fuel-used 10} :charged-ech 0})}))
          mk-dl-req (fn [rid amt vseq]
                      (let [q-body {:where []}
                            psha (gw/canonical-payload-sha256 {:datalog q-body})
                            qb {:service-id gw/native-datalog-service-id
                                :op :datalog-query
                                :manifest-cid (:manifest-cid svc)
                                :descriptor-hash (:descriptor-hash svc)
                                :settlement-mode :burn
                                :recipient-principal (:pub prov)
                                :pricing-model :fuel-ceiling
                                :max-price-ech amt
                                :quoted-epoch 10
                                :quote-expires-epoch 50}
                            qh (gw/compute-quote-hash qb)
                            ca (gw/sign-caller-auth (:priv caller)
                                                    {:channel-id dac-id
                                                     :holder (:pub caller)
                                                     :recipient-principal (:pub prov)
                                                     :settlement-mode :burn
                                                     :max-price-ech amt
                                                     :quote-hash qh
                                                     :req-id rid
                                                     :payload-sha256 psha
                                                     :seq vseq})]
                        {:datalog q-body
                         :payment {:dac-id dac-id :max-price-ech amt :quote-binding qb :caller-auth ca}}))]

      ;; 1. Vector H2: throwing inside submit-event-fn MUST release :active-storage-reserves cleanly!
      (reset! throw-write? true)
      (is (thrown? #?(:clj Throwable :cljs js/Error)
                   ((:blob-put (:handlers (mk-ctx)))
                    {:bytes (fressian/utf8->bytes "throw-blob")}
                    {:sender (:pub caller) :req-id "bp-throw" :voucher (make-voucher dac 1 "n-throw")})))
      (is (empty? (:active-storage-reserves @voucher-atom)))
      (is (= 0 (server-ctx/effective-cross-stack-used @voucher-atom @gw-atom dac-id 0)))
      (reset! throw-write? false)

      ;; 2. Vector M1: in-flight gateway reserve with seq 5 blocks storage voucher with seq 5!
      (let [adm (gw/admit-native-datalog-gateway-request
                 @gw-atom
                 {:sender (:pub caller)
                  :req-id "dl-inflight-5"
                  :payload {:datalog {:where []}}
                  :current-epoch 10
                  :now-ms 20000
                  :channel-id dac-id
                  :channel-cap 100
                  :channel-raw-cap 100
                  :channel-spent 0
                  :channel-expiry-epoch 500
                  :faucet-dac? false
                  :payment (:payment (mk-dl-req "dl-inflight-5" 80 5))})
            _ (reset! gw-atom (:gateway adm))
            vchk-same-seq (server-ctx/verify-cross-stack-voucher-balance
                           (make-voucher dac 5 "n-seq5") @voucher-atom @gw-atom
                           {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revoked-dacs #{} :op :blob-put :req-id "bp-5"})]
        (is (not (:ok? vchk-same-seq)))
        (is (= :voucher-replay (:reason vchk-same-seq)))

        ;; 3. Vector H1 + Prism L1: read (:blob-get-chunk, 25 ECH) sees 80 ECH active gateway reserve (only 20 ECH left!) -> FAILS CLOSED!
        (let [r-get ((:blob-get-chunk (:handlers (mk-ctx)))
                     {:cid priv-cid :offset 0 :length 1024}
                     {:sender (:pub caller) :req-id "get-over" :voucher (make-voucher dac 6 "n-get6")})]
          (is (not (:ok? r-get)))
          (is (= :storage-voucher-insufficient (:error r-get))))

        ;; 3b. Axiom L2: :datalog-query remaining-balance deducts active gateway reserve (100 - 80 = 20, so a 25 ECH request fails closed on insufficient balance, NOT over-admitting)
        (let [r-dl-over ((:datalog-query (:handlers (mk-ctx)))
                         (mk-dl-req "dl-over-rem" 25 6)
                         {:sender (:pub caller) :req-id "dl-over-rem"})]
          (is (not (:ok? r-dl-over)))
          (is (= :rpc-insufficient-balance (:error r-dl-over))))

        ;; Release gateway in-flight lease before WAL tests
        (let [rel (gw/complete-native-datalog-gateway-request
                   @gw-atom {:lease-id (:lease-id adm) :generation (:generation adm)
                             :ok? false :error :test-release :now-ms 20001 :current-epoch 10})]
          (reset! gw-atom (:gateway rel))))

      ;; 3c. Axiom L1: malformed non-numeric :offset / :length in :blob-get-chunk fails cleanly with :invalid-chunk-range (no ClassCastException)
      (let [r-bad-off ((:blob-get-chunk (:handlers (mk-ctx)))
                       {:cid priv-cid :offset "bad" :length 1024}
                       {:sender (:pub caller) :req-id "get-bad-off"})
            r-bad-len ((:blob-get-chunk (:handlers (mk-ctx)))
                       {:cid priv-cid :offset 0 :length "bad"}
                       {:sender (:pub caller) :req-id "get-bad-len"})]
        (is (not (:ok? r-bad-off)))
        (is (= :invalid-chunk-range (:error r-bad-off)))
        (is (not (:ok? r-bad-len)))
        (is (= :invalid-chunk-range (:error r-bad-len))))

      ;; 4. Vector M2 (reserve WAL failure): fails closed :rpc-wal-write-failed AND releases active reserve!
      (reset! wal-mode :fail-reserve)
      (let [r-wal-res ((:datalog-query (:handlers (mk-ctx)))
                       (mk-dl-req "dl-wal-r" 20 7)
                       {:sender (:pub caller) :req-id "dl-wal-r"})]
        (is (not (:ok? r-wal-res)))
        (is (= :rpc-wal-write-failed (:error r-wal-res)))
        (is (empty? (:active-reserves @gw-atom))))

      ;; 5. Vector M2 (commit WAL failure): fails closed :rpc-wal-write-failed WITHOUT returning un-fsynced receipt!
      (reset! wal-mode :fail-commit)
      (let [r-wal-com ((:datalog-query (:handlers (mk-ctx)))
                       (mk-dl-req "dl-wal-c" 20 8)
                       {:sender (:pub caller) :req-id "dl-wal-c"})]
        (is (not (:ok? r-wal-com)))
        (is (= :rpc-wal-write-failed (:error r-wal-com)))
        (is (nil? (:settlement-receipt r-wal-com))))

      ;; 6. Prism M1: cross-stack lock invoked across both storage & gateway paths!
      (is (pos? @lock-calls)))))

;; =============================================================================
;; 6. Static Purity & SCI-Free Ratchet Guards (JVM)
;; =============================================================================

#?(:clj
   (deftest s4b-static-purity-and-ratchet-test
     (testing "src/bitecho/rpc/{server_ctx,envelope_v2}.cljc have 0 atoms, 0 wall-clock, 0 pr-str, 0 SCI/Edamame, 0 direct :diagnostics updates"
       (doseq [path ["src/bitecho/rpc/server_ctx.cljc"
                     "src/bitecho/rpc/envelope_v2.cljc"]]
         (let [src (slurp (io/file path))]
           (is (not (re-find #"\(atom\b" src)) (str path " must not allocate atoms"))
           (is (not (re-find #"System/currentTimeMillis|js/Date" src)) (str path " must not read wall clock"))
           (is (not (re-find #"\(pr-str\b" src)) (str path " must not call pr-str"))
           (is (not (re-find #"update-in[^\n]*:diagnostics" src)) (str path " must not mutate :diagnostics directly"))
           (is (not (re-find #"sci\.core|edamame\.core|bitecho\.economy\.puzzle" src)) (str path " must remain SCI-free")))))))
