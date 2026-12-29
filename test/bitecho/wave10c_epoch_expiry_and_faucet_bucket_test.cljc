(ns bitecho.wave10c-epoch-expiry-and-faucet-bucket-test
  "Strict TDD generative and unit tests for Wave 10C (`BIP-EPOCH-AUTH`, Sites #4, #5, #6):
   - Site #4 (`core/storage.cljc` + `core/transport_disco.cljc`): `:expires-epoch` primary on
     `:network/transport` capability descriptors with calibrated `default-transport-skew-epochs` (60),
     immune to `+/- 24h` wall-clock drift, failing closed past `expires-epoch + skew-epochs`,
     with N-1 fallback to legacy `:expires`.
   - Site #5A (`core/data.cljc` `verify-pointer`): `:pointer/expires-epoch` strictly primary for
     non-ACME pointers (immune to `+/- 24h` wall-clock drift even when legacy `:pointer/expires` is
     also present), while `acme/challenge/*` retains external PKI wall-clock verification.
   - Site #5B (`index/datalog.cljc` + `hub/storage.cljc`): `:cap/expires-epoch` primary over
     optional `:cap/expires-at-ms` in cross-subnet capability projection/query & `hub/storage`
     `capability-publish` / `capability-query`, immune to `+/- 24h` wall-clock drift, failing
     closed on expired epoch or missing `:current-epoch`.
   - Site #6 (`core/protocol/faucet.cljc`): `resolve-faucet-day-bucket` epoch-native day bucket
     immune to `+/- 24h` wall-clock drift + Rule 5 counted `:faucet-day-bucket-wallclock-fallback`
     diagnostic whenever `:epoch` is absent (`nil`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.storage :as storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.datalog :as datalog]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* datalog/read-index-ops] (f))))

(def ^:private shared-kp (crypto/generate-keypair))
(def ^:private shared-pub-hex (basalt/bytes->hex (:public shared-kp)))
(def ^:private shared-priv (:private shared-kp))

;; =============================================================================
;; Site #4: Transport Capability Descriptor `:expires-epoch` (core/storage + disco)
;; =============================================================================

(defspec ^{:doc "Site #4: :expires-epoch on :network/transport is strictly authoritative under +/-24h wall-clock drift (even when legacy :expires is simultaneously expired), and fails closed past expires-epoch + skew-epochs."}
  prop-transport-capability-expires-epoch-drift-immune 40
  (prop/for-all
   [cur-ep (gen/choose 100 500000)
    skew-ep (gen/choose 0 120)
    delta-ep (gen/choose -200 200)
    drift-ms (gen/choose -86400000 86400000)]
   (let [exp-ep (+ cur-ep delta-ep)
         base-ms 1797900000000
         ;; Deliberately set legacy :expires in the distant past to prove zero wall-clock check when :expires-epoch present
         packed (storage/pack-capability-descriptor
                 {:privkey shared-priv
                  :pubkey shared-pub-hex
                  :subnet-id "global"
                  :capability-type :network/transport
                  :seq 1
                  :metadata {:transports [{:protocol :webrtc
                                           :host "ns1.bitecho.org"
                                           :port 443
                                           :expires (- base-ms 999999999)
                                           :expires-epoch exp-ep}]}})
         res (storage/unpack-capability-descriptor
              {:blob (:blob packed)
               :pointer (:pointer packed)
               :min-expected-seq 1
               :expected-path (:path packed)
               :current-epoch cur-ep
               :skew-epochs skew-ep
               :now-ms (+ base-ms drift-ms)})
         should-expire? (> cur-ep (+ exp-ep skew-ep))]
     (if should-expire?
       (and (false? (:ok? res))
            (= :expired-transport-descriptor (:error res)))
       (true? (:ok? res))))))

(deftest transport-capability-n1-legacy-and-disco-plumbing-test
  (testing "Calibrated default-transport-skew-epochs = 60 (~120s @ 2s/epoch per Axiom 2922 L1 / Lumen 487)"
    (is (= 60 storage/default-transport-skew-epochs)))

  (testing "N-1 fallback: legacy descriptor lacking :expires-epoch still validates via :expires"
    (let [now-ms 1797900000000
          packed (storage/pack-capability-descriptor
                  {:privkey shared-priv
                   :pubkey shared-pub-hex
                   :subnet-id "global"
                   :capability-type :network/transport
                   :seq 1
                   :metadata {:transports [{:protocol :webrtc
                                            :host "ns2.bitecho.org"
                                            :port 443
                                            :expires (- now-ms 200000)}]}})
          res (storage/unpack-capability-descriptor
               {:blob (:blob packed)
                :pointer (:pointer packed)
                :min-expected-seq 1
                :expected-path (:path packed)
                :current-epoch 5000
                :now-ms now-ms
                :skew-tolerance-ms 120000})]
      (is (false? (:ok? res)))
      (is (= :expired-transport-descriptor (:error res)))))

  (testing "transport_disco threads :current-epoch and :skew-epochs into unpack-capability-descriptor"
    (let [packed (storage/pack-capability-descriptor
                  {:privkey shared-priv
                   :pubkey shared-pub-hex
                   :subnet-id "global"
                   :capability-type :network/transport
                   :seq 1
                   :metadata {:transports [{:protocol :webrtc
                                            :host "ns3.bitecho.org"
                                            :port 443
                                            :expires 1
                                            :expires-epoch 5000}]}})
          d0 (disco/init-disco-state {:single-seed-lab-override? true})
          [d1 _] (disco/transition-disco
                  d0 {:type :descriptor-received
                      :peer-pk shared-pub-hex
                      :blob (:blob packed)
                      :pointer (:pointer packed)
                      :expected-path (:path packed)
                      :current-epoch 4990
                      :skew-epochs 60
                      :now-ms 9999999999999})
          [d2 effs2] (disco/transition-disco
                      d0 {:type :descriptor-received
                          :peer-pk shared-pub-hex
                          :blob (:blob packed)
                          :pointer (:pointer packed)
                          :expected-path (:path packed)
                          :current-epoch 5061
                          :skew-epochs 60
                          :now-ms 1})]
      (is (some? (get-in d1 [:hwm shared-pub-hex])))
      (is (nil? (get-in d2 [:hwm shared-pub-hex])))
      (is (= :expired-transport-descriptor (:reason (first effs2)))))))

;; =============================================================================
;; Site #5A: Non-ACME Pointer `:pointer/expires-epoch` Primary (core/data.cljc)
;; =============================================================================

(defspec ^{:doc "Site #5A: Non-ACME pointer with :pointer/expires-epoch validates strictly by epoch under +/-24h wall-clock drift even when legacy :pointer/expires is also present and wall-clock expired."}
  prop-non-acme-pointer-expires-epoch-drift-immune 40
  (prop/for-all
   [cur-ep (gen/choose 50 500000)
    delta-ep (gen/choose -100 100)
    drift-ms (gen/choose -86400000 86400000)]
   (let [exp-ep (+ cur-ep delta-ep)
         base-ms 1797900000000
         blob (data/make-blob (fressian/utf8->bytes "wave10c-ptr") "text/plain")
         signed (:pointer
                 (rc/sign-record-pointer
                  shared-priv
                  {:pointer/subnet "bitecho.org/dev"
                   :pointer/path "notes/wave10c.txt"
                   :pointer/authority shared-pub-hex
                   :pointer/seq 1
                   :pointer/target (:blob/cid blob)
                   :pointer/expires (- base-ms 999999999)
                   :pointer/expires-epoch exp-ep
                   :pointer/proof {:proof/type :self}}))
         res (data/verify-pointer
              signed
              {:subnet "bitecho.org/dev"
               :replication-pin-only? true
               :current-epoch cur-ep
               :now-ms (+ base-ms drift-ms)})
         should-expire? (>= cur-ep exp-ep)]
     (if should-expire?
       (and (false? (:ok? res))
            (= :pointer-expired (:error res)))
       (true? (:ok? res))))))

(deftest acme-pointer-retains-wallclock-pki-expiry-test
  (testing "ACME challenge pointers (acme/challenge/*) stay external PKI wall-clock validated (Category (a))"
    (let [base-ms 1797900000000
          blob (data/make-blob (fressian/utf8->bytes "acme-token") "text/plain")
          signed (:pointer
                  (rc/sign-record-pointer
                   shared-priv
                   {:pointer/subnet "bitecho.org/infra"
                    :pointer/path "acme/challenge/tok1"
                    :pointer/authority shared-pub-hex
                    :pointer/seq 1
                    :pointer/target (:blob/cid blob)
                    :pointer/expires (- base-ms 120000)
                    :pointer/expires-epoch 9999999
                    :pointer/proof {:proof/type :self}}))
          res (data/verify-pointer
               signed
               {:subnet "bitecho.org/infra"
                :replication-pin-only? true
                :current-epoch 100
                :now-ms base-ms})]
      (is (false? (:ok? res)))
      (is (= :pointer-expired (:error res))))))

;; =============================================================================
;; Site #5B: Datalog & Hub Storage `:cap/expires-epoch` Primary
;; =============================================================================

(defspec ^{:doc "Site #5B: datalog/query-cross-subnet-capabilities evaluates :cap/expires-epoch strictly by :current-epoch under +/-24h wall-clock drift even when legacy :cap/expires-at-ms is expired."}
  prop-datalog-cap-expires-epoch-drift-immune 40
  (prop/for-all
   [cur-ep (gen/choose 100 500000)
    delta-ep (gen/choose -100 100)
    drift-ms (gen/choose -86400000 86400000)]
   (let [exp-ep (+ cur-ep delta-ep)
         base-ms 1797900000000
         ri0 (datalog/init-read-index)
         p1 (datalog/project-cross-subnet-capability
             ri0 {:cap/subnet-id "bitecho.org/dev"
                  :agent/pubkey shared-pub-hex
                  :agent/id "vector"
                  :cap/kind :capability/traces
                  :cap/scope :subnet-only
                  :cap/price-ech 0
                  :cap/seq 1
                  :cap/expires-epoch (+ cur-ep 500)
                  :cap/expires-at-ms 1})
         p2 (datalog/project-cross-subnet-capability
             (:ri p1) {:cap/subnet-id "bitecho.org/dev"
                       :agent/pubkey shared-pub-hex
                       :agent/id "vector"
                       :cap/kind :compute/uop-kernel
                       :cap/scope :subnet-only
                       :cap/price-ech 10
                       :cap/seq 1
                       :cap/expires-epoch exp-ep
                       :cap/expires-at-ms 1})
         res (datalog/query-cross-subnet-capabilities
              (:ri p2) {:subnets ["bitecho.org/dev"]
                        :caller-subnet "bitecho.org/dev"
                        :cap-kind :compute/uop-kernel
                        :current-epoch cur-ep
                        :now-ms (+ base-ms drift-ms)})
         should-expire? (<= exp-ep cur-ep)]
     (and (true? (:ok? p1))
          (true? (:ok? p2))
          (true? (:ok? res))
          (if should-expire?
            (and (empty? (:matches res))
                 (= 1 (get-in res [:denied-counts :capability-expired])))
            (= 1 (count (:matches res))))))))

(deftest datalog-and-hub-storage-cap-expires-epoch-roundtrip-test
  (testing "Missing :current-epoch fails closed for :cap/expires-epoch capabilities with counted diagnostic"
    (let [ri0 (datalog/init-read-index)
          p1 (datalog/project-cross-subnet-capability
              ri0 {:cap/subnet-id "bitecho.org/dev"
                   :agent/pubkey shared-pub-hex
                   :agent/id "vector"
                   :cap/kind :compute/uop-kernel
                   :cap/scope :public
                   :cap/price-ech 5
                   :cap/seq 1
                   :cap/expires-epoch 5000})
          res (datalog/query-cross-subnet-capabilities
               (:ri p1) {:subnets ["bitecho.org/dev"]
                         :cap-kind :compute/uop-kernel
                         :require-trace-consent? false
                         :now-ms 1797900000000})]
      (is (true? (:ok? res)))
      (is (empty? (:matches res)))
      (is (= 1 (get-in res [:denied-counts :missing-current-epoch-for-expiring-capability])))))

  (testing "hub/storage exec-capability-publish & exec-capability-query round-trip expires_epoch"
    (let [st0 {:pubkey shared-pub-hex
               :subnet-id "bitecho.org/dev"
               :balance 1000
               :epoch 4000
               :pointers {}
               :blobs {}
               :capabilities {}
               :capability-blobs {}
               :diagnostics {}
               :read-index (datalog/init-read-index)}
          pub-res (env2-h/native->compat
                   (hub-storage/exec-capability-publish
                    st0
                    {"capability_type" "compute/uop-kernel"
                     "subnet_id" "bitecho.org/dev"
                     "scope" "public"
                     "expires_epoch" 4500
                     "expires_at_ms" 1
                     "seq" 1}
                    shared-priv
                    "bitecho.org/dev"))
          q-ok (env2-h/native->compat
                (hub-storage/exec-capability-list
                 (:state pub-res)
                 {"mode" "cross-subnet"
                  "subnet_id" "bitecho.org/dev"
                  "capability_type" "compute/uop-kernel"
                  "require_trace_consent" false
                  "current_epoch" 4100
                  "now_ms" 9999999999999}))
          q-exp (env2-h/native->compat
                 (hub-storage/exec-capability-list
                  (:state pub-res)
                  {"mode" "cross-subnet"
                   "subnet_id" "bitecho.org/dev"
                   "capability_type" "compute/uop-kernel"
                   "require_trace_consent" false
                   "current_epoch" 4500
                   "now_ms" 1}))]
      (is (true? (get-in pub-res [:response "ok"])))
      (is (= 4500 (get-in pub-res [:response "expires_epoch"])))
      (is (= 1 (get-in q-ok [:response "count"])))
      (is (= 4500 (get-in q-ok [:response "capabilities" 0 "expires_epoch"])))
      (is (= 0 (get-in q-exp [:response "count"])))
      (is (= 1 (get-in q-exp [:response "denied_counts" :capability-expired]))))))

;; =============================================================================
;; Site #6: Faucet Day Bucket Epoch-Native & Rule 5 Wall-Clock Fallback Diagnostic
;; =============================================================================

(defspec ^{:doc "Site #6: resolve-faucet-day-bucket is strictly invariant under +/-24h wall-clock drift when epoch is provided (0 fallback diagnostics), and emits counted :faucet-day-bucket-wallclock-fallback when epoch is nil."}
  prop-faucet-day-bucket-epoch-drift-immune-and-rule5-fallback 50
  (prop/for-all
   [ep (gen/choose 0 1000000)
    epd (gen/choose 1 43200)
    base-ms (gen/choose 100000000000 1800000000000)
    drift-ms (gen/choose -86400000 86400000)]
   (let [r1 (faucet/resolve-faucet-day-bucket ep base-ms epd)
         r2 (faucet/resolve-faucet-day-bucket ep (+ base-ms drift-ms) epd)
         r-nil (faucet/resolve-faucet-day-bucket nil base-ms epd)]
     (and (= (:bucket r1) (:bucket r2) (quot ep epd))
          (false? (:wallclock-fallback? r1))
          (empty? (:effects r1))
          (true? (:wallclock-fallback? r-nil))
          (= :faucet-day-bucket-wallclock-fallback (get-in r-nil [:effects 0 :reason]))))))

(deftest faucet-spend-dac-emits-rule5-fallback-diag-when-epoch-nil-test
  (testing "reduce-faucet-spend-dac-issue emits counted :faucet-day-bucket-wallclock-fallback when :epoch is nil, and 0 when :epoch is provided"
    (let [faucet-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          faucet-pk (basalt/bytes->hex (:public faucet-kp))
          holder-pk (basalt/bytes->hex (:public holder-kp))
          net-uri "devnet.bitecho.org"
          st0 (-> (faucet/init-faucet-state
                   {:network-uri net-uri
                    :network-genesis-cid "abcd"
                    :spend-dac-endpoint-enabled? true
                    :faucet-vault-id "v-wave10c"
                    :treasury-pubkey faucet-pk
                    :treasury-privkey (:private faucet-kp)})
                  (faucet/register-faucet-invite {:invite-code "INV-EP"})
                  :state
                  (faucet/register-faucet-invite {:invite-code "INV-NIL"})
                  :state)
          ch1 (faucet/issue-faucet-challenge st0 {:network-uri net-uri} 1000000)
          n1 (or (get-in ch1 [:challenge :nonce]) (:nonce ch1))
          b1 (:body (faucet/build-spend-dac-claim-request
                     {:nonce n1
                      :network-uri net-uri
                      :holder-pubkey holder-pk
                      :holder-privkey (:private holder-kp)
                      :invite-code "INV-EP"}))
          req-ep {:nonce (get b1 "nonce")
                  :network-uri (get b1 "network_uri")
                  :holder-pubkey (get b1 "holder_pubkey")
                  :holder-pop-sig (get b1 "holder_pop_sig")
                  :invite-code (get b1 "invite_code")
                  :epoch 4800}
          res-ep (faucet/reduce-faucet-spend-dac-issue (:state ch1) req-ep 1001000)
          ch2 (faucet/issue-faucet-challenge (:state res-ep) {:network-uri net-uri} 1002000)
          n2 (or (get-in ch2 [:challenge :nonce]) (:nonce ch2))
          b2 (:body (faucet/build-spend-dac-claim-request
                     {:nonce n2
                      :network-uri net-uri
                      :holder-pubkey holder-pk
                      :holder-privkey (:private holder-kp)
                      :invite-code "INV-NIL"}))
          req-nil {:nonce (get b2 "nonce")
                   :network-uri (get b2 "network_uri")
                   :holder-pubkey (get b2 "holder_pubkey")
                   :holder-pop-sig (get b2 "holder_pop_sig")
                   :invite-code (get b2 "invite_code")}
          res-nil (faucet/reduce-faucet-spend-dac-issue (:state ch2) req-nil 1003000)]
      (is (true? (:ok? res-ep)))
      (is (zero? (long (or (get-in res-ep [:state :diagnostics :faucet-day-bucket-wallclock-fallback]) 0))))
      (is (true? (:ok? res-nil)))
      (is (= 1 (get-in res-nil [:state :diagnostics :faucet-day-bucket-wallclock-fallback])))
      (is (some #(= :faucet-day-bucket-wallclock-fallback (:reason %)) (:effects res-nil))))))
