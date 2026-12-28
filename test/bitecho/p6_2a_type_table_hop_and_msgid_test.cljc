(ns bitecho.p6-2a-type-table-hop-and-msgid-test
  "Slice P6-2A (BIP-059 Gap Re-Assessment #2, Item #15):
   Strict TDD unit, generative (`clojure.test.check`), and static ratchet tests for:
   1. Single canonical `protocol-skew-policy` (17 entries) & enriched 8-family
      `envelope-v2-type-table` (`:max-skew-epochs`, `:max-skew-ms`, `:window`,
      `:rate`, `:admission`, `:max-hops`).
   2. Optional `:hop` / `:max-hops` outer header & pure `advance-hop` (N-1 wire-compat,
      fail-closed `:env2-hop-limit-exceeded` with counted `:fx/diagnose`).
   3. Signature preservation across hop increments (`:hop` stripped from signing bytes,
      `:max-hops` signed & tamper-evident under ML-DSA-65).
   4. Deterministic `envelope-v2-msg-id = H(envelope-v2-signing-bytes)` invariant to
      `:hop` and `:proof`, surfaced as `:msg-id` on `verify-envelope-v2` results
      (dual-accept with legacy `:id`).
   5. Static ratchet: 0 duplicate skew defs/fns in `hub/wire_ingress.cljc` and all
      named skew `def`s in `src/bitecho/` derive from `protocol-skew-policy`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-datalog]
            [bitecho.core.data :as core-data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.storage :as core-storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.tracker :as tracker]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.transport.peer-rpc :as peer-rpc]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-net "bitecho:devnet.bitecho.org")

(defn- make-mldsa65-signer []
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:signer {:signer-alg :mldsa65
              :signer-pk (:public-key kp)
              :signer-sk (:private-key kp)
              :principal-id pid}
     :principal-id pid
     :provider prov}))

(defn- sample-envelope
  ([fam] (sample-envelope fam {}))
  ([fam extra]
   (let [base
         (case fam
           :rpc/call
           {:v 2 :t :rpc/call :id "rpc-1" :net test-net :to {:kind :peer :id "p1"}
            :body {:id "rpc-1" :op :ping :payload {}}}
           :rpc/reply
           {:v 2 :t :rpc/reply :id "rep-1" :net test-net :to {:kind :peer :id "p1"}
            :body {:in-reply-to "rpc-1" :op :ping :ok? true :data {:pong true}}}
           :tx/intent
           {:v 2 :t :tx/intent :id "tx-1" :net test-net :to {:kind :validator :id "v1"}
            :body {:tx-id "tx-1" :sender "s1" :ops [{:op :noop}] :nonce 1}}
           :record/put
           {:v 2 :t :record/put :id "rec-1" :net test-net :to {:kind :subnet :id "sub1"}
            :body {:subnet "sub1" :path "p/1" :seq 1 :target-cid (apply str (repeat 64 "a"))}}
           :gossip/msg
           (let [gbody {:hello "world"}
                 gid (env2/canonical-gossip-content-id gbody)]
             {:v 2 :t :gossip/msg :id gid :net test-net :to {:kind :subnet :id "sub1"}
              :body {:subnet "sub1" :msg-id gid :seq 1 :body gbody}})
           :session/msg
           {:v 2 :t :session/msg :id "ses-1" :net test-net :to {:kind :peer :id "p1"}
            :body {:session-id "s1" :counter 0 :ciphertext "abcd"}}
           :cas/chunk
           (let [raw (fressian/utf8->bytes "hello-cas")
                 cid (str/lower-case (basalt/bytes->hex (crypto/sha256 raw)))]
             {:v 2 :t :cas/chunk :id "cas-1" :net test-net :to {:kind :peer :id "p1"}
              :body {:cid cid :offset 0 :bytes raw}})
           :chain/consensus
           {:v 2 :t :chain/consensus :id "con-1" :net test-net :to {:kind :validator :id "v1"}
            :body {:epoch 1 :view 0 :kind :proposal :block-cid (apply str (repeat 64 "b"))}})]
     (merge base extra))))

;; =============================================================================
;; 1. Canonical 17-Entry Skew Policy & Enriched 8-Family Type Table
;; =============================================================================

(deftest protocol-skew-policy-and-type-table-test
  (testing "All 17 canonical skew policy entries match exact legacy numeric values"
    (let [pol crypto/protocol-skew-policy
          expected {:tracker/max-chain-epoch-skew           64
                    :wire/max-offer-epoch-skew              120
                    :relay/max-poll-skew-epochs             120
                    :storage/transport-skew-epochs          60
                    :pointer/default-skew-ms                300000
                    :pointer/acme-skew-ms                   60000
                    :http-blob-auth/max-skew-ms             300000
                    :http-blob-auth/max-skew-epochs         180
                    :http-read-auth/max-skew-ms             300000
                    :http-read-auth/max-skew-epochs         180
                    :transport-disco/skew-tolerance-ms      120000
                    :peer-rpc/max-epoch-skew                30
                    :relay/max-skew-ms                      300000
                    :wire/default-max-epoch-skew            15
                    :datalog/max-advisory-clock-skew-ms     600000
                    :grant/legacy-max-future-skew-epochs    2
                    :validator-quorum/inband-max-epoch-skew 2}]
      (is (= 17 (count pol)))
      (is (= expected pol))
      (is (= pol env2/protocol-skew-policy))
      ;; Re-bound legacy named defs preserve exact numeric values
      (is (= 64 tracker/default-max-chain-epoch-skew))
      (is (= 120 hub-pers/default-max-offer-epoch-skew))
      (is (= 120 relay/default-max-poll-skew-epochs))
      (is (= 60 core-storage/default-transport-skew-epochs))
      (is (= 300000 core-data/default-pointer-skew-ms))
      (is (= 60000 core-data/acme-pointer-skew-ms))
      (is (= 300000 core-infra/http-blob-auth-max-skew-ms))
      (is (= 180 core-infra/http-blob-auth-max-skew-epochs))
      (is (= 300000 core-infra/http-read-auth-max-skew-ms))
      (is (= 180 core-infra/http-read-auth-max-skew-epochs))
      (is (= 120000 disco/default-skew-tolerance-ms))
      (is (= 30 peer-rpc/default-max-epoch-skew))
      (is (= 600000 (:max-advisory-clock-skew-ms cap-datalog/default-datalog-limits)))))

  (testing "envelope-v2-type-table exposes all 6 policy fields for all 8 envelope families"
    (is (= 8 (count env2/envelope-v2-type-table)))
    (doseq [[fam spec] env2/envelope-v2-type-table]
      (is (pos-int? (:max-skew-epochs spec)) (str fam " missing pos-int :max-skew-epochs"))
      (is (pos-int? (:max-skew-ms spec)) (str fam " missing pos-int :max-skew-ms"))
      (is (map? (:window spec)) (str fam " missing :window policy map"))
      (is (map? (:rate spec)) (str fam " missing :rate policy map"))
      (is (keyword? (:admission spec)) (str fam " missing :admission keyword"))
      (is (pos-int? (:max-hops spec)) (str fam " missing pos-int :max-hops")))))

;; =============================================================================
;; 2. Optional Hop Header & advance-hop
;; =============================================================================

(deftest advance-hop-and-validation-test
  (testing "N-1 wire compat: default envelopes do NOT carry :hop or :max-hops"
    (let [env (sample-envelope :rpc/call)]
      (is (not (contains? env :hop)))
      (is (not (contains? env :max-hops)))
      (is (:ok? (env2/validate-envelope-v2 env)))))

  (testing "advance-hop defaults :hop to 0 and :max-hops from type-table, increments cleanly, fails closed at limit"
    (let [env (sample-envelope :rpc/call)
          fam-limit (:max-hops (get env2/envelope-v2-type-table :rpc/call))
          step1 (env2/advance-hop env)]
      (is (:ok? step1))
      (is (= 1 (:hop step1)))
      (is (= fam-limit (:max-hops step1)))
      (is (= 1 (get-in step1 [:envelope :hop])))
      ;; Advance to limit
      (let [at-limit (assoc env :hop fam-limit)
            blocked (env2/advance-hop at-limit)]
        (is (false? (:ok? blocked)))
        (is (= :env2-hop-limit-exceeded (:error blocked)))
        (is (= :fx/diagnose (get-in blocked [:diagnose :fx/type])))
        (is (= :env2-hop-limit-exceeded (get-in blocked [:diagnose :code])))
        (is (= :fx/diagnose (get-in blocked [:effects 0 :fx/type]))))))

  (testing "advance-hop respects explicit :max-hops and rejects invalid :hop / :max-hops"
    (let [env (sample-envelope :gossip/msg {:max-hops 2})
          r1 (env2/advance-hop env)
          r2 (env2/advance-hop (:envelope r1))
          r3 (env2/advance-hop (:envelope r2))]
      (is (= 1 (:hop r1)))
      (is (= 2 (:hop r2)))
      (is (false? (:ok? r3)))
      (is (= :env2-hop-limit-exceeded (:error r3))))

    (doseq [bad-hop [-1 "1" 1.5 :zero]]
      (let [res (env2/advance-hop (sample-envelope :rpc/call {:hop bad-hop}))]
        (is (false? (:ok? res)) (str "Expected failure for :hop " bad-hop))
        (is (= :fx/diagnose (get-in res [:diagnose :fx/type]))))
      (is (false? (:ok? (env2/validate-envelope-v2 (sample-envelope :rpc/call {:hop bad-hop}))))))

    (doseq [bad-max [0 -2 "4" 999]]
      (let [res (env2/advance-hop (sample-envelope :rpc/call {:max-hops bad-max}))]
        (is (false? (:ok? res)) (str "Expected failure for :max-hops " bad-max))
        (is (= :fx/diagnose (get-in res [:diagnose :fx/type]))))
      (is (false? (:ok? (env2/validate-envelope-v2 (sample-envelope :rpc/call {:max-hops bad-max}))))))))

;; =============================================================================
;; 3. Signature Preservation Across Hops & Tamper-Evident :max-hops
;; =============================================================================

(deftest signature-preservation-across-hops-test
  (let [{:keys [signer provider]} (make-mldsa65-signer)
        env (sample-envelope :gossip/msg {:max-hops 4})
        signed-res (env2/sign-envelope-v2 env signer {:dsa-provider provider})
        signed (:envelope signed-res)]
    (is (:ok? signed-res))
    (is (not (contains? signed :hop)) "Signing must not auto-emit :hop")
    (is (= 4 (:max-hops signed)))
    (testing "Advancing hop 1..3 times preserves ML-DSA-65 verification"
      (loop [cur signed
             n 1]
        (when (<= n 3)
          (let [adv (env2/advance-hop cur)
                ver (env2/verify-envelope-v2 (:envelope adv) {:dsa-provider provider})]
            (is (:ok? adv) (str "advance-hop failed at hop " n))
            (is (= n (:hop adv)))
            (is (:ok? ver) (str "verify-envelope-v2 failed after hop " n ": " (:error ver)))
            (recur (:envelope adv) (inc n))))))
    (testing "Mutating :max-hops FAILS ML-DSA-65 signature verification"
      (let [tampered (assoc signed :max-hops 5)
            ver (env2/verify-envelope-v2 tampered {:dsa-provider provider})]
        (is (false? (:ok? ver)) "Mutating :max-hops must invalidate signature")))))

;; =============================================================================
;; 4. envelope-v2-msg-id Determinism, Invariance & Dual-Accept on verify
;; =============================================================================

(deftest envelope-v2-msg-id-test
  (let [{:keys [signer provider]} (make-mldsa65-signer)
        env (sample-envelope :rpc/call {:max-hops 3})
        signed (:envelope (env2/sign-envelope-v2 env signer {:dsa-provider provider}))
        mid (env2/envelope-v2-msg-id signed)
        expected-sha (str/lower-case
                      (basalt/bytes->hex
                       (crypto/sha256 (:bytes (env2/envelope-v2-signing-bytes signed)))))]
    (is (string? mid))
    (is (some? (re-matches #"^[0-9a-f]{64}$" mid)))
    (is (= expected-sha mid))
    (is (= mid (env2/envelope-v2-msg-id (assoc signed :hop 3 :proof {:fake 1}))))
    (let [ver (env2/verify-envelope-v2 signed {:dsa-provider provider})]
      (is (:ok? ver))
      (is (= mid (:msg-id ver)))
      (is (= "rpc-1" (get-in ver [:envelope :id])) "Legacy :id preserved (dual-accept)"))))

;; =============================================================================
;; 5. Generative Property Tests (clojure.test.check)
;; =============================================================================

(defspec ^{:fast true
           :doc "envelope-v2-msg-id is deterministic 64-hex SHA-256 of signing bytes and strictly invariant to :hop and :proof."}
  prop-msg-id-invariant-to-hop-and-proof 25
  (prop/for-all [fam (gen/elements [:rpc/call :rpc/reply :tx/intent :record/put :gossip/msg :session/msg :cas/chunk])
                 hop1 (gen/choose 0 4)
                 hop2 (gen/choose 0 4)
                 fake-sig gen/string-alphanumeric]
                (let [env (sample-envelope fam {:hop hop1})
                      mutated (assoc env :hop hop2 :proof {:alg :fake :sig fake-sig})
                      mid1 (env2/envelope-v2-msg-id env)
                      mid2 (env2/envelope-v2-msg-id mutated)
                      sb (:bytes (env2/envelope-v2-signing-bytes env))
                      expected (str/lower-case (basalt/bytes->hex (crypto/sha256 sb)))]
                  (and (= mid1 mid2)
                       (= mid1 expected)
                       (some? (re-matches #"^[0-9a-f]{64}$" mid1))))))

(defspec ^{:fast true
           :doc "advance-hop increments :hop up to :max-hops while preserving ML-DSA-65 verification & :msg-id, then fails closed with :env2-hop-limit-exceeded."}
  prop-advance-hop-preserves-sig-and-fails-closed 10
  (prop/for-all [fam (gen/elements [:rpc/call :tx/intent :gossip/msg :session/msg])
                 max-h (gen/choose 1 4)]
                (let [{:keys [signer provider]} (make-mldsa65-signer)
                      env (sample-envelope fam {:max-hops max-h})
                      signed (:envelope (env2/sign-envelope-v2 env signer {:dsa-provider provider}))
                      orig-mid (env2/envelope-v2-msg-id signed)]
                  (loop [cur signed
                         h 0]
                    (let [adv (env2/advance-hop cur)]
                      (if (< h max-h)
                        (let [ver (env2/verify-envelope-v2 (:envelope adv) {:dsa-provider provider})]
                          (if (and (:ok? adv)
                                   (= (inc h) (:hop adv))
                                   (:ok? ver)
                                   (= orig-mid (:msg-id ver)))
                            (recur (:envelope adv) (inc h))
                            false))
                        (and (false? (:ok? adv))
                             (= :env2-hop-limit-exceeded (:error adv))
                             (= :fx/diagnose (get-in adv [:diagnose :fx/type])))))))))

;; =============================================================================
;; 6. Static Ratchet: Zero Duplicate Skew Defs in wire_ingress & Unified Policy
;; =============================================================================

#?(:clj
   (deftest static-skew-policy-ratchet-test
     (testing "0 duplicate default-max-offer-epoch-skew or effective-wire-epoch-skew-limit in hub/wire_ingress.cljc"
       (let [wire-src (slurp (io/file "src/bitecho/hub/wire_ingress.cljc"))]
         (is (nil? (re-find #"\(def\s+[^\n]*default-max-offer-epoch-skew" wire-src))
             "wire_ingress.cljc must not redefine default-max-offer-epoch-skew")
         (is (nil? (re-find #"\(defn-?\s+[^\n]*effective-wire-epoch-skew-limit" wire-src))
             "wire_ingress.cljc must not redefine effective-wire-epoch-skew-limit")))

     (testing "All named skew defs across src/bitecho/ derive from protocol-skew-policy"
       (let [targets [["src/bitecho/index/tracker.cljc" "default-max-chain-epoch-skew"]
                      ["src/bitecho/hub/persistence.cljc" "default-max-offer-epoch-skew"]
                      ["src/bitecho/core/protocol/relay.cljc" "default-max-poll-skew-epochs"]
                      ["src/bitecho/core/storage.cljc" "default-transport-skew-epochs"]
                      ["src/bitecho/core/data.cljc" "default-pointer-skew-ms"]
                      ["src/bitecho/core/data.cljc" "acme-pointer-skew-ms"]
                      ["src/bitecho/core/infra.cljc" "http-blob-auth-max-skew-ms"]
                      ["src/bitecho/core/infra.cljc" "http-blob-auth-max-skew-epochs"]
                      ["src/bitecho/core/infra.cljc" "http-read-auth-max-skew-ms"]
                      ["src/bitecho/core/infra.cljc" "http-read-auth-max-skew-epochs"]
                      ["src/bitecho/core/transport_disco.cljc" "default-skew-tolerance-ms"]
                      ["src/bitecho/transport/peer_rpc.cljc" "default-max-epoch-skew"]]]
         (doseq [[path sym] targets]
           (let [src (slurp (io/file path))
                 pat (re-pattern (str "\\(def\\s+(?:\\^[^\\s]+\\s+)*" sym "[\\s\\S]{0,400}?protocol-skew-policy"))]
             (is (some? (re-find pat src))
                 (str path " -> " sym " must derive from protocol-skew-policy"))))))))
