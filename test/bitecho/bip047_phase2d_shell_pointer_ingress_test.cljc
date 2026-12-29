(ns bitecho.bip047-phase2d-shell-pointer-ingress-test
  "BIP-047 Phase 2D Strict-TDD test suite (closing PQC-PHASE2-POSTROLL-E2E / Lumen seq 381):
   1. `core/infra/normalize-artifact-pointer` preserves `:pointer/sig-alg`, `:pointer/mldsa65-pk`,
      `:pointer/mldsa65-sig`, and `:pointer/mldsa65-pk-sig` across both EDN and JSON string-keyed maps,
      so `data/sign-pointer-hybrid -> normalize-artifact-pointer -> data/verify-pointer` passes end-to-end
      and tampered ML-DSA-65 / MITM / pinned CRQC substitution fail closed.
   2. `core/subnet/pointer-verify-ctx` forwards `:trusted-mldsa65-pubkeys` from subnet instance / policy
      into `data/verify-pointer`, rejecting v1 downgrade and CRQC substitution through `subnet/reduce-subnet`.
   3. `light_node/core` storage-replication pointer normalization preserves hybrid ML-DSA-65 fields."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-hybrid-authority
  []
  (let [ed (crypto/generate-keypair)
        prov (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private ed)))
        raw-pub (kp/public-key prov)
        spki-pub (kp/pubkey-hex->spki-hex raw-pub)
        dsa-pk-hex (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key prov)))]
    {:ed ed
     :provider prov
     :raw-pub raw-pub
     :spki-pub spki-pub
     :dsa-pk-hex dsa-pk-hex}))

(defspec ^{:doc "Hybrid pointers survive core-infra/normalize-artifact-pointer (EDN + JSON) and verify fail-closed."}
  prop-hybrid-pointer-survives-normalize-artifact-pointer
  8
  (prop/for-all [seq-num (gen/choose 1 1000)
                 path-suffix (gen/not-empty gen/string-alphanumeric)]
                (let [auth (make-hybrid-authority)
                      base-ptr {:pointer/subnet "bitecho.org/dev"
                                :pointer/path (str "plans/" path-suffix ".edn")
                                :pointer/seq seq-num
                                :pointer/target "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                :pointer/timestamp 1796880000000
                                :pointer/proof {:proof/type :self}}
                      hyb-ptr (data/sign-pointer-hybrid base-ptr (:provider auth))
                      ;; 1. EDN map normalization
                      norm-edn (core-infra/normalize-artifact-pointer hyb-ptr)
                      ;; 2. JSON string-keyed map normalization (POST /artifact/v1/pointer wire shape)
                      json-map {"subnet" (:pointer/subnet hyb-ptr)
                                "path" (:pointer/path hyb-ptr)
                                "seq" (:pointer/seq hyb-ptr)
                                "target" (:pointer/target hyb-ptr)
                                "timestamp" (:pointer/timestamp hyb-ptr)
                                "authority" (:pointer/authority hyb-ptr)
                                "sig" (:pointer/sig hyb-ptr)
                                "proof" {"type" "self"}
                                "sig_alg" "hybrid-ed25519-mldsa65"
                                "mldsa65_pk" (:pointer/mldsa65-pk hyb-ptr)
                                "mldsa65_sig" (:pointer/mldsa65-sig hyb-ptr)
                                "mldsa65_pk_sig" (:pointer/mldsa65-pk-sig hyb-ptr)}
                      norm-json (core-infra/normalize-artifact-pointer json-map)
                      pin-ctx {:path-acl [{:pattern "plans/*" :principal {:type :allowlist :signers #{(:spki-pub auth)}}}]
                               :trusted-mldsa65-pubkeys {(:spki-pub auth) (:dsa-pk-hex auth)}}
                      tampered-json (assoc json-map "mldsa65_sig"
                                           (str (if (= \0 (first (:pointer/mldsa65-sig hyb-ptr))) "1" "0")
                                                (subs (:pointer/mldsa65-sig hyb-ptr) 1)))
                      norm-tampered (core-infra/normalize-artifact-pointer tampered-json)]
                  (and
                   (= :hybrid-ed25519-mldsa65 (:pointer/sig-alg norm-edn))
                   (= (:pointer/mldsa65-pk hyb-ptr) (:pointer/mldsa65-pk norm-edn))
                   (= (:pointer/mldsa65-sig hyb-ptr) (:pointer/mldsa65-sig norm-edn))
                   (= (:pointer/mldsa65-pk-sig hyb-ptr) (:pointer/mldsa65-pk-sig norm-edn))
                   (true? (:ok? (data/verify-pointer norm-edn pin-ctx)))
                   (= :hybrid-ed25519-mldsa65 (:pointer/sig-alg norm-json))
                   (= (:pointer/mldsa65-pk hyb-ptr) (:pointer/mldsa65-pk norm-json))
                   (= (:pointer/mldsa65-sig hyb-ptr) (:pointer/mldsa65-sig norm-json))
                   (= (:pointer/mldsa65-pk-sig hyb-ptr) (:pointer/mldsa65-pk-sig norm-json))
                   (true? (:ok? (data/verify-pointer norm-json pin-ctx)))
                   ;; Tampered ML-DSA-65 survives normalization and fails closed in verify-pointer!
                   (false? (:ok? (data/verify-pointer norm-tampered pin-ctx)))))))

(deftest subnet-pointer-verify-ctx-forwards-trusted-mldsa65-pubkeys-test
  (testing "core/subnet/pointer-verify-ctx forwards :trusted-mldsa65-pubkeys and blocks v1 downgrade & CRQC substitution"
    (let [alice (make-hybrid-authority)
          eve (make-hybrid-authority)
          policy {:subnet/id "bitecho.org/dev"
                  :subnet/gate {:gate/type :allowlist
                                :gate/trust-anchors #{(:spki-pub alice)}
                                :gate/trusted-mldsa65-pubkeys {(:spki-pub alice) (:dsa-pk-hex alice)}}
                  :subnet/path-acl [{:pattern "plans/*" :principal {:type :allowlist :signers #{(:spki-pub alice)}}}]}
          instance {:policy policy
                    :admitted-members #{(:spki-pub alice)}
                    :data (data/init-data-state)}
          ctx (subnet/pointer-verify-ctx instance (:spki-pub alice) 1796880000000 nil)
          base-ptr {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "plans/p2d-test.edn"
                    :pointer/seq 1
                    :pointer/target "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    :pointer/timestamp 1796880000000
                    :pointer/proof {:proof/type :self}}
          hyb-ptr (data/sign-pointer-hybrid base-ptr (:provider alice))
          v1-ptr (data/sign-pointer (get-in alice [:ed :private])
                                    (assoc base-ptr :pointer/authority (:spki-pub alice)))
          payload-bytes (crypto/canonical-signing-bytes (data/canonical-pointer-signing-payload v1-ptr))
          crqc-bind-sig (kp/sign (:provider alice) (pqc/mldsa65-pk-binding-bytes (:raw-pub alice) (:dsa-pk-hex eve)))
          eve-ptr-sig (:mldsa65-sig (kp/sign-hybrid (:provider eve) payload-bytes))
          crqc-ptr (assoc v1-ptr
                          :pointer/sig-alg :hybrid-ed25519-mldsa65
                          :pointer/mldsa65-pk (:dsa-pk-hex eve)
                          :pointer/mldsa65-sig (basalt/bytes->hex eve-ptr-sig)
                          :pointer/mldsa65-pk-sig (basalt/bytes->hex crqc-bind-sig))]
      ;; Context carries :trusted-mldsa65-pubkeys from subnet policy
      (is (= {(:spki-pub alice) (:dsa-pk-hex alice)} (:trusted-mldsa65-pubkeys ctx)))
      ;; Genuine hybrid pointer (after normalize-artifact-pointer) verifies under subnet ctx
      (is (true? (:ok? (data/verify-pointer (core-infra/normalize-artifact-pointer hyb-ptr) ctx))))
      ;; Pinned v1 downgrade and CRQC substitution fail closed under subnet ctx
      (is (= :pqc-downgrade-rejected (:error (data/verify-pointer (core-infra/normalize-artifact-pointer v1-ptr) ctx))))
      (is (= :pqc-mldsa65-pk-mismatch (:error (data/verify-pointer (core-infra/normalize-artifact-pointer crqc-ptr) ctx)))))))

(deftest light-node-storage-replication-preserves-hybrid-pointer-fields-test
  (testing "light_node/core handle-wire-storage-replicate preserves :pointer/sig-alg and :pointer/mldsa65-* fields"
    (let [alice (make-hybrid-authority)
          blob-bytes (fressian/utf8->bytes "pqc-hybrid-replicated-blob")
          cid (data/compute-cid blob-bytes)
          base-ptr {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "plans/repl-test.edn"
                    :pointer/seq 1
                    :pointer/target cid
                    :pointer/timestamp 1796880000000
                    :pointer/proof {:proof/type :self}}
          hyb-ptr (data/sign-pointer-hybrid base-ptr (:provider alice))
          st0 (hub-pers/init-light-state (:spki-pub alice)
                                         {:subnet-id "devnet.bitecho.org"
                                          :subscribed-subnets #{"bitecho.org/dev"}})
          res (hub-dispatch/handle-wire-payload st0
                                                {:type :storage-replicate
                                                 :subnet-id "bitecho.org/dev"
                                                 :path "plans/repl-test.edn"
                                                 :blob {:cid cid :bytes blob-bytes :media-type "text/plain"}
                                                 :pointer hyb-ptr}
                                                (get-in alice [:ed :private]))
          stored-ptr (or (get-in (:state res) [:storage-pointers ["bitecho.org/dev" "plans/repl-test.edn"]])
                         (get-in (:state res) [:pointers ["bitecho.org/dev" "plans/repl-test.edn"]]))]
      (is (some? stored-ptr))
      (is (= :hybrid-ed25519-mldsa65 (:pointer/sig-alg stored-ptr)))
      (is (= (:pointer/mldsa65-pk hyb-ptr) (:pointer/mldsa65-pk stored-ptr)))
      (is (= (:pointer/mldsa65-sig hyb-ptr) (:pointer/mldsa65-sig stored-ptr)))
      (is (= (:pointer/mldsa65-pk-sig hyb-ptr) (:pointer/mldsa65-pk-sig stored-ptr))))))
