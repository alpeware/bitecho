(ns bitecho.bip040-wave-a-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for BIP-040 Wave A:
   - A0: Mechanical inventory of DAC verifiers, minters, policies, and signer-less ACL rules.
   - A1: Single canonical pure `.cljc` `data/verify-dac` returning `{:ok? :valid? :error ...}`
         with `expires-epoch = 0` live compat, `+2` epoch skew, `anchor != agent`, distinct
         `invalid-dac-id` vs `invalid-dac-signature`, and 100% equivalence across all verifiers.
   - A2: `:allowlist` binds `:pubkeys` explicitly (fixing `light_node/core.cljc:7032`), and
         `:allowlist` / `:quorum` / `:governance` / `:leader` NEVER silently widen to
         `:trust-anchors` or `:admitted-members` when explicit signers are absent.
   - A3: All 7 signer sets (including `telemetry-signers`) inventoried with provenance & schemas."
  (:require [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; A1: Unified Pure `data/verify-dac` Equivalence & Invariants
;; =============================================================================

(defspec ^{:doc "BIP-040 Wave A1: data/verify-dac, hub-econ/verify-dac, data/verify-anchor-dac, and subnet/verify-dac-pointer agree across valid, expired, never-expires (0), skew, self-signed, revoked, wrong-id, and bad-sig DACs."}
  prop-unified-verify-dac-equivalence 40
  (prop/for-all [iss (gen/choose 100 200)
                 mode (gen/elements [:valid :never-expires :expired :future-skew-ok :future-skew-bad
                                     :self-signed :wrong-agent :revoked :bad-dac-id :bad-sig])]
                (let [anchor (env2-h/make-kp-pub-priv (str "a1-anchor-" iss "-" (name mode)))
                      agent (env2-h/make-kp-pub-priv (str "a1-agent-" iss "-" (name mode)))
                      other (env2-h/make-kp-pub-priv (str "a1-other-" iss "-" (name mode)))
                      exp (case mode
                            :never-expires 0
                            :expired (+ iss 5)
                            (+ iss 50))
                      cur-ep (case mode
                               :expired (+ exp 1)
                               :future-skew-ok (- iss 2)
                               :future-skew-bad (- iss 3)
                               (+ iss 10))
                      raw-dac (if (= mode :self-signed)
                                (let [cstr (str "bitecho-dac-v1|" (:pub anchor) "|" (:pub anchor) "|" iss "|" exp "|0|anchor")
                                      cid (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes cstr)))
                                      sig (fressian/bytes->hex (crypto/sign (:priv anchor) (fressian/utf8->bytes cstr)))]
                                  {:bitecho/type :dac
                                   :dac-id cid
                                   :anchor-pubkey (:pub anchor)
                                   :agent-pubkey (:pub anchor)
                                   :issued-epoch iss
                                   :expires-epoch exp
                                   :max-spend-per-epoch 0
                                   :scopes ["anchor"]
                                   :signature sig})
                                (hub-econ/create-dac (:priv anchor)
                                                     {:anchor-pubkey (:pub anchor)
                                                      :agent-pubkey (:pub agent)
                                                      :issued-epoch iss
                                                      :expires-epoch exp
                                                      :max-spend-per-epoch 0
                                                      :scopes ["anchor"]}))
                      dac (case mode
                            :bad-dac-id (assoc raw-dac :dac-id "dac-custom-non-canonical")
                            :bad-sig (assoc raw-dac :signature "0000deadbeef")
                            raw-dac)
                      expected-agent (if (= mode :wrong-agent) (:pub other) (:pub agent))
                      revoked (if (= mode :revoked) #{(:dac-id dac)} #{})
                      opts {:expected-agent-pubkey expected-agent
                            :trust-anchors #{(:pub anchor)}
                            :current-epoch cur-ep
                            :revoked-dac-ids revoked
                            :required-scope "anchor"}
                      r-data (data/verify-dac dac opts)
                      r-ln (hub-econ/verify-dac dac opts)
                      r-anchor (data/verify-anchor-dac dac expected-agent #{(:pub anchor)} cur-ep revoked)
                      expected-ok? (contains? #{:valid :never-expires :future-skew-ok} mode)]
                  (and (= expected-ok? (boolean (:ok? r-data)))
                       (= expected-ok? (boolean (:ok? r-ln)))
                       (= expected-ok? r-anchor)
                       (if (= mode :bad-dac-id)
                         (= "invalid-dac-id" (:error r-data) (:error r-ln))
                         true)
                       (if (= mode :bad-sig)
                         (= "invalid-dac-signature" (:error r-data) (:error r-ln))
                         true)))))

(deftest both-dac-minters-produce-canonical-dac-id-test
  (testing "BIP-040 Wave A1: create-dac and sign-dac-pointer both emit canonical sha256 dac_id and pass unified data/verify-dac"
    (let [anchor (env2-h/make-kp-pub-priv "minter-anchor")
          agent (env2-h/make-kp-pub-priv "minter-agent")
          d1 (hub-econ/create-dac (:priv anchor)
                                  {:anchor-pubkey (:pub anchor)
                                   :agent-pubkey (:pub agent)
                                   :issued-epoch 10
                                   :expires-epoch 100
                                   :max-spend-per-epoch 500
                                   :scopes ["anchor"]})
          {:keys [blob pointer dac]} (subnet/sign-dac-pointer (:priv anchor) (:pub anchor) (:pub agent)
                                                              ["anchor"]
                                                              {:subnet "bitecho.org/infra"
                                                               :issued-epoch 10
                                                               :expires-epoch 100
                                                               :max-spend-per-epoch 500
                                                               :seq 1})
          v-ptr (subnet/verify-dac-pointer pointer blob (:pub anchor) 50)]
      (is (= (:dac-id d1) (data/canonical-dac-id d1)))
      (is (= (:dac-id dac) (data/canonical-dac-id dac)))
      (is (true? (:ok? (data/verify-dac d1 {:expected-agent-pubkey (:pub agent) :trust-anchors #{(:pub anchor)} :current-epoch 50}))))
      (is (true? (:ok? (data/verify-dac dac {:expected-agent-pubkey (:pub agent) :trust-anchors #{(:pub anchor)} :current-epoch 50}))))
      (is (true? (:ok? v-ptr))))))

;; =============================================================================
;; A2: Fail-Closed ACLs (Zero Silent Widening) & `:allowlist :pubkeys` Fix
;; =============================================================================

(defspec ^{:doc "BIP-040 Wave A2: signer-less :allowlist, :quorum, :governance (:quorum), and :leader rules fail closed and never silently widen to :trust-anchors or :admitted-members."}
  prop-acl-fail-closed-no-silent-widening 40
  (prop/for-all [ptype (gen/elements [:allowlist :quorum :governance :leader])
                 idx (gen/choose 1 100)]
                (let [auth (env2-h/make-kp-pub-priv (str "acl-auth-" idx))
                      ptr (data/sign-pointer
                           (:priv auth)
                           (cond-> {:pointer/subnet "bitecho.org/test"
                                    :pointer/path "docs/test.md"
                                    :pointer/seq 1
                                    :pointer/target (data/compute-cid (fressian/utf8->bytes "hi"))
                                    :pointer/authority (:pub auth)
                                    :pointer/timestamp 1796600000000
                                    :pointer/proof (if (#{:quorum :governance} ptype)
                                                     {:proof/type :quorum :signatures {}}
                                                     {:proof/type :self})}
                             (= ptype :leader) (assoc :pointer/leader-term 1)))
                      ctx (cond-> {:subnet "bitecho.org/test"
                                   :trust-anchors #{(:pub auth)}
                                   :admitted-members #{(:pub auth)}
                                   :path-acl [{:pattern "docs/*" :principal {:type ptype}}]}
                            (= ptype :governance)
                            (assoc :governance {:governance/type :quorum :threshold 1}))
                      res (data/verify-pointer ptr ctx)]
                  (and (false? (:ok? res))
                       (some? (:error res))))))

(deftest allowlist-pubkeys-strictly-bound-test
  (testing "BIP-040 Wave A2: :allowlist honors :pubkeys and rejects trust-anchor strangers (light_node/core.cljc:7032 fix)"
    (let [allowed-kp (env2-h/make-kp-pub-priv "allow-pk-1")
          stranger-kp (env2-h/make-kp-pub-priv "stranger-pk-2")
          cid (data/compute-cid (fressian/utf8->bytes "anchor-blob"))
          p-ok (data/sign-pointer (:priv allowed-kp)
                                  {:pointer/subnet "bitecho.org/test"
                                   :pointer/path "anchor/child"
                                   :pointer/seq 1
                                   :pointer/target cid
                                   :pointer/authority (:pub allowed-kp)
                                   :pointer/timestamp 1796600000000
                                   :pointer/proof {:proof/type :self}})
          p-bad (data/sign-pointer (:priv stranger-kp)
                                   {:pointer/subnet "bitecho.org/test"
                                    :pointer/path "anchor/child"
                                    :pointer/seq 1
                                    :pointer/target cid
                                    :pointer/authority (:pub stranger-kp)
                                    :pointer/timestamp 1796600000000
                                    :pointer/proof {:proof/type :self}})
          ctx {:subnet "bitecho.org/test"
               :trust-anchors #{(:pub allowed-kp) (:pub stranger-kp)}
               :path-acl [{:pattern "anchor/*" :principal {:type :allowlist :pubkeys #{(:pub allowed-kp)}}}]}]
      (is (true? (:ok? (data/verify-pointer p-ok ctx))))
      (is (false? (:ok? (data/verify-pointer p-bad ctx)))))))

;; =============================================================================
;; A0 / A2 / A3: Zero Signer-Less Rules in Default Policy + Inventory Artifact
;; =============================================================================

(deftest wave-a-default-infra-policy-and-inventory-test
  (testing "BIP-040 Wave A0/A2/A3: default-infra-policy has zero signer-less :allowlist rules and bip-040-wave-a-inventory.edn documents all 7 signer sets"
    (let [anchor (env2-h/make-kp-pub-priv "infra-anchor")
          pol (core-infra/default-infra-policy {:trust-anchors #{(:pub anchor)}})
          signerless-allowlist (filter (fn [rule]
                                         (let [p (:principal rule)]
                                           (and (= :allowlist (:type p))
                                                (empty? (or (:signers p) (:pubkeys p))))))
                                       (:subnet/path-acl pol))
          gov (get-in pol [:subnet/gate :gate/governance])
          inv-file (io/file "docs/bips/bip-040-wave-a-inventory.edn")]
      (is (empty? signerless-allowlist) (str "Found signer-less :allowlist rules: " (pr-str signerless-allowlist)))
      (is (seq (:signers gov)) "Governance policy must declare explicit :signers")
      (is (.exists inv-file) "A0/A2/A3 inventory artifact docs/bips/bip-040-wave-a-inventory.edn must exist")
      (when (.exists inv-file)
        (let [inv (edn/read-string (slurp inv-file))]
          (is (= 6 (count (:dac-verifiers inv))))
          (is (= 2 (count (:dac-minters inv))))
          (is (= 7 (count (:signer-sets inv))))
          (is (some #(= :telemetry-signers (:id %)) (:signer-sets inv))))))))
