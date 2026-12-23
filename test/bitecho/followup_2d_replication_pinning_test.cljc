(ns bitecho.followup-2d-replication-pinning-test
  "Strict-TDD tests for `FOLLOWUP-2D-REPLICATION-PINNING` (`MILESTONE-TESTNET` P0):
   Verifies that light-node mesh replication ingest (`:storage-replicate`, `:artifact-replicate`,
   `:capability-replicate`, and `:governance-replicate` `:bip-submit`/`:bounty-create`) enforces
   configured subnet/state ML-DSA-65 pins (`:trusted-mldsa65-pubkeys`) and `:require-pqc-identity?`,
   rejecting CRQC-substituted hybrid pointers and classical Ed25519 downgrades fail-closed with
   counted diagnostics and zero cache mutation."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.wire-ingress :as hub-wire]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-hybrid-actor
  "Builds a deterministic Ed25519 + ML-DSA-65 hybrid actor, plus an adversarial CRQC attacker
   sharing the SAME Ed25519 private key (simulating a CRQC break of Ed25519) with a DIFFERENT
   ML-DSA-65 keypair."
  [label]
  (let [ed-kp (crypto/generate-keypair)
        ed-priv (or (:private ed-kp) (:private-key ed-kp))
        dsa-seed-honest (crypto/sha256 (fressian/utf8->bytes (str "2d-pin|dsa-honest|" label)))
        dsa-seed-crqc (crypto/sha256 (fressian/utf8->bytes (str "2d-pin|dsa-crqc|" label)))
        honest-prov (kp/make-hybrid-software-key-provider ed-priv dsa-seed-honest)
        crqc-prov (kp/make-hybrid-software-key-provider ed-priv dsa-seed-crqc)
        ed-spki (kp/pubkey-hex->spki-hex (kp/public-key honest-prov))
        honest-dsa-pk (str/lower-case (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key honest-prov))))
        crqc-dsa-pk (str/lower-case (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key crqc-prov))))]
    {:ed-spki ed-spki
     :ed-priv ed-priv
     :honest-prov honest-prov
     :crqc-prov crqc-prov
     :honest-dsa-pk honest-dsa-pk
     :crqc-dsa-pk crqc-dsa-pk}))

(defn- make-pinned-light-state
  [subnet auth-spki pinned-dsa-pk]
  (-> (hub-pers/init-light-state {:pubkey auth-spki} {:subnet-id subnet :epoch 500})
      (assoc-in [:subnets subnet :policy :subnet/gate :gate/trusted-mldsa65-pubkeys]
                {auth-spki pinned-dsa-pk})))

(defn- make-test-blob
  [text]
  (data/make-blob (fressian/utf8->bytes text) "text/plain"))

(defn- make-signed-gov-envelope
  [subnet op actor ep body]
  (let [sig (crypto/sign-canonical
             (:ed-priv actor)
             ["bitecho-governance-replicate-v1"
              (str subnet)
              (if (keyword? op) (name op) (str op))
              (str (:ed-spki actor))
              (long (or ep 0))
              body])]
    {:bitecho/type :governance-replicate
     :subnet-id subnet
     :op op
     :sender (:ed-spki actor)
     :epoch ep
     :body body
     :signature (if (string? sig) sig (basalt/bytes->hex sig))}))

(deftest replication-pointer-verify-ctx-extracts-subnet-and-state-pins-test
  (let [actor (make-hybrid-actor "ctx")
        subnet "bitecho.org/dev"
        st-unpinned (hub-pers/init-light-state {:pubkey (:ed-spki actor)} {:subnet-id subnet})
        st-subnet-pinned (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        st-state-pinned (assoc st-unpinned :trusted-mldsa65-pubkeys {(:ed-spki actor) (:honest-dsa-pk actor)})]
    (is (nil? (hub-wire/replication-pointer-verify-ctx st-unpinned subnet)))
    (let [ctx-sub (hub-wire/replication-pointer-verify-ctx st-subnet-pinned subnet)
          ctx-st (hub-wire/replication-pointer-verify-ctx st-state-pinned subnet)]
      (is (true? (:replication-pin-only? ctx-sub)))
      (is (= {(:ed-spki actor) (:honest-dsa-pk actor)} (:trusted-mldsa65-pubkeys ctx-sub)))
      (is (= {(:ed-spki actor) (:honest-dsa-pk actor)} (:trusted-mldsa65-pubkeys ctx-st))))))

(deftest storage-artifact-capability-replication-pinning-test
  (let [actor (make-hybrid-actor "mesh-rep")
        subnet "bitecho.org/dev"
        st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        blob (make-test-blob "pinned-payload-v1")]
    (doseq [[msg-type path state-key]
            [[:storage-replicate "kv/pinned-key" :storage-pointers]
             [:artifact-replicate "docs/pinned.md" :artifact-pointers]
             [:capability-replicate "cap/pinned-svc" :capabilities]]]
      (let [base-ptr {:pointer/subnet subnet
                      :pointer/path path
                      :pointer/target (:blob/cid blob)
                      :pointer/seq 1
                      :pointer/authority (:ed-spki actor)
                      :pointer/proof {:proof/type :self}}
            honest-ptr (data/sign-pointer-hybrid base-ptr (:honest-prov actor))
            crqc-ptr (data/sign-pointer-hybrid base-ptr (:crqc-prov actor))
            ed-downgrade-ptr (data/sign-pointer (:ed-priv actor) base-ptr)]
        (testing (str (name msg-type) ": CRQC-substituted ML-DSA-65 pointer is REJECTED fail-closed")
          (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                         :subnet-id subnet
                                                         :path path
                                                         :blob blob
                                                         :pointer crqc-ptr}
                                                    (:ed-priv actor))]
            (is (nil? (get-in (:state res) [state-key [subnet path]])))
            (is (= 1 (get-in (:state res) [:diagnostics :replication-rejected])))
            (is (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected])))
            (is (= "pqc-mldsa65-pk-mismatch" (get (first (:stdout-events res)) "cause")))))

        (testing (str (name msg-type) ": classical Ed25519 downgrade for pinned authority is REJECTED fail-closed")
          (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                         :subnet-id subnet
                                                         :path path
                                                         :blob blob
                                                         :pointer ed-downgrade-ptr}
                                                    (:ed-priv actor))]
            (is (nil? (get-in (:state res) [state-key [subnet path]])))
            (is (= 1 (get-in (:state res) [:diagnostics :replication-rejected])))
            (is (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected])))
            (is (= "pqc-downgrade-rejected" (get (first (:stdout-events res)) "cause")))))

        (testing (str (name msg-type) ": honest pinned ML-DSA-65 hybrid pointer is ACCEPTED and cached")
          (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                         :subnet-id subnet
                                                         :path path
                                                         :blob blob
                                                         :pointer honest-ptr}
                                                    (:ed-priv actor))]
            (is (some? (get-in (:state res) [state-key [subnet path]])))
            (is (zero? (get-in (:state res) [:diagnostics :replication-rejected] 0)))
            (is (zero? (get-in (:state res) [:diagnostics :replication-pin-rejected] 0)))))))))

(deftest governance-replication-embedded-pointer-pinning-test
  (let [actor (make-hybrid-actor "gov-rep")
        subnet "bitecho.org/dev"
        st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        blob (make-test-blob "bip-058-body")
        bip-ptr-base {:pointer/subnet subnet
                      :pointer/path "bip/BIP-999"
                      :pointer/target (:blob/cid blob)
                      :pointer/seq 1
                      :pointer/authority (:ed-spki actor)
                      :pointer/proof {:proof/type :self}}
        honest-bip-ptr (data/sign-pointer-hybrid bip-ptr-base (:honest-prov actor))
        crqc-bip-ptr (data/sign-pointer-hybrid bip-ptr-base (:crqc-prov actor))
        bounty-ptr-base (assoc bip-ptr-base :pointer/path "bounty/BNT-999")
        honest-bounty-ptr (data/sign-pointer-hybrid bounty-ptr-base (:honest-prov actor))
        crqc-bounty-ptr (data/sign-pointer-hybrid bounty-ptr-base (:crqc-prov actor))]
    (testing ":governance-replicate :bip-submit rejects CRQC-substituted embedded pointer fail-closed"
      (let [env (make-signed-gov-envelope subnet :bip-submit actor 500
                                          {:bip-id "BIP-999"
                                           :bip {:bip-id "BIP-999" :title "Test"}
                                           :cid (:blob/cid blob)
                                           :blob blob
                                           :pointer crqc-bip-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (nil? (get-in (:state res) [:governance :bips [subnet "BIP-999"]])))
        (is (nil? (get-in (:state res) [:governance :pointers [subnet "bip/BIP-999"]])))
        (is (= 1 (get-in (:state res) [:diagnostics :governance-replication-rejected])))
        (is (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected])))
        (is (= "pqc-mldsa65-pk-mismatch" (get (first (:stdout-events res)) "cause")))))

    (testing ":governance-replicate :bip-submit accepts honest pinned embedded pointer"
      (let [env (make-signed-gov-envelope subnet :bip-submit actor 500
                                          {:bip-id "BIP-999"
                                           :bip {:bip-id "BIP-999" :title "Test"}
                                           :cid (:blob/cid blob)
                                           :blob blob
                                           :pointer honest-bip-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (some? (get-in (:state res) [:governance :bips [subnet "BIP-999"]])))
        (is (some? (get-in (:state res) [:governance :pointers [subnet "bip/BIP-999"]])))
        (is (zero? (get-in (:state res) [:diagnostics :governance-replication-rejected] 0)))))

    (testing ":governance-replicate :bounty-create rejects CRQC-substituted capability-pointer fail-closed"
      (let [env (make-signed-gov-envelope subnet :bounty-create actor 500
                                          {:bounty-id "BNT-999"
                                           :bounty {:bounty-id "BNT-999" :title "Test"}
                                           :capability-cid (:blob/cid blob)
                                           :capability-blob blob
                                           :capability-pointer crqc-bounty-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (nil? (get-in (:state res) [:governance :bounties [subnet "BNT-999"]])))
        (is (nil? (get-in (:state res) [:capabilities [subnet "bounty/BNT-999"]])))
        (is (= 1 (get-in (:state res) [:diagnostics :governance-replication-rejected])))
        (is (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected])))
        (is (= "pqc-mldsa65-pk-mismatch" (get (first (:stdout-events res)) "cause")))))

    (testing ":governance-replicate :bounty-create accepts honest pinned capability-pointer"
      (let [env (make-signed-gov-envelope subnet :bounty-create actor 500
                                          {:bounty-id "BNT-999"
                                           :bounty {:bounty-id "BNT-999" :title "Test"}
                                           :capability-cid (:blob/cid blob)
                                           :capability-blob blob
                                           :capability-pointer honest-bounty-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (some? (get-in (:state res) [:governance :bounties [subnet "BNT-999"]])))
        (is (some? (get-in (:state res) [:capabilities [subnet "bounty/BNT-999"]])))
        (is (zero? (get-in (:state res) [:diagnostics :governance-replication-rejected] 0)))))))

(deftest outer-vs-inner-subnet-and-case-normalization-pin-bypass-test
  (let [actor (make-hybrid-actor "m1-bypass")
        subnet "bitecho.org/dev"
        st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        blob (make-test-blob "m1-bypass-payload")
        path "docs/pinned-m1.md"
        base-ptr {:pointer/subnet subnet
                  :pointer/path path
                  :pointer/target (:blob/cid blob)
                  :pointer/seq 1
                  :pointer/authority (:ed-spki actor)
                  :pointer/proof {:proof/type :self}}
        crqc-ptr (data/sign-pointer-hybrid base-ptr (:crqc-prov actor))]
    (testing "Mixed-case / whitespace outer :subnet-id cannot bypass subnet ML-DSA-65 pin"
      (doseq [msg-type [:storage-replicate :artifact-replicate :capability-replicate]]
        (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                       :subnet-id "  BITECHO.ORG/DEV  "
                                                       :path path
                                                       :blob blob
                                                       :pointer crqc-ptr}
                                                  (:ed-priv actor))]
          (is (nil? (get-in (:state res) [:pointers ["  BITECHO.ORG/DEV  " path]])))
          (is (= 1 (get-in (:state res) [:diagnostics :replication-rejected])))
          (is (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected])))
          (is (= "pqc-mldsa65-pk-mismatch" (get (first (:stdout-events res)) "cause"))))))

    (testing "Spoofed unpinned outer :subnet-id carrying pinned inner :pointer/subnet fails closed (pointer-subnet-mismatch)"
      (doseq [msg-type [:storage-replicate :artifact-replicate :capability-replicate]]
        (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                       :subnet-id "unpinned-spoof"
                                                       :path path
                                                       :blob blob
                                                       :pointer crqc-ptr}
                                                  (:ed-priv actor))]
          (is (nil? (get-in (:state res) [:pointers ["unpinned-spoof" path]])))
          (is (nil? (get-in (:state res) [:storage-pointers ["unpinned-spoof" path]])))
          (is (nil? (get-in (:state res) [:artifact-pointers ["unpinned-spoof" path]])))
          (is (nil? (get-in (:state res) [:capabilities ["unpinned-spoof" path]])))
          (is (= 1 (get-in (:state res) [:diagnostics :replication-rejected])))
          (is (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected])))
          (is (= "pointer-subnet-mismatch" (get (first (:stdout-events res)) "cause"))))))))

(defspec ^{:doc "Property: Under subnet ML-DSA-65 pinning, CRQC-substituted pointers are ALWAYS rejected across all replication handlers with zero cache mutation."}
  prop-pinned-replication-always-rejects-crqc-substitution
  15
  (prop/for-all [label (gen/not-empty gen/string-alphanumeric)
                 msg-type (gen/elements [:storage-replicate :artifact-replicate :capability-replicate])
                 downgrade? gen/boolean]
                (let [actor (make-hybrid-actor (str "prop-" label))
                      subnet "bitecho.org/dev"
                      path (str "items/" label)
                      st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
                      blob (make-test-blob (str "payload-" label))
                      base-ptr {:pointer/subnet subnet
                                :pointer/path path
                                :pointer/target (:blob/cid blob)
                                :pointer/seq 1
                                :pointer/authority (:ed-spki actor)
                                :pointer/proof {:proof/type :self}}
                      bad-ptr (if downgrade?
                                (data/sign-pointer (:ed-priv actor) base-ptr)
                                (data/sign-pointer-hybrid base-ptr (:crqc-prov actor)))
                      res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                               :subnet-id subnet
                                                               :path path
                                                               :blob blob
                                                               :pointer bad-ptr}
                                                          (:ed-priv actor))]
                  (and (nil? (get-in (:state res) [:pointers [subnet path]]))
                       (nil? (get-in (:state res) [:storage-pointers [subnet path]]))
                       (nil? (get-in (:state res) [:artifact-pointers [subnet path]]))
                       (nil? (get-in (:state res) [:capabilities [subnet path]]))
                       (= 1 (get-in (:state res) [:diagnostics :replication-rejected]))
                       (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))))
