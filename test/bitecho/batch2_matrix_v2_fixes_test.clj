(ns bitecho.batch2-matrix-v2-fixes-test
  "Batch 2 Matrix v2 Fixes — Strict TDD (AGENTS.md Rule 1) generative & unit tests:
   - #15 (Lock 1): Child-subnet anchor ACL (`anchor/*` in `infra/default-infra-policy` +
     `:anchor-authority-or-dac` in `core.data/authorize-path-acl`).
   - #8: Honest 2-phase `artifact-put` burn accounting (`prepare-artifact-put` /
     `commit-artifact-put-outcome` never deduct phantom local burn with 0 debit envelopes).
   - #14: Local `[:governance :bips]` hydration from `bip/*` and `web/bip/*` artifacts.
   - #21: Portability `export-state` / `import-state` checksummed roundtrip + tamper fail-closed."
  (:require [bitecho.core.data :as data]
            [bitecho.core.infra :as infra]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.core :as ln]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node
  [seed & [{:keys [subnet-id balance epoch]
            :or {subnet-id "bitecho.org/lab-01"
                 balance 50000
                 epoch 10}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (str/lower-case (fressian/bytes->hex (:public kp)))
        st (-> (ln/init-light-state {:pubkey pub}
                                    {:subnet-id subnet-id
                                     :subscribed-subnets #{subnet-id "bitecho.org/dev" "global"}
                                     :epoch epoch})
               (assoc :account {:balance (long balance)
                                :spendable (long balance)
                                :nonce 0
                                :seq 0}))]
    {:pubkey pub :privkey (:private kp) :state st}))

(defn- make-anchor-pointer-and-blob
  [signer-kp parent-sub child-sub]
  (let [signer-pub (str/lower-case (fressian/bytes->hex (:public signer-kp)))
        m-root (str/lower-case (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str child-sub ":root")))))
        body {:bitecho/type :subnet-state-root
              :child-subnet child-sub
              :parent-subnet parent-sub
              :merkle-root m-root
              :child-epoch 1
              :anchor-seq 1}
        blob (data/make-blob (fressian/encode-wire body))
        ptr (data/sign-pointer
             (:private signer-kp)
             {:pointer/subnet parent-sub
              :pointer/path (str "anchor/" child-sub)
              :pointer/seq 1
              :pointer/target (:blob/cid blob)
              :pointer/authority signer-pub
              :pointer/timestamp 1796600000000
              :pointer/proof {:proof/type :anchor
                              :child-subnet child-sub
                              :merkle-root m-root
                              :child-epoch 1}})]
    {:blob blob :pointer ptr}))

;; =============================================================================
;; #15 (Lock 1): Child-Subnet Anchor ACL Generative & Unit Tests
;; =============================================================================

(defspec ^{:doc "Lock 1 (#15): Only parent authority or valid parent-issued DAC with anchor scope may publish anchor/*."}
  prop-lock1-anchor-acl-fail-closed 40
  (prop/for-all [role (gen/elements [:parent-authority :valid-anchor-dac :wrong-scope-dac
                                     :wrong-issuer-dac :expired-dac :unauthorized-third-party])
                 suffix (gen/choose 1 999)]
                (let [parent-sub "bitecho.org/lab-01"
                      child-sub (str parent-sub "/child-" suffix)
                      auth-kp (crypto/generate-keypair (str "auth-" suffix))
                      auth-pub (str/lower-case (fressian/bytes->hex (:public auth-kp)))
                      agent-kp (crypto/generate-keypair (str "agent-" suffix))
                      agent-pub (str/lower-case (fressian/bytes->hex (:public agent-kp)))
                      other-kp (crypto/generate-keypair (str "other-" suffix))
                      other-pub (str/lower-case (fressian/bytes->hex (:public other-kp)))
                      signer-kp (if (= role :parent-authority) auth-kp agent-kp)
                      {:keys [blob pointer]} (make-anchor-pointer-and-blob signer-kp parent-sub child-sub)
                      policy (infra/default-infra-policy {:subnet-id parent-sub :trust-anchors #{auth-pub}})
                      v0 (data/init-data-state)
                      put-res (data/put-blob (:blobs v0) blob)
                      v1 (assoc v0 :blobs (or (:state put-res) put-res))
                      dac (case role
                            :valid-anchor-dac
                            (ln/create-dac (:private auth-kp)
                                           {:anchor-pubkey auth-pub
                                            :agent-pubkey agent-pub
                                            :issued-epoch 1
                                            :expires-epoch 500
                                            :max-spend-per-epoch 1000
                                            :scopes ["anchor"]})

                            :wrong-scope-dac
                            (ln/create-dac (:private auth-kp)
                                           {:anchor-pubkey auth-pub
                                            :agent-pubkey agent-pub
                                            :issued-epoch 1
                                            :expires-epoch 500
                                            :max-spend-per-epoch 1000
                                            :scopes ["broadcast"]})

                            :wrong-issuer-dac
                            (ln/create-dac (:private other-kp)
                                           {:anchor-pubkey other-pub
                                            :agent-pubkey agent-pub
                                            :issued-epoch 1
                                            :expires-epoch 500
                                            :max-spend-per-epoch 1000
                                            :scopes ["anchor"]})

                            :expired-dac
                            (ln/create-dac (:private auth-kp)
                                           {:anchor-pubkey auth-pub
                                            :agent-pubkey agent-pub
                                            :issued-epoch 1
                                            :expires-epoch 5
                                            :max-spend-per-epoch 1000
                                            :scopes ["anchor"]})

                            nil)
                      val-ctx (cond-> {:subnet-id parent-sub
                                       :path-acl (:subnet/path-acl policy)
                                       :trust-anchors #{auth-pub}
                                       :current-epoch 10
                                       :blob blob}
                                dac (assoc :dac dac))
                      res (data/apply-pointer v1 pointer val-ctx)
                      should-allow? (contains? #{:parent-authority :valid-anchor-dac} role)]
                  (if should-allow?
                    (true? (:ok? res))
                    (and (false? (:ok? res))
                         (= :unauthorized-pointer-authority (:error res)))))))

;; =============================================================================
;; #8: Honest 2-Phase Artifact-Put Burn Accounting
;; =============================================================================

(defspec ^{:doc "#8: commit-artifact-put-outcome never deducts phantom local burn when emitting 0 debit envelopes."}
  prop-artifact-put-burn-conservation 30
  (prop/for-all [bal (gen/choose 1000 100000)
                 idx (gen/choose 1 500)]
                (let [n (make-node (str "burn-" idx) {:balance bal})
                      payload-hex (fressian/bytes->hex (fressian/utf8->bytes (str "payload-" idx)))
                      prep (ln/prepare-artifact-put (:state n)
                                                    {"cmd" "artifact-put"
                                                     "subnet_id" "bitecho.org/dev"
                                                     "path" (str "plans/p-" idx ".txt")
                                                     "hex" payload-hex
                                                     "seq" 1}
                                                    (:privkey n)
                                                    "bitecho.org/dev")
                      commit (when (:ok? prep)
                               (ln/commit-artifact-put-outcome (:state n)
                                                               (:publish-intent prep)
                                                               {:ok? true :confirmed-replicas ["ns1"]}))
                      reported-burn (long (or (get-in commit [:response "burn"]) 0))
                      bal-after (get-in (:state commit) [:account :balance])]
                  (and (true? (:ok? prep))
                       (true? (:ok? commit))
                       (zero? reported-burn)
                       (= bal bal-after)))))

;; =============================================================================
;; #14: Governance BIP Hydration from Local Artifact Pointers
;; =============================================================================

(deftest governance-bip-hydration-from-artifact-put-test
  (testing "#14: artifact-put to bip/BIP-039 hydrates [:governance :bips] so bip-status returns ok:true"
    (let [n (make-node "bip-hydrate-1")
          bip-md "# BIP-039: Light Node State Architecture\n"
          hex (fressian/bytes->hex (fressian/utf8->bytes bip-md))
          put-res (ln/handle-command (:state n)
                                     {"cmd" "artifact-put"
                                      "subnet_id" "bitecho.org/dev"
                                      "path" "bip/BIP-039"
                                      "hex" hex
                                      "local_only" true
                                      "seq" 1}
                                     (:privkey n))
          status-res (ln/handle-command (:state put-res)
                                        {"cmd" "bip-status"
                                         "subnet_id" "bitecho.org/dev"
                                         "bip_id" "BIP-039"}
                                        (:privkey n))]
      (is (true? (get-in put-res [:response "ok"])))
      (is (true? (get-in status-res [:response "ok"])) (pr-str (:response status-res)))
      (is (= "BIP-039" (get-in status-res [:response "bip_id"])))
      (is (= (get-in put-res [:response "cid"]) (get-in status-res [:response "cid"]))))))

;; =============================================================================
;; #21: Portability export-state / import-state Roundtrip & Tamper Fail-Closed
;; =============================================================================

(defspec ^{:doc "#21: export-state / import-state roundtrips cleanly and rejects tampered snapshots fail-closed."}
  prop-export-import-state-roundtrip-and-tamper-fail-closed 25
  (prop/for-all [ep (gen/choose 1 1000)
                 pn-idx (gen/choose 1 500)]
                (let [n (make-node (str "port-" pn-idx) {:epoch ep})
                      peer (make-node (str "peer-" pn-idx))
                      petname (str "friend-" pn-idx)
                      r1 (ln/handle-command (:state n)
                                            {"cmd" "petname-set"
                                             "petname" petname
                                             "pubkey" (:pubkey peer)}
                                            (:privkey n))
                      exp-cmd (cli/build-cmd-map "export-state" [])
                      exp-res (ln/handle-command (:state r1) exp-cmd (:privkey n))
                      snap-hex (get-in exp-res [:response "state_hex"])
                      checksum (get-in exp-res [:response "sha256"])
          ;; Fresh node imports exported state
                      fresh (make-node (str "fresh-" pn-idx) {:epoch 0})
                      imp-cmd (cli/build-cmd-map "import-state" ["--state-hex" (str snap-hex) "--sha256" (str checksum)])
                      imp-res (ln/handle-command (:state fresh) imp-cmd (:privkey fresh))
          ;; Tampered checksum must fail closed
                      bad-imp (ln/handle-command (:state fresh)
                                                 {"cmd" "import-state"
                                                  "state_hex" snap-hex
                                                  "sha256" "0000000000000000000000000000000000000000000000000000000000000000"}
                                                 (:privkey fresh))]
                  (and (= "export-state" (get exp-cmd "cmd"))
                       (= "import-state" (get imp-cmd "cmd"))
                       (true? (get-in exp-res [:response "ok"]))
                       (string? snap-hex)
                       (= 64 (count checksum))
                       (true? (get-in imp-res [:response "ok"]))
                       (= (:pubkey peer) (get-in (:state imp-res) [:petnames petname]))
                       (= ep (long (get-in (:state imp-res) [:epoch] -1)))
                       (false? (get-in bad-imp [:response "ok"]))
                       (= "invalid-state-checksum" (get-in bad-imp [:response "error"]))))))
