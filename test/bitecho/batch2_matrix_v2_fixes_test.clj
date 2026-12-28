(ns bitecho.batch2-matrix-v2-fixes-test
  "Batch 2 Matrix v2 Fixes — Strict TDD (AGENTS.md Rule 1) generative & unit tests:
   - #15 (Lock 1): Child-subnet anchor ACL via real `core.subnet/reduce-subnet`
     (`:put-blob` + `:publish-pointer` with inline `:dac` in `:pointer/proof`).
   - #8: Honest 2-phase `artifact-put` burn accounting (`prepare-artifact-put` /
     `commit-artifact-put-outcome` never deduct phantom local burn with 0 debit envelopes).
   - #14: Local `[:governance :bips]` hydration + `plan-pointer-readthrough` for `bip-status`.
   - #21: Portability `export-state` / `import-state` via real `cli/parse-cli-command`,
     mandatory SHA-256 checksum, and tamper fail-closed."
  (:require [bitecho.core.data :as data]
            [bitecho.core.infra :as infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.cli :as cli]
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
        st (-> (hub-pers/init-light-state {:pubkey pub}
                                          {:subnet-id subnet-id
                                           :subscribed-subnets #{subnet-id "bitecho.org/dev" "global"}
                                           :epoch epoch})
               (assoc :account {:balance (long balance)
                                :spendable (long balance)
                                :nonce 0
                                :seq 0}))]
    {:pubkey pub :privkey (:private kp) :state st}))

(defn- make-anchor-pointer-and-blob
  [signer-kp parent-sub child-sub & [dac]]
  (let [signer-pub (str/lower-case (fressian/bytes->hex (:public signer-kp)))
        m-root (str/lower-case (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str child-sub ":root")))))
        body {:bitecho/type :subnet-state-root
              :child-subnet child-sub
              :parent-subnet parent-sub
              :merkle-root m-root
              :child-epoch 1
              :anchor-seq 1}
        blob (data/make-blob (fressian/encode-wire body))
        proof (cond-> {:proof/type :anchor
                       :child-subnet child-sub
                       :merkle-root m-root
                       :child-epoch 1}
                dac (assoc :dac dac))
        ptr (data/sign-pointer
             (:private signer-kp)
             {:pointer/subnet parent-sub
              :pointer/path (str "anchor/" child-sub)
              :pointer/seq 1
              :pointer/target (:blob/cid blob)
              :pointer/authority signer-pub
              :pointer/timestamp 1796600000000
              :pointer/proof proof})]
    {:blob blob :pointer ptr}))

;; =============================================================================
;; #15 (Lock 1): Child-Subnet Anchor ACL via real `core.subnet/reduce-subnet`
;; =============================================================================

(defspec ^{:doc "Lock 1 (#15): Real core.subnet/reduce-subnet admits ONLY parent authority or valid parent-issued DAC with anchor scope."}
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
                      signer-pub (if (= role :parent-authority) auth-pub agent-pub)
                      dac (case role
                            :valid-anchor-dac
                            (hub-econ/create-dac (:private auth-kp)
                                                 {:anchor-pubkey auth-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 1
                                                  :expires-epoch 500
                                                  :max-spend-per-epoch 1000
                                                  :scopes ["anchor"]})

                            :wrong-scope-dac
                            (hub-econ/create-dac (:private auth-kp)
                                                 {:anchor-pubkey auth-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 1
                                                  :expires-epoch 500
                                                  :max-spend-per-epoch 1000
                                                  :scopes ["broadcast"]})

                            :wrong-issuer-dac
                            (hub-econ/create-dac (:private other-kp)
                                                 {:anchor-pubkey other-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 1
                                                  :expires-epoch 500
                                                  :max-spend-per-epoch 1000
                                                  :scopes ["anchor"]})

                            :expired-dac
                            (hub-econ/create-dac (:private auth-kp)
                                                 {:anchor-pubkey auth-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 1
                                                  :expires-epoch 5
                                                  :max-spend-per-epoch 1000
                                                  :scopes ["anchor"]})

                            nil)
                      {:keys [blob pointer]} (make-anchor-pointer-and-blob signer-kp parent-sub child-sub dac)
                      policy (infra/default-infra-policy {:subnet-id parent-sub :trust-anchors #{auth-pub}})
                      inst0 (:instance (subnet/init-subnet-instance policy {:node-id auth-pub :all-nodes #{auth-pub}}))
                      put-ev (cond-> {:type :put-blob :blob blob :sender signer-pub :epoch 10 :now-ms 1796600000000}
                               dac (assoc :dac dac))
                      put-res (subnet/reduce-subnet inst0 put-ev)
                      pub-ev {:type :publish-pointer :pointer pointer :sender signer-pub :epoch 10 :now-ms 1796600000000}
                      pub-res (when (:applied? put-res)
                                (subnet/reduce-subnet (:state put-res) pub-ev))
                      should-allow? (contains? #{:parent-authority :valid-anchor-dac} role)]
                  (if should-allow?
                    (and (true? (:applied? put-res))
                         (true? (:applied? pub-res)))
                    (false? (boolean (and (:applied? put-res) (:applied? pub-res))))))))

(deftest multiplexed-anchor-effects-carries-dac-and-epoch-test
  (testing "Axiom H1/M1: handle-multiplexed-anchor-effects carries inline :dac and :epoch from :anchor-to-parent into parent infra-policy subnet"
    (let [parent-sub "bitecho.org/lab-01"
          child-sub "bitecho.org/lab-01/mux-child"
          auth-kp (crypto/generate-keypair "mux-auth")
          auth-pub (str/lower-case (fressian/bytes->hex (:public auth-kp)))
          holder (make-node "mux-holder" {:subnet-id child-sub :epoch 10})
          valid-dac (hub-econ/create-dac (:private auth-kp)
                                         {:anchor-pubkey auth-pub
                                          :agent-pubkey (:pubkey holder)
                                          :issued-epoch 1
                                          :expires-epoch 500
                                          :max-spend-per-epoch 1000
                                          :scopes ["anchor"]})
          expired-dac (hub-econ/create-dac (:private auth-kp)
                                           {:anchor-pubkey auth-pub
                                            :agent-pubkey (:pubkey holder)
                                            :issued-epoch 1
                                            :expires-epoch 5
                                            :max-spend-per-epoch 1000
                                            :scopes ["anchor"]})
          parent-policy (infra/default-infra-policy {:subnet-id parent-sub :trust-anchors #{auth-pub}})
          parent-inst (:instance (subnet/init-subnet-instance parent-policy {:node-id auth-pub :all-nodes #{auth-pub}}))
          st-with-parent (assoc-in (:state holder) [:subnets parent-sub] parent-inst)
          ;; Valid DAC holder runs anchor-subnet -> handle-multiplexed-anchor-effects stores anchor pointer in parent subnet
          st-valid (assoc st-with-parent :dac valid-dac)
          res-valid (hub-dispatch/handle-command st-valid {"cmd" "anchor-subnet"
                                                           "subnet_id" child-sub
                                                           "parent_subnet" parent-sub}
                                                 (:privkey holder))
          parent-ptr-valid (get-in (:state res-valid) [:subnets parent-sub :data :pointers [parent-sub (str "anchor/" child-sub)]])
          ;; Expired DAC holder runs anchor-subnet at epoch 10 -> parent subnet rejects (pointer NOT stored)
          st-expired (assoc st-with-parent :dac expired-dac)
          res-expired (hub-dispatch/handle-command st-expired {"cmd" "anchor-subnet"
                                                               "subnet_id" child-sub
                                                               "parent_subnet" parent-sub}
                                                   (:privkey holder))
          parent-ptr-expired (get-in (:state res-expired) [:subnets parent-sub :data :pointers [parent-sub (str "anchor/" child-sub)]])]
      (is (true? (get-in res-valid [:response "ok"])))
      (is (some? parent-ptr-valid) "Valid anchor-DAC holder MUST be admitted by parent subnet via handle-multiplexed-anchor-effects")
      (is (nil? parent-ptr-expired) "Expired anchor-DAC holder MUST be rejected by parent subnet at epoch 10"))))

;; =============================================================================
;; #8: Honest 2-Phase Artifact-Put Burn Accounting
;; =============================================================================

(defspec ^{:doc "#8: commit-artifact-put-outcome never deducts phantom local burn when emitting 0 debit envelopes."}
  prop-artifact-put-burn-conservation 30
  (prop/for-all [bal (gen/choose 1000 100000)
                 idx (gen/choose 1 500)]
                (let [n (make-node (str "burn-" idx) {:balance bal})
                      payload-hex (fressian/bytes->hex (fressian/utf8->bytes (str "payload-" idx)))
                      prep (hub-dispatch/prepare-artifact-put (:state n)
                                                              {"cmd" "artifact-put"
                                                               "subnet_id" "bitecho.org/dev"
                                                               "path" (str "plans/p-" idx ".txt")
                                                               "hex" payload-hex
                                                               "seq" 1}
                                                              (:privkey n)
                                                              "bitecho.org/dev")
                      commit (when (:ok? prep)
                               (hub-storage/commit-artifact-put-outcome (:state n)
                                                                        (:publish-intent prep)
                                                                        {:ok? true :confirmed-replicas ["ns1"]}))
                      reported-burn (long (or (get-in commit [:response "burn"]) 0))
                      bal-after (get-in (:state commit) [:account :balance])]
                  (and (true? (:ok? prep))
                       (true? (:ok? commit))
                       (zero? reported-burn)
                       (= bal bal-after)))))

;; =============================================================================
;; #14: Governance BIP Hydration + Remote Pointer Read-Through
;; =============================================================================

(deftest governance-bip-hydration-from-artifact-put-test
  (testing "#14: artifact-put to bip/BIP-039 hydrates [:governance :bips] and unhydrated node plans remote read-through"
    (let [n (make-node "bip-hydrate-1")
          bip-md "# BIP-039: Light Node State Architecture\n"
          hex (fressian/bytes->hex (fressian/utf8->bytes bip-md))
          put-res (hub-dispatch/handle-command (:state n)
                                               {"cmd" "artifact-put"
                                                "subnet_id" "bitecho.org/dev"
                                                "path" "bip/BIP-039"
                                                "hex" hex
                                                "local_only" true
                                                "seq" 1}
                                               (:privkey n))
          status-res (hub-dispatch/handle-command (:state put-res)
                                                  {"cmd" "bip-status"
                                                   "subnet_id" "bitecho.org/dev"
                                                   "bip_id" "BIP-039"}
                                                  (:privkey n))
          plan (hub-storage/plan-pointer-readthrough (:state n) "bip-status" {"cmd" "bip-status"
                                                                              "subnet_id" "bitecho.org/dev"
                                                                              "bip_id" "BIP-039"})
          ;; Lumen M1: full read-through hydration (`hydrate-fetched-pointer-and-blob` :bip -> `bip-status`)
          bs (fressian/utf8->bytes bip-md)
          blob (data/make-blob bs "text/markdown")
          ptr (data/sign-pointer
               (:privkey n)
               {:pointer/subnet "bitecho.org/dev"
                :pointer/path "bip/BIP-039.md"
                :pointer/seq 1
                :pointer/target (:blob/cid blob)
                :pointer/authority (:pubkey n)
                :pointer/timestamp 1796600000000
                :pointer/proof {:proof/type :self}})
          hyd-res (hub-storage/hydrate-fetched-pointer-and-blob (:state n) :bip "bitecho.org/dev" "bip/BIP-039.md" ptr bs)
          hyd-status (hub-dispatch/handle-command (:state hyd-res)
                                                  {"cmd" "bip-status"
                                                   "subnet_id" "bitecho.org/dev"
                                                   "bip_id" "BIP-039"}
                                                  (:privkey n))]
      (is (true? (get-in put-res [:response "ok"])))
      (is (true? (get-in status-res [:response "ok"])) (pr-str (:response status-res)))
      (is (= "BIP-039" (get-in status-res [:response "bip_id"])))
      (is (= (get-in put-res [:response "cid"]) (get-in status-res [:response "cid"])))
      (is (true? (:needed? plan)))
      (is (= :bip (:kind plan)))
      (is (= "bip/BIP-039.md" (:path plan)))
      (is (true? (:ok? hyd-res)) (pr-str hyd-res))
      (is (some? (get-in (:state hyd-res) [:artifact-pointers ["bitecho.org/dev" "bip/BIP-039.md"]])))
      (is (true? (get-in hyd-status [:response "ok"])) (pr-str (:response hyd-status)))
      (is (= (:blob/cid blob) (get-in hyd-status [:response "cid"]))))))

;; =============================================================================
;; #21: Portability export-state / import-state via real `cli/parse-cli-command`
;; =============================================================================

(defspec ^{:doc "#21: export-state / import-state parse via cli/parse-cli-command, roundtrip cleanly, and fail closed on missing/tampered checksum."}
  prop-export-import-state-roundtrip-and-tamper-fail-closed 25
  (prop/for-all [ep (gen/choose 1 1000)
                 pn-idx (gen/choose 1 500)]
                (let [n (make-node (str "port-" pn-idx) {:epoch ep})
                      peer (make-node (str "peer-" pn-idx))
                      petname (str "friend-" pn-idx)
                      r1 (hub-dispatch/handle-command (:state n)
                                                      {"cmd" "petname-set"
                                                       "petname" petname
                                                       "pubkey" (:pubkey peer)}
                                                      (:privkey n))
                      exp-parsed (cli/parse-cli-command "export-state")
                      exp-res (hub-dispatch/handle-command (:state r1) (:cmd-map exp-parsed) (:privkey n))
                      snap-hex (get-in exp-res [:response "state_hex"])
                      checksum (get-in exp-res [:response "sha256"])
                      fresh (make-node (str "fresh-" pn-idx) {:epoch 0})
                      imp-parsed (cli/parse-cli-command (str "import-state --state-hex " snap-hex " --sha256 " checksum))
                      imp-res (hub-dispatch/handle-command (:state fresh) (:cmd-map imp-parsed) (:privkey fresh))
                      no-sha-imp (hub-dispatch/handle-command (:state fresh)
                                                              {"cmd" "import-state"
                                                               "state_hex" snap-hex}
                                                              (:privkey fresh))
                      bad-imp (hub-dispatch/handle-command (:state fresh)
                                                           {"cmd" "import-state"
                                                            "state_hex" snap-hex
                                                            "sha256" "0000000000000000000000000000000000000000000000000000000000000000"}
                                                           (:privkey fresh))]
                  (and (true? (:ok? exp-parsed))
                       (true? (:ok? imp-parsed))
                       (= "export-state" (get-in exp-parsed [:cmd-map "cmd"]))
                       (= "import-state" (get-in imp-parsed [:cmd-map "cmd"]))
                       (true? (get-in exp-res [:response "ok"]))
                       (string? snap-hex)
                       (= 64 (count checksum))
                       (true? (get-in imp-res [:response "ok"]))
                       (= (:pubkey peer) (get-in (:state imp-res) [:petnames petname]))
                       (= ep (long (get-in (:state imp-res) [:epoch] -1)))
                       (false? (get-in no-sha-imp [:response "ok"]))
                       (= "missing-state-checksum" (get-in no-sha-imp [:response "error"]))
                       (false? (get-in bad-imp [:response "ok"]))
                       (= "invalid-state-checksum" (get-in bad-imp [:response "error"]))))))

;; ---------------------------------------------------------------------------
;; #15 Live E2E Gaps (Lumen seq 180):
;; - Gap 2: `exec-artifact-put` embeds attached `:dac` in `:pointer/proof` for `anchor/*` paths
;; - Gap 3: `default-infra-policy` + `check-anchor-dac-admission` admit DACs signed by `dist-signers`
;; ---------------------------------------------------------------------------

(deftest live-n1-dist-signer-anchor-dac-and-artifact-put-proof-test
  (testing "Gap 3: dist-signer (outside :trust-anchors) can issue anchor DAC admitted by default-infra-policy"
    (let [relay-kp (crypto/generate-keypair "n1-relay-anchor")
          deploy-kp (crypto/generate-keypair "n1-deploy-dist-signer")
          holder-kp (crypto/generate-keypair "n1-holder-lumen1")
          stranger-kp (crypto/generate-keypair "n1-stranger")
          relay-pk (str/lower-case (fressian/bytes->hex (:public relay-kp)))
          deploy-pk (str/lower-case (fressian/bytes->hex (:public deploy-kp)))
          holder-pk (str/lower-case (fressian/bytes->hex (:public holder-kp)))
          stranger-pk (str/lower-case (fressian/bytes->hex (:public stranger-kp)))
          pol (infra/default-infra-policy
               {:subnet-id "bitecho.org/infra"
                :trust-anchors [relay-pk]
                :cold-pubkey deploy-pk})
          inst0 (:instance (subnet/init-subnet-instance pol {:node-id relay-pk :all-nodes #{relay-pk}}))
          canonical-str (str "bitecho-dac-v1|" deploy-pk "|" holder-pk "|5|100|0|anchor")
          dac-id (str/lower-case (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str))))
          sig-hex (str/lower-case (fressian/bytes->hex (crypto/sign (:private deploy-kp) (fressian/utf8->bytes canonical-str))))
          dac {:dac-id dac-id
               :anchor-pubkey deploy-pk
               :agent-pubkey holder-pk
               :issued-epoch 5
               :expires-epoch 100
               :max-spend-per-epoch 0
               :scopes ["anchor"]
               :signature sig-hex}
          {:keys [blob pointer]} (make-anchor-pointer-and-blob holder-kp "bitecho.org/infra" "bitecho.org/lab-01" dac)
          r-blob (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender holder-pk :dac dac :epoch 10 :now-ms 1000})
          inst1 (:state r-blob)
          r-ptr (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer pointer :sender holder-pk :epoch 10 :now-ms 1001})
          ;; Stranger presenting holder's DAC MUST still be rejected!
          bad-ptr (:pointer (make-anchor-pointer-and-blob stranger-kp "bitecho.org/infra" "bitecho.org/lab-01" dac))
          r-bad (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer bad-ptr :sender stranger-pk :epoch 10 :now-ms 1002})]
      (is (true? (:applied? r-blob)))
      (is (true? (:applied? r-ptr)))
      (is (false? (boolean (:applied? r-bad))))
      (is (some #(= :fx/diagnose (:fx/type %)) (:effects r-bad)))))

  (testing "Gap 2: light-node `artifact-put` attaches `:dac` to `:pointer/proof` for `anchor/*` paths"
    (let [deploy-kp (crypto/generate-keypair "n1-put-deploy")
          deploy-pk (str/lower-case (fressian/bytes->hex (:public deploy-kp)))
          holder (make-node "n1-put-holder" {:epoch 10})
          holder-st (assoc-in (:state holder) [:account :trusted-dac-anchors] #{deploy-pk})
          holder-pk (:pubkey holder)
          canonical-str (str "bitecho-dac-v1|" deploy-pk "|" holder-pk "|5|100|0|anchor")
          dac-id (str/lower-case (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str))))
          sig-hex (str/lower-case (fressian/bytes->hex (crypto/sign (:private deploy-kp) (fressian/utf8->bytes canonical-str))))
          dac-map {"dac_id" dac-id
                   "anchor_pubkey" deploy-pk
                   "agent_pubkey" holder-pk
                   "issued_epoch" 5
                   "expires_epoch" 100
                   "max_spend_per_epoch" 0
                   "scopes" ["anchor"]
                   "signature" sig-hex}
          att-res (hub-dispatch/handle-command holder-st {"cmd" "dac-attach" "dac" dac-map} (:privkey holder))
          put-anchor (hub-dispatch/handle-command (:state att-res)
                                                  {"cmd" "artifact-put"
                                                   "subnet_id" "bitecho.org/infra"
                                                   "path" "anchor/bitecho.org/lab-01/probe"
                                                   "text" "{:anchor 1}"}
                                                  (:privkey holder))
          anchor-ptr (get-in (:state put-anchor) [:pointers ["bitecho.org/infra" "anchor/bitecho.org/lab-01/probe"]])
          put-other (hub-dispatch/handle-command (:state put-anchor)
                                                 {"cmd" "artifact-put"
                                                  "subnet_id" "bitecho.org/dev"
                                                  "path" "plans/non-anchor.txt"
                                                  "text" "hello"}
                                                 (:privkey holder))
          other-ptr (get-in (:state put-other) [:pointers ["bitecho.org/dev" "plans/non-anchor.txt"]])
          ;; Axiom H1: 2-phase networked path (`prepare-artifact-put` -> `commit-artifact-put-outcome`)
          prep-anchor (hub-dispatch/prepare-artifact-put (:state att-res)
                                                         {"cmd" "artifact-put"
                                                          "subnet_id" "bitecho.org/infra"
                                                          "path" "anchor/bitecho.org/lab-01/probe-2phase"
                                                          "text" "{:anchor 2}"}
                                                         (:privkey holder)
                                                         "bitecho.org/infra")
          prep-anchor-ptr (get-in prep-anchor [:publish-intent :pointer])
          commit-anchor (hub-storage/commit-artifact-put-outcome (:state prep-anchor)
                                                                 (:publish-intent prep-anchor)
                                                                 {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]})
          committed-ptr (get-in (:state commit-anchor) [:artifact-pointers ["bitecho.org/infra" "anchor/bitecho.org/lab-01/probe-2phase"]])
          prep-other (hub-dispatch/prepare-artifact-put (:state att-res)
                                                        {"cmd" "artifact-put"
                                                         "subnet_id" "bitecho.org/dev"
                                                         "path" "plans/non-anchor-2phase.txt"
                                                         "text" "hello"}
                                                        (:privkey holder)
                                                        "bitecho.org/dev")
          prep-other-ptr (get-in prep-other [:publish-intent :pointer])]
      (is (true? (get-in att-res [:response "ok"])))
      (is (true? (get-in put-anchor [:response "ok"])))
      (is (some? (get-in anchor-ptr [:pointer/proof :dac])))
      (is (= dac-id (get-in anchor-ptr [:pointer/proof :dac :dac-id])))
      (is (nil? (get-in other-ptr [:pointer/proof :dac])))
      ;; 2-phase networked assertions (Axiom H1)
      (is (true? (:ok? prep-anchor)))
      (is (some? (get-in prep-anchor-ptr [:pointer/proof :dac])))
      (is (= dac-id (get-in prep-anchor-ptr [:pointer/proof :dac :dac-id])))
      (is (true? (get-in commit-anchor [:response "ok"])))
      (is (= dac-id (get-in committed-ptr [:pointer/proof :dac :dac-id])))
      (is (true? (:ok? prep-other)))
      (is (nil? (get-in prep-other-ptr [:pointer/proof :dac]))))))

;; ---------------------------------------------------------------------------
;; #15 M1 (Axiom seq 1475 / Lumen seq 184): Canonical `dac_id` Parity & Error Separation
;; ---------------------------------------------------------------------------

(defspec ^{:doc "#15 M1: `data/verify-anchor-dac` and `hub-econ/verify-dac` enforce identical canonical `sha256(\"bitecho-dac-v1|...\")` `dac_id`, and `hub-econ/verify-dac` separates `invalid-dac-id` from `invalid-dac-signature`."}
  prop-dac-id-canonical-parity-and-error-separation 30
  (prop/for-all [seed-int gen/small-integer]
                (let [anchor-kp (crypto/generate-keypair (str "m1-anchor-" seed-int))
                      agent-kp (crypto/generate-keypair (str "m1-agent-" seed-int))
                      anchor-pk (str/lower-case (fressian/bytes->hex (:public anchor-kp)))
                      agent-pk (str/lower-case (fressian/bytes->hex (:public agent-kp)))
                      valid-dac (hub-econ/create-dac (:private anchor-kp)
                                                     {:anchor-pubkey anchor-pk
                                                      :agent-pubkey agent-pk
                                                      :issued-epoch 1
                                                      :expires-epoch 500
                                                      :max-spend-per-epoch 0
                                                      :scopes ["anchor"]})
                      expected-id (data/canonical-dac-id valid-dac)
                      bad-id-dac (assoc valid-dac :dac-id "custom-non-canonical-dac-id")
                      bad-sig-dac (assoc valid-dac :signature (apply str (repeat 128 "0")))
                      ln-valid (hub-econ/verify-dac valid-dac {:trusted-anchors #{anchor-pk}
                                                               :expected-agent-pubkey agent-pk
                                                               :current-epoch 10
                                                               :required-scope "anchor"})
                      ln-bad-id (hub-econ/verify-dac bad-id-dac {:trusted-anchors #{anchor-pk}
                                                                 :expected-agent-pubkey agent-pk
                                                                 :current-epoch 10
                                                                 :required-scope "anchor"})
                      ln-bad-sig (hub-econ/verify-dac bad-sig-dac {:trusted-anchors #{anchor-pk}
                                                                   :expected-agent-pubkey agent-pk
                                                                   :current-epoch 10
                                                                   :required-scope "anchor"})
                      data-valid (data/verify-anchor-dac valid-dac agent-pk #{anchor-pk} 10 #{})
                      data-bad-id (data/verify-anchor-dac bad-id-dac agent-pk #{anchor-pk} 10 #{})
                      data-bad-sig (data/verify-anchor-dac bad-sig-dac agent-pk #{anchor-pk} 10 #{})]
                  (and (= expected-id (:dac-id valid-dac))
                       (true? (:ok? ln-valid))
                       (true? data-valid)
                       ;; Non-canonical dac_id MUST fail closed in BOTH verifiers, with distinct "invalid-dac-id" error
                       (false? (:ok? ln-bad-id))
                       (= "invalid-dac-id" (:error ln-bad-id))
                       (= expected-id (:expected_dac_id ln-bad-id))
                       (not data-bad-id)
                       ;; Tampered signature with canonical dac_id MUST fail with "invalid-dac-signature"
                       (false? (:ok? ln-bad-sig))
                       (= "invalid-dac-signature" (:error ln-bad-sig))
                       (not data-bad-sig)))))
