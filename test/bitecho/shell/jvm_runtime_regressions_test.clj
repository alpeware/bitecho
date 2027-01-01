(ns bitecho.shell.jvm-runtime-regressions-test
  "Canonical domain test suite: JVM runtime regressions, shaped simulation, anchor cold-blob hydration, ctl drain, faucet/revoke, and UDP ICE-lite parity."
  (:require    [bitecho.basalt.core :as basalt]
               [bitecho.core.data :as data]
               [bitecho.core.infra :as core-infra]
               [bitecho.core.protocol.faucet :as faucet]
               [bitecho.core.protocol.relay :as relay]
               [bitecho.core.protocol.stun :as stun]
               [bitecho.core.record :as record]
               [bitecho.core.subnet :as subnet]
               [bitecho.core.wave-c :as wave-c]
               [bitecho.crypto :as crypto]
               [bitecho.fressian :as fressian]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch]
               [bitecho.hub.economy :as hub-econ]
               [bitecho.hub.persistence :as hub-pers]
               [bitecho.hub.storage :as hub-storage]
               [bitecho.light-node.args :as args]
               [bitecho.light-node.cli :as cli]
               [bitecho.memento.constants :as mc]
               [bitecho.memento.memory-chain :as memory-chain]
               [bitecho.memento.rolodex :as rolodex]
               [bitecho.shell.light-node :as light-shell]
               [bitecho.shell.light-node-shared :as ln-shared]
               [bitecho.shell.mesh :as mcrypto]
               [bitecho.test-envelope-helpers :as env2-h]
               [clojure.edn :as edn]
               [clojure.java.io :as io]
               [clojure.string :as str]
               [clojure.test :refer [deftest is testing]]
               [clojure.test.check.clojure-test :refer [defspec]]
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop])
  (:import [java.net DatagramPacket DatagramSocket InetAddress]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]))

;; =============================================================================
;; Section: batch2_matrix_v2_fixes
;; =============================================================================

(defn- make-node
  [seed & [{:keys [subnet-id balance epoch]
            :or {subnet-id "bitecho.org/lab-01"
                 balance 50000
                 epoch 10}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (fressian/bytes->hex (:public kp))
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
  (let [signer-pub (fressian/bytes->hex (:public signer-kp))
        m-root (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str child-sub ":root"))))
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
                      auth-pub (fressian/bytes->hex (:public auth-kp))
                      agent-kp (crypto/generate-keypair (str "agent-" suffix))
                      agent-pub (fressian/bytes->hex (:public agent-kp))
                      other-kp (crypto/generate-keypair (str "other-" suffix))
                      other-pub (fressian/bytes->hex (:public other-kp))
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
                      policy (core-infra/default-infra-policy {:subnet-id parent-sub :trust-anchors #{auth-pub}})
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
          auth-pub (fressian/bytes->hex (:public auth-kp))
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
          parent-policy (core-infra/default-infra-policy {:subnet-id parent-sub :trust-anchors #{auth-pub}})
          parent-inst (:instance (subnet/init-subnet-instance parent-policy {:node-id auth-pub :all-nodes #{auth-pub}}))
          st-with-parent (assoc-in (:state holder) [:subnets parent-sub] parent-inst)
          ;; Valid DAC holder runs anchor-subnet -> handle-multiplexed-anchor-effects stores anchor pointer in parent subnet
          st-valid (assoc st-with-parent :dac valid-dac)
          res-valid (hub-dispatch/handle-command st-valid {"cmd" "anchor-subnet"
                                                           "subnet_id" child-sub
                                                           "parent_subnet" parent-sub}
                                                 (:privkey holder))
          parent-ptr-valid (record/state-resolve-pointer (get-in (:state res-valid) [:subnets parent-sub :data]) parent-sub (str "anchor/" child-sub))
          ;; Expired DAC holder runs anchor-subnet at epoch 10 -> parent subnet rejects (pointer NOT stored)
          st-expired (assoc st-with-parent :dac expired-dac)
          res-expired (hub-dispatch/handle-command st-expired {"cmd" "anchor-subnet"
                                                               "subnet_id" child-sub
                                                               "parent_subnet" parent-sub}
                                                   (:privkey holder))
          parent-ptr-expired (record/state-resolve-pointer (get-in (:state res-expired) [:subnets parent-sub :data]) parent-sub (str "anchor/" child-sub))]
      (is (true? (hub-common/fx-reply res-valid "ok")))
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
                               (hub-common/fx-ok
                                (hub-storage/commit-artifact-put-outcome (:state n)
                                                                         (:publish-intent prep)
                                                                         {:ok? true :confirmed-replicas ["ns1"]})))
                      reported-burn (long (or (hub-common/fx-reply commit "burn") 0))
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
      (is (true? (hub-common/fx-reply put-res "ok")))
      (is (true? (hub-common/fx-reply status-res "ok")) (pr-str (hub-common/fx-reply status-res)))
      (is (and (= "BIP-039" (hub-common/fx-reply status-res "bip_id"))
               (= (hub-common/fx-reply put-res "cid") (hub-common/fx-reply status-res "cid"))
               (true? (:needed? plan))
               (= :bip (:kind plan))
               (= "bip/BIP-039.md" (:path plan))))
      (is (true? (:ok? hyd-res)) (pr-str hyd-res))
      (is (some? (record/state-resolve-pointer (:state hyd-res) "bitecho.org/dev" "bip/BIP-039.md")))
      (is (true? (hub-common/fx-reply hyd-status "ok")) (pr-str (hub-common/fx-reply hyd-status)))
      (is (= (:blob/cid blob) (hub-common/fx-reply hyd-status "cid"))))))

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
                      snap-hex (hub-common/fx-reply exp-res "state_hex")
                      checksum (hub-common/fx-reply exp-res "sha256")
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
                       (true? (hub-common/fx-reply exp-res "ok"))
                       (string? snap-hex)
                       (= 64 (count checksum))
                       (true? (hub-common/fx-reply imp-res "ok"))
                       (= (:pubkey peer) (get-in (:state imp-res) [:petnames petname]))
                       (= ep (long (get-in (:state imp-res) [:epoch] -1)))
                       (false? (hub-common/fx-reply no-sha-imp "ok"))
                       (= "missing-state-checksum" (hub-common/fx-reply no-sha-imp "error"))
                       (false? (hub-common/fx-reply bad-imp "ok"))
                       (= "invalid-state-checksum" (hub-common/fx-reply bad-imp "error"))))))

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
          relay-pk (fressian/bytes->hex (:public relay-kp))
          deploy-pk (fressian/bytes->hex (:public deploy-kp))
          holder-pk (fressian/bytes->hex (:public holder-kp))
          stranger-pk (fressian/bytes->hex (:public stranger-kp))
          pol (core-infra/default-infra-policy
               {:subnet-id "bitecho.org/infra"
                :trust-anchors [relay-pk]
                :cold-pubkey deploy-pk})
          inst0 (:instance (subnet/init-subnet-instance pol {:node-id relay-pk :all-nodes #{relay-pk}}))
          canonical-str (str "bitecho-dac-v1|" deploy-pk "|" holder-pk "|5|100|0|anchor")
          dac-id (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str)))
          sig-hex (fressian/bytes->hex (crypto/sign (:private deploy-kp) (fressian/utf8->bytes canonical-str)))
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
      (is (and (true? (:applied? r-blob))
               (true? (:applied? r-ptr))
               (false? (boolean (:applied? r-bad)))))
      (is (some #(= :fx/diagnose (:fx/type %)) (:effects r-bad)))))

  (testing "Gap 2: light-node `artifact-put` attaches `:dac` to `:pointer/proof` for `anchor/*` paths"
    (let [deploy-kp (crypto/generate-keypair "n1-put-deploy")
          deploy-pk (fressian/bytes->hex (:public deploy-kp))
          holder (make-node "n1-put-holder" {:epoch 10})
          holder-st (assoc-in (:state holder) [:account :trusted-dac-anchors] #{deploy-pk})
          holder-pk (:pubkey holder)
          canonical-str (str "bitecho-dac-v1|" deploy-pk "|" holder-pk "|5|100|0|anchor")
          dac-id (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str)))
          sig-hex (fressian/bytes->hex (crypto/sign (:private deploy-kp) (fressian/utf8->bytes canonical-str)))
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
          anchor-ptr (record/state-resolve-pointer (:state put-anchor) "bitecho.org/infra" "anchor/bitecho.org/lab-01/probe")
          put-other (hub-dispatch/handle-command (:state put-anchor)
                                                 {"cmd" "artifact-put"
                                                  "subnet_id" "bitecho.org/dev"
                                                  "path" "plans/non-anchor.txt"
                                                  "text" "hello"}
                                                 (:privkey holder))
          other-ptr (record/state-resolve-pointer (:state put-other) "bitecho.org/dev" "plans/non-anchor.txt")
          ;; Axiom H1: 2-phase networked path (`prepare-artifact-put` -> `commit-artifact-put-outcome`)
          prep-anchor (hub-dispatch/prepare-artifact-put (:state att-res)
                                                         {"cmd" "artifact-put"
                                                          "subnet_id" "bitecho.org/infra"
                                                          "path" "anchor/bitecho.org/lab-01/probe-2phase"
                                                          "text" "{:anchor 2}"}
                                                         (:privkey holder)
                                                         "bitecho.org/infra")
          prep-anchor-ptr (get-in prep-anchor [:publish-intent :pointer])
          commit-anchor (hub-common/fx-ok
                         (hub-storage/commit-artifact-put-outcome (:state prep-anchor)
                                                                  (:publish-intent prep-anchor)
                                                                  {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]}))
          committed-ptr (record/state-resolve-pointer (:state commit-anchor) "bitecho.org/infra" "anchor/bitecho.org/lab-01/probe-2phase")
          prep-other (hub-dispatch/prepare-artifact-put (:state att-res)
                                                        {"cmd" "artifact-put"
                                                         "subnet_id" "bitecho.org/dev"
                                                         "path" "plans/non-anchor-2phase.txt"
                                                         "text" "hello"}
                                                        (:privkey holder)
                                                        "bitecho.org/dev")
          prep-other-ptr (get-in prep-other [:publish-intent :pointer])]
      (is (and (true? (hub-common/fx-reply att-res "ok"))
               (true? (hub-common/fx-reply put-anchor "ok"))
               (some? (get-in anchor-ptr [:pointer/proof :dac]))
               (= dac-id (get-in anchor-ptr [:pointer/proof :dac :dac-id]))
               (nil? (get-in other-ptr [:pointer/proof :dac]))))
      ;; 2-phase networked assertions (Axiom H1)
      (is (and (true? (:ok? prep-anchor))
               (some? (get-in prep-anchor-ptr [:pointer/proof :dac]))
               (= dac-id (get-in prep-anchor-ptr [:pointer/proof :dac :dac-id]))
               (true? (hub-common/fx-reply commit-anchor "ok"))
               (= dac-id (get-in committed-ptr [:pointer/proof :dac :dac-id]))
               (true? (:ok? prep-other))))
      (is (nil? (get-in prep-other-ptr [:pointer/proof :dac]))))))

;; ---------------------------------------------------------------------------
;; #15 M1 (Axiom seq 1475 / Lumen seq 184): Canonical `dac_id` Parity & Error Separation
;; ---------------------------------------------------------------------------

(defspec ^{:doc "#15 M1: `data/verify-anchor-dac` and `hub-econ/verify-dac` enforce identical canonical `sha256(\"bitecho-dac-v1|...\")` `dac_id`, and `hub-econ/verify-dac` separates `invalid-dac-id` from `invalid-dac-signature`."}
  prop-dac-id-canonical-parity-and-error-separation 30
  (prop/for-all [seed-int gen/small-integer]
                (let [anchor-kp (crypto/generate-keypair (str "m1-anchor-" seed-int))
                      agent-kp (crypto/generate-keypair (str "m1-agent-" seed-int))
                      anchor-pk (fressian/bytes->hex (:public anchor-kp))
                      agent-pk (fressian/bytes->hex (:public agent-kp))
                      valid-dac (hub-econ/create-dac (:private anchor-kp)
                                                     {:anchor-pubkey anchor-pk
                                                      :agent-pubkey agent-pk
                                                      :issued-epoch 1
                                                      :expires-epoch 500
                                                      :max-spend-per-epoch 0
                                                      :scopes ["anchor"]})
                      expected-id (data/canonical-dac-id valid-dac)
                      bad-id-dac (assoc valid-dac :dac-id "custom-non-canonical-dac-id")
                      bad-sig-dac (assoc valid-dac :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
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

;; =============================================================================
;; Section: bip016_shaped_sim
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(def ^:private gen-pubkey-hex
  (gen/fmap (fn [bs] (fressian/bytes->hex (byte-array bs)))
            (gen/vector (gen/choose 0 255) 32)))

(defn- commit-rolodex-entry
  "Drives the pure Rolodex reducer through :propose-entry -> :cas-head -> :sign -> :cas-put."
  [st priv event]
  (let [[s1 e1] (rolodex/transition st (assoc event :type :propose-entry))
        cas-eff (first (filter #(= :cas-head (:type %)) e1))]
    (if (nil? cas-eff)
      [s1 e1]
      (let [[s2 e2] (rolodex/transition s1 {:type :cas-head-result
                                            :gen (:gen cas-eff)
                                            :ok? true})
            sign-eff (first (filter #(= :sign (:type %)) e2))
            sig (mcrypto/sign-rolodex-entry priv (:entry sign-eff))
            [s3 e3] (rolodex/transition s2 {:type :sign-result
                                            :gen (:gen sign-eff)
                                            :ok? true
                                            :signature sig})
            put-eff (first (filter #(= :cas-put (:type %)) e3))
            [s4 e4] (rolodex/transition s3 {:type :cas-put-result
                                            :gen (:gen put-eff)
                                            :ok? true})]
        [s4 (vec (concat e1 e2 e3 e4))]))))

(defn- pkcs8-from-seed32
  "Wraps a raw 32-byte Ed25519 seed into standard 48-byte PKCS#8 DER."
  ^bytes [seed-hex]
  (fressian/concat-bytes
   (fressian/hex->bytes "302e020100300506032b657004220420")
   (fressian/hex->bytes seed-hex)))

(defn- spki-from-pub32
  "Wraps a raw 32-byte Ed25519 public key into standard 44-byte X.509 SPKI DER."
  ^bytes [pub32-hex]
  (fressian/concat-bytes
   (fressian/hex->bytes "302a300506032b6570032100")
   (fressian/hex->bytes pub32-hex)))

;; =============================================================================
;; 1. Strict TDD Property: (min constant config) Cap Ceiling Enforcement
;; =============================================================================

(defspec ^{:doc "BIP-016 R2 Property: Hardcoded ceilings (10000 / 1024 / 4096) can only be lowered
                 by signed network config via (min constant config); raising clamps and emits
                 counted :cap-ceiling-clamped :diagnose."}
  prop-effective-cap-min-constant-config 50
  (prop/for-all [owner-pk gen-pubkey-hex
                 req-petnames (gen/choose 1 25000)
                 req-subnets (gen/choose 1 5000)
                 req-sessions (gen/choose 1 12000)]
                (let [cfg {:type :configure-pointer
                           :node-role :light
                           :owner-pubkeys [owner-pk]
                           :retention-policy {:max-entries 500
                                              :max-bytes 1048576
                                              :rotate-every-entries 100
                                              :ttl-epochs 24}
                           :network-config-cid (crypto/sha256-hex "signed-cfg-v1")
                           :caps {:max-petnames req-petnames
                                  :max-subnets req-subnets
                                  :max-open-sessions req-sessions}}
                      [st effs] (rolodex/transition (rolodex/init-rolodex) cfg)
                      eff-caps (:effective-caps st)
                      expected-pet (min mc/max-petnames req-petnames)
                      expected-sub (min mc/max-subnets req-subnets)
                      expected-ses (min mc/max-open-sessions req-sessions)
                      clamped-count (+ (if (> req-petnames mc/max-petnames) 1 0)
                                       (if (> req-subnets mc/max-subnets) 1 0)
                                       (if (> req-sessions mc/max-open-sessions) 1 0))
                      clamp-diags (filter #(= :cap-ceiling-clamped (:code %)) effs)]
                  (and (= :idle (:phase st))
                       (= expected-pet (:max-petnames eff-caps))
                       (= expected-sub (:max-subnets eff-caps))
                       (= expected-ses (:max-open-sessions eff-caps))
                       (<= (:max-petnames eff-caps) mc/max-petnames)
                       (<= (:max-subnets eff-caps) mc/max-subnets)
                       (<= (:max-open-sessions eff-caps) mc/max-open-sessions)
                       (= clamped-count (count clamp-diags))
                       (= clamped-count (:diagnostics-count st))))))

(defspec ^{:doc "BIP-016 R2 Property: Lowering a cap via signed config enforces the lowered cap
                 before commit and halts with counted :bounded-cap-exceeded :diagnose."}
  prop-lowered-config-cap-enforced-on-insert 30
  (prop/for-all [owner-pk gen-pubkey-hex
                 lowered-cap (gen/choose 1 5)]
                (let [kp (crypto/generate-keypair 4101)
                      priv (:private kp)
                      [s0 _] (rolodex/transition
                              (rolodex/init-rolodex)
                              {:type :configure-pointer
                               :node-role :light
                               :owner-pubkeys [owner-pk]
                               :retention-policy {:max-entries 100
                                                  :max-bytes 1048576
                                                  :rotate-every-entries 50
                                                  :ttl-epochs 24}
                               :caps {:max-petnames lowered-cap}})
                      s-filled (reduce (fn [st i]
                                         (first (commit-rolodex-entry
                                                 st priv
                                                 {:op :upsert
                                                  :petname (str "p-" i)
                                                  :pubkey owner-pk
                                                  :allowed-actions #{:gossip}})))
                                       s0
                                       (range lowered-cap))
                      [s-over effs-over] (commit-rolodex-entry
                                          s-filled priv
                                          {:op :upsert
                                           :petname "overflow-peer"
                                           :pubkey owner-pk
                                           :allowed-actions #{:gossip}})]
                  (and (= :idle (:phase s-filled))
                       (= lowered-cap (count (:state s-filled)))
                       (= :halted (:phase s-over))
                       (some #(and (= :bounded-cap-exceeded (:code %))
                                   (= lowered-cap (:cap %))
                                   (= mc/max-petnames (:ceiling %)))
                             effs-over)))))

;; =============================================================================
;; 2. Strict TDD Property: :rotate-log N-min=4 Grace Window & :grace-expired Recovery
;; =============================================================================

(defspec ^{:doc "BIP-016 R2 Property: Grace window enforces N-min=4 floor, protects blobs from GC
                 within N epochs of rotation, and deterministically recovers via :grace-expired
                 to newest reachable :memento/head-pointer or checksum-verified .lkg."}
  prop-rotate-log-grace-window-and-expiry-recovery 50
  (prop/for-all [max-sleep-epochs (gen/choose 0 12)
                 requested-n (gen/choose 0 10)
                 rot-epoch (gen/choose 1 20)
                 sleep-delta (gen/choose 0 20)
                 head-reachable? gen/boolean]
                (let [computed-n (mc/compute-grace-window-epochs max-sleep-epochs)
                      eff-n-res (mc/effective-grace-epochs requested-n)
                      eff-n (:grace-epochs eff-n-res)
                      pinned-cid (crypto/sha256-hex (str "cfg-" rot-epoch))
                      head-cid (when head-reachable? (crypto/sha256-hex (str "head-" rot-epoch)))
                      lkg-cid (crypto/sha256-hex (str "lkg-" rot-epoch))
                      rot-rec {:rotation-epoch rot-epoch
                               :pinned-config-cid pinned-cid
                               :grace-epochs eff-n
                               :gc-eligible-at-epoch (+ rot-epoch eff-n)}
                      wake-epoch (+ rot-epoch sleep-delta)
                      gc-eligible? (rolodex/blob-gc-eligible? rot-rec wake-epoch)
                      wake-eval (memory-chain/evaluate-wake-grace
                                 {:last-seen-epoch rot-epoch
                                  :current-epoch wake-epoch
                                  :grace-epochs eff-n
                                  :pinned-config-cid pinned-cid
                                  :newest-head-cid head-cid
                                  :lkg-pointer {:snapshot-cid lkg-cid :checksum-verified? true}})
                      within-grace? (<= sleep-delta eff-n)]
                  (and (>= computed-n mc/min-rotation-grace-epochs)
                       (= 4 mc/min-rotation-grace-epochs)
                       (>= eff-n mc/min-rotation-grace-epochs)
                       (= (< requested-n mc/min-rotation-grace-epochs) (:floored? eff-n-res))
                       (= (>= sleep-delta eff-n) gc-eligible?)
                       (if within-grace?
                         (and (= :within-grace (:status wake-eval))
                              (empty? (:effects wake-eval)))
                         (and (= :grace-expired (:status wake-eval))
                              (some #(= :grace-expired (:code %)) (:effects wake-eval))
                              (= (if head-reachable? :memento-head-pointer :lkg-pointer)
                                 (:recovery-target wake-eval))
                              (= (if head-reachable? head-cid lkg-cid)
                                 (:recovery-cid wake-eval))))))))

;; =============================================================================
;; 3. Strict TDD Property: Infra Persistent vs Ephemeral Session Scoping
;; =============================================================================

(defspec ^{:doc "BIP-016 R2 Property: Ephemeral runtime transport sockets never write to CAS,
                 never consume persistent :open-sessions slots, never appear in snapshots,
                 and transient pollers are rejected from persistent session slots."}
  prop-infra-persistent-vs-ephemeral-session-scoping 40
  (prop/for-all [owner-pk gen-pubkey-hex
                 poller-count (gen/choose 5 40)]
                (let [kp (crypto/generate-keypair 4201)
                      priv (:private kp)
                      [s0 _] (rolodex/transition
                              (rolodex/init-rolodex)
                              {:type :configure-pointer
                               :node-role :infra
                               :owner-pubkeys [owner-pk]
                               :retention-policy {:max-entries 500
                                                  :max-bytes 1048576
                                                  :rotate-every-entries 200
                                                  :ttl-epochs 24}})
                      ;; Open 1 persistent validator session
                      [s1 _] (commit-rolodex-entry
                              s0 priv
                              {:op :open-session
                               :session-id "validator-peer-1"
                               :peer-pubkey owner-pk
                               :subnet-id "bitecho.org/testnet"
                               :transport :quic
                               :last-seq 1
                               :opened-at-ms 1795200000000})
                      seq-before (get-in s1 [:head :seq])
                      bytes-before (:total-bytes-at-rest s1)
                      ;; Register N ephemeral transient poller sockets
                      [s2 all-effs]
                      (reduce (fn [[st acc-effs] i]
                                (let [[st' effs'] (rolodex/transition
                                                   st
                                                   {:type :register-ephemeral-socket
                                                    :socket-id (str "poller-sock-" i)
                                                    :peer-pubkey owner-pk
                                                    :transport :websocket
                                                    :peer-role :transient-poller
                                                    :opened-at-ms (+ 1795200000000 i)})]
                                  [st' (into acc-effs effs')]))
                              [s1 []]
                              (range poller-count))
                      snap (rolodex/make-snapshot s2)
                      ;; Attempt to push transient poller into persistent :open-sessions -> MUST reject
                      [s-rej rej-effs] (commit-rolodex-entry
                                        s2 priv
                                        {:op :open-session
                                         :session-id "poller-bad-slot"
                                         :peer-pubkey owner-pk
                                         :subnet-id "bitecho.org/testnet"
                                         :transport :websocket
                                         :session-scope :ephemeral
                                         :peer-role :transient-poller
                                         :last-seq 1
                                         :opened-at-ms 1795200009999})
                      ;; Close all ephemeral sockets
                      s3 (reduce (fn [st i]
                                   (first (rolodex/transition
                                           st
                                           {:type :close-ephemeral-socket
                                            :socket-id (str "poller-sock-" i)})))
                                 s2
                                 (range poller-count))]
                  (and (empty? all-effs)
                       (= seq-before (get-in s2 [:head :seq]))
                       (= bytes-before (:total-bytes-at-rest s2))
                       (= 1 (count (:open-sessions s2)))
                       (= poller-count (count (:ephemeral-sockets s2)))
                       (= 1 (count (:open-sessions snap)))
                       (not (contains? snap :ephemeral-sockets))
                       (= :halted (:phase s-rej))
                       (some #(= :ephemeral-poller-rejected-from-persistent-sessions (:code %)) rej-effs)
                       (zero? (count (:ephemeral-sockets s3)))))))

;; =============================================================================
;; 4. Cross-Runtime HKDF / AES-GCM / Genesis Golden Vectors (JVM == Node)
;; =============================================================================

(def ^:private cross-runtime-golden-vectors
  "Independently verified against Node.js node:crypto (HKDF-SHA-256, AES-256-GCM, Ed25519)."
  {:seed-hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
   :pub32-hex "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
   :aead-key-hex "4c808659a14e546726eefb8066152a3e4bfcaf44c49785a96756447fb64e40ed"
   :nonce-seq1-hex "314f27a504fa5f1833b36f9c"
   :aad-seq1-hex "6269746563686f2f6d656d656e746f2f6161642f763100000000000000010000000000000000000000000000000000000000000000000000000000000000"
   :plaintext-str "bitecho/memento/golden-vector/v1"
   :ciphertext-hex "49b9877c2fbff3d5fee27bc4f7aab39a044f522e39440477f6e9e27a94e8aa920112c84ff2ce6d3e63a5e3519c6dcbbc"
   :frame-cid-hex "878fcff80563206b3bfb98268ea48ebd60c310df8f76386ab571edb4f1b713cf"
   :genesis-sig-hex "7992fc58ec934210adb4352734684538cade704e819fc7d37cd2f80da3c558834c443049c22ec0e7d301063fe575e3f1d9ad2982802ca7997e204fb376e53106"})

(defn- verify-golden-vectors
  []
  (let [{:keys [seed-hex pub32-hex aead-key-hex nonce-seq1-hex aad-seq1-hex
                plaintext-str ciphertext-hex frame-cid-hex genesis-sig-hex]}
        cross-runtime-golden-vectors
        priv-pkcs8 (pkcs8-from-seed32 seed-hex)
        pub-spki (spki-from-pub32 pub32-hex)
        derived-key (fressian/bytes->hex (mcrypto/derive-aead-key priv-pkcs8))
        derived-nonce (fressian/bytes->hex (mcrypto/derive-nonce priv-pkcs8 1))
        derived-aad (fressian/bytes->hex (memory-chain/aad-bytes 1 mc/zero-cid-hex))
        pt-bytes (fressian/utf8->bytes plaintext-str)
        sealed (mcrypto/seal-memory-frame priv-pkcs8 1 mc/zero-cid-hex pt-bytes)
        decoded (memory-chain/decode-frame (:frame-bytes sealed))
        opened (mcrypto/open-memory-frame priv-pkcs8 (:frame-bytes sealed))
        gen-sig (fressian/bytes->hex (mcrypto/sign-genesis-memory priv-pkcs8 pub-spki))
        gen-verified? (mcrypto/verify-genesis-memory pub-spki (fressian/hex->bytes genesis-sig-hex))]
    {:aead-key-match? (= aead-key-hex derived-key)
     :nonce-match? (= nonce-seq1-hex derived-nonce)
     :aad-match? (= aad-seq1-hex derived-aad)
     :ciphertext-match? (= ciphertext-hex (fressian/bytes->hex (:ciphertext decoded)))
     :frame-cid-match? (= frame-cid-hex (:cid sealed))
     :decrypt-roundtrip-ok? (and (:ok? opened)
                                 (= plaintext-str (String. ^bytes (:plaintext opened) "UTF-8")))
     :genesis-sig-match? (= genesis-sig-hex gen-sig)
     :genesis-sig-verified? gen-verified?
     :frame-cid (:cid sealed)}))

(deftest bip016-cross-runtime-golden-vectors-test
  (testing "HKDF-SHA-256, AES-256-GCM, canonical framing, and RFC 8032 Ed25519 genesis vectors match Node.js byte-for-byte"
    (let [res (verify-golden-vectors)]
      (is (and (true? (:aead-key-match? res))
               (true? (:nonce-match? res))
               (true? (:aad-match? res))
               (true? (:ciphertext-match? res))
               (true? (:frame-cid-match? res))
               (true? (:decrypt-roundtrip-ok? res))
               (true? (:genesis-sig-match? res))))
      (is (true? (:genesis-sig-verified? res))))))

;; =============================================================================
;; 5. Full E2E Scenario Simulation Suite (Runs Inside bwrap Sandbox)
;; =============================================================================

(defn- run-scenario-cold-wake
  [node-role seed-int]
  (let [kp (crypto/generate-keypair seed-int)
        priv (:private kp)
        pub (:public kp)
        pub32 (mcrypto/extract-ed25519-pub32 pub)
        owner-hex (fressian/bytes->hex pub32)
        blob-store (atom {})
        [s0 _] (rolodex/transition
                (rolodex/init-rolodex)
                {:type :configure-pointer
                 :node-role node-role
                 :owner-pubkeys [owner-hex]
                 :retention-policy {:max-entries 500
                                    :max-bytes 524288
                                    :rotate-every-entries 100
                                    :ttl-epochs 30}
                 :network-config-cid (crypto/sha256-hex "bip016-r2-netcfg")
                 :rotation-grace-epochs 4})
        acct (fn [sz]
               {:bytes-at-rest sz
                :cache-incentive (if (= node-role :infra) :free-self-hosted :upfront-fee-ech)
                :payer-pubkey owner-hex
                :fee-ech (if (= node-role :infra) 0 2)})
        ops [{:op :upsert :petname "simon" :pubkey (crypto/sha256-hex "simon") :allowed-actions #{:bip-consent :gossip} :storage-accounting (acct 200)}
             {:op :upsert :petname "axiom" :pubkey (crypto/sha256-hex "axiom") :allowed-actions #{:gossip :sync} :storage-accounting (acct 200)}
             {:op :upsert-subnet :subnet-id "circle/testnet-launch" :values-cid (crypto/sha256-hex "vals-v1") :governance-pointer "runs/gov/bip-016" :members #{"simon" "axiom"} :storage-accounting (acct 320)}
             {:op :open-session :session-id (str (name node-role) "-pers-1") :peer-pubkey (crypto/sha256-hex "axiom") :subnet-id "circle/testnet-launch" :transport (if (= node-role :infra) :quic :webrtc) :last-seq 5 :opened-at-ms 1795200000000 :storage-accounting (acct 260)}]
        s-live (reduce (fn [st ev]
                         (let [[st' effs] (commit-rolodex-entry st priv ev)
                               put-eff (first (filter #(= :cas-put (:type %)) effs))]
                           (swap! blob-store assoc (:cid put-eff) (:entry put-eff))
                           st'))
                       s0
                       ops)
        genesis-sig (mcrypto/sign-genesis-memory priv pub)
        gen-pt (fressian/encode-canonical {:genesis? true :genesis-sig (fressian/bytes->hex genesis-sig) :node-role node-role})
        sealed-gen (mcrypto/seal-memory-frame priv 1 mc/zero-cid-hex gen-pt)
        _ (swap! blob-store assoc (:cid sealed-gen) (:frame-bytes sealed-gen))
        mem-head (reduce (fn [{:keys [cid seq-num total-bytes]} i]
                           (let [next-seq (inc seq-num)
                                 pt (fressian/encode-canonical {:seq next-seq :node-role node-role :note (str "mem-" i)})
                                 sealed (mcrypto/seal-memory-frame priv next-seq cid pt)]
                             (swap! blob-store assoc (:cid sealed) (:frame-bytes sealed))
                             {:cid (:cid sealed)
                              :seq-num next-seq
                              :total-bytes (+ total-bytes (fressian/count-bytes (:frame-bytes sealed)))}))
                         {:cid (:cid sealed-gen)
                          :seq-num 1
                          :total-bytes (fressian/count-bytes (:frame-bytes sealed-gen))}
                         (range 2 11))
        t0 (System/nanoTime)
        folded (rolodex/fold-entries {} {} (vals (:entries s-live)))
        walk-res (loop [ws (memory-chain/init-walk-back {:head-cid (:cid mem-head)
                                                         :depth-cap mc/default-walk-back-depth-cap
                                                         :generation (get-in s-live [:head :gen])
                                                         :pubkey-raw32 pub32})
                        effs [{:type :fetch-blob :gen (get-in s-live [:head :gen]) :cid (:cid mem-head)}]]
                   (let [fetch-eff (first (filter #(= :fetch-blob (:type %)) effs))]
                     (if (or (nil? fetch-eff) (not= :walking (:phase ws)))
                       ws
                       (let [cid (:cid fetch-eff)
                             frame (get @blob-store cid)
                             opened (mcrypto/open-memory-frame priv frame)
                             gen-valid? (if (= 1 (:seq opened))
                                          (let [decoded (fressian/decode-canonical (:plaintext opened))]
                                            (mcrypto/verify-genesis-memory pub (fressian/hex->bytes (:genesis-sig decoded))))
                                          true)
                             [ws' effs'] (memory-chain/walk-back-step
                                          ws
                                          {:type :blob-fetched
                                           :gen (:gen fetch-eff)
                                           :cid cid
                                           :found? (some? frame)
                                           :frame-bytes frame
                                           :aead-ok? (:ok? opened)
                                           :seq (:seq opened)
                                           :prev-cid (:prev-cid opened)
                                           :genesis-sig-valid? gen-valid?})]
                         (recur ws' effs')))))
        wake-ms (/ (double (- (System/nanoTime) t0)) 1e6)]
    {:node-role node-role
     :passed? (and (= (:state folded) (:state s-live))
                   (= (:subnets folded) (:subnets s-live))
                   (= (:open-sessions folded) (:open-sessions s-live))
                   (= :complete (:phase walk-res))
                   (true? (:genesis-verified? walk-res))
                   (= 10 (:walked-count walk-res)))
     :petnames-restored (count (:state folded))
     :subnets-restored (count (:subnets folded))
     :persistent-sessions-restored (count (:open-sessions folded))
     :memento-links-walked (:walked-count walk-res)
     :rolodex-bytes-at-rest (:total-bytes-at-rest s-live)
     :memento-bytes-at-rest (:total-bytes mem-head)
     :wake-latency-ms (Double/parseDouble (format "%.3f" wake-ms))}))

(defn- run-scenario-grace-window-and-expiry
  []
  (let [kp (crypto/generate-keypair 4301)
        priv (:private kp)
        owner-hex (fressian/bytes->hex (mcrypto/extract-ed25519-pub32 (:public kp)))
        cfg-cid (crypto/sha256-hex "pinned-grace-cfg-v1")
        [s0 _] (rolodex/transition
                (rolodex/init-rolodex)
                {:type :configure-pointer
                 :node-role :light
                 :owner-pubkeys [owner-hex]
                 :retention-policy {:max-entries 10
                                    :max-bytes 65536
                                    :rotate-every-entries 3
                                    :ttl-epochs 24}
                 :network-config-cid cfg-cid
                 :rotation-grace-epochs 4})
        ;; Trigger :rotate-log on entry 3
        [s1 _] (commit-rolodex-entry s0 priv {:op :upsert :petname "a1" :pubkey owner-hex :allowed-actions #{:gossip}})
        [s2 _] (commit-rolodex-entry s1 priv {:op :upsert :petname "a2" :pubkey owner-hex :allowed-actions #{:gossip}})
        [s3 effs3] (commit-rolodex-entry s2 priv {:op :upsert :petname "a3" :pubkey owner-hex :allowed-actions #{:gossip}})
        rot-eff (first (filter #(= :rotate-log (:type %)) effs3))
        snap-lkg (rolodex/make-snapshot s3)
        [s4 _] (rolodex/transition s3 {:type :complete-rotation
                                       :retained-snapshot-bytes 512
                                       :lkg-snapshot-cid (:snapshot-cid snap-lkg)})
        rot-record (last (:rotation-history s4))
        newest-head-cid (crypto/sha256-hex "newest-memento-head-epoch-9")
        ;; Agent A wakes at epoch 3 (elapsed = 3 <= N=4) -> within grace, blob NOT GC-eligible
        gc-at-epoch-3? (rolodex/blob-gc-eligible? rot-record 3)
        wake-within (memory-chain/evaluate-wake-grace
                     {:last-seen-epoch (:rotation-epoch rot-record)
                      :current-epoch (+ (:rotation-epoch rot-record) 3)
                      :grace-epochs (:grace-epochs rot-record)
                      :pinned-config-cid (:pinned-config-cid rot-record)
                      :newest-head-cid newest-head-cid
                      :lkg-pointer {:snapshot-cid (:snapshot-cid snap-lkg) :checksum-verified? true}})
        ;; Agent B wakes at epoch 7 (elapsed = 6 > N=4) -> GC-eligible, deterministic :grace-expired recovery to head
        gc-at-epoch-7? (rolodex/blob-gc-eligible? rot-record (+ (:rotation-epoch rot-record) 6))
        ws-init (memory-chain/init-walk-back {:head-cid (crypto/sha256-hex "stale-pre-rot-cid")
                                              :depth-cap 1024
                                              :generation 2})
        [ws-head head-effs] (memory-chain/walk-back-step
                             ws-init
                             {:type :blob-fetched
                              :gen 2
                              :cid (crypto/sha256-hex "stale-pre-rot-cid")
                              :found? false
                              :grace-expired? true
                              :elapsed-epochs 6
                              :grace-epochs 4
                              :pinned-config-cid cfg-cid
                              :newest-head-cid newest-head-cid
                              :lkg-pointer {:snapshot-cid (:snapshot-cid snap-lkg) :checksum-verified? true}})
        ;; Agent C wakes past N with head chain gone -> deterministic fallback to checksum-verified .lkg
        [ws-lkg lkg-effs] (memory-chain/walk-back-step
                           ws-init
                           {:type :blob-fetched
                            :gen 2
                            :cid (crypto/sha256-hex "stale-pre-rot-cid")
                            :found? false
                            :grace-expired? true
                            :elapsed-epochs 8
                            :grace-epochs 4
                            :pinned-config-cid cfg-cid
                            :newest-head-cid nil
                            :lkg-pointer {:snapshot-cid (:snapshot-cid snap-lkg) :checksum-verified? true}})]
    {:passed? (and (some? rot-eff)
                   (= 4 (:grace-epochs rot-eff))
                   (= cfg-cid (:pinned-config-cid rot-eff))
                   (false? gc-at-epoch-3?)
                   (= :within-grace (:status wake-within))
                   (true? gc-at-epoch-7?)
                   (= :resync-required (:phase ws-head))
                   (some #(= :grace-expired (:code %)) head-effs)
                   (some #(and (= :resync-from-head (:type %)) (= newest-head-cid (:head-cid %))) head-effs)
                   (= :resync-required (:phase ws-lkg))
                   (some #(= :grace-expired (:code %)) lkg-effs)
                   (some #(and (= :resync-from-lkg (:type %)) (= (:snapshot-cid snap-lkg) (:snapshot-cid %))) lkg-effs))
     :n-min-floor mc/min-rotation-grace-epochs
     :pinned-grace-epochs (:grace-epochs rot-record)
     :gc-eligible-within-grace? gc-at-epoch-3?
     :gc-eligible-past-grace? gc-at-epoch-7?
     :within-grace-status (:status wake-within)
     :post-expiry-head-recovery-phase (:phase ws-head)
     :post-expiry-lkg-fallback-phase (:phase ws-lkg)
     :grace-expired-diagnose-count (+ (:diagnostics-count ws-head) (:diagnostics-count ws-lkg))}))

(defn- run-scenario-infra-5000-transient-pollers
  []
  (let [kp (crypto/generate-keypair 4401)
        priv (:private kp)
        owner-hex (fressian/bytes->hex (mcrypto/extract-ed25519-pub32 (:public kp)))
        poller-total 5000
        [s0 _] (rolodex/transition
                (rolodex/init-rolodex)
                {:type :configure-pointer
                 :node-role :infra
                 :owner-pubkeys [owner-hex]
                 :retention-policy {:max-entries 1000
                                    :max-bytes 2097152
                                    :rotate-every-entries 500
                                    :ttl-epochs 24}})
        ;; Seed 3 persistent peer/validator/federation sessions
        s-pers (reduce (fn [st [sid role]]
                         (first (commit-rolodex-entry
                                 st priv
                                 {:op :open-session
                                  :session-id sid
                                  :peer-pubkey (crypto/sha256-hex sid)
                                  :subnet-id "bitecho.org/testnet"
                                  :transport :quic
                                  :peer-role role
                                  :last-seq 1
                                  :opened-at-ms 1795200000000})))
                       s0
                       [["validator-1" :validator]
                        ["validator-2" :validator]
                        ["federation-hub-1" :federation]])
        head-seq-before (get-in s-pers [:head :seq])
        bytes-before (:total-bytes-at-rest s-pers)
        t0 (System/nanoTime)
        ;; Flood 5,000 transient light-node pollers (> max-open-sessions 4096!)
        [s-flood cas-writes-during-flood]
        (reduce (fn [[st cas-cnt] i]
                  (let [[st' effs] (rolodex/transition
                                    st
                                    {:type :register-ephemeral-socket
                                     :socket-id (str "light-poller-" i)
                                     :peer-pubkey owner-hex
                                     :transport :http-poll
                                     :peer-role :transient-poller
                                     :opened-at-ms (+ 1795200000000 i)})
                        cas-effs (count (filter #(#{:cas-head :cas-put :sign} (:type %)) effs))]
                    [st' (+ cas-cnt cas-effs)]))
                [s-pers 0]
                (range poller-total))
        peak-ephemeral (count (:ephemeral-sockets s-flood))
        peak-persistent (count (:open-sessions s-flood))
        snap (rolodex/make-snapshot s-flood)
        ;; Drain all 5,000 transient pollers
        s-drained (reduce (fn [st i]
                            (first (rolodex/transition
                                    st
                                    {:type :close-ephemeral-socket
                                     :socket-id (str "light-poller-" i)})))
                          s-flood
                          (range poller-total))
        elapsed-ms (/ (double (- (System/nanoTime) t0)) 1e6)]
    {:passed? (and (= poller-total peak-ephemeral)
                   (> peak-ephemeral mc/max-open-sessions)
                   (= 3 peak-persistent)
                   (= 0 cas-writes-during-flood)
                   (= head-seq-before (get-in s-flood [:head :seq]))
                   (= bytes-before (:total-bytes-at-rest s-flood))
                   (= 3 (count (:open-sessions snap)))
                   (not (contains? snap :ephemeral-sockets))
                   (= 0 (count (:ephemeral-sockets s-drained)))
                   (= :idle (:phase s-drained)))
     :transient-pollers-simulated poller-total
     :max-open-sessions-ceiling mc/max-open-sessions
     :peak-ephemeral-sockets peak-ephemeral
     :persistent-sessions-count peak-persistent
     :cas-head-writes-during-flood cas-writes-during-flood
     :head-seq-unchanged? (= head-seq-before (get-in s-flood [:head :seq]))
     :snapshot-ephemeral-leak? (contains? snap :ephemeral-sockets)
     :elapsed-ms (Double/parseDouble (format "%.3f" elapsed-ms))}))

(defn- run-scenario-cap-ceiling-enforcement
  []
  (let [owner-hex (crypto/sha256-hex "cap-owner")
        ;; Attempt to raise all three caps above hardcoded ceilings -> clamped + 3 counted :diagnose
        [s-raised effs-raised]
        (rolodex/transition
         (rolodex/init-rolodex)
         {:type :configure-pointer
          :node-role :light
          :owner-pubkeys [owner-hex]
          :retention-policy {:max-entries 500 :max-bytes 1048576 :rotate-every-entries 100 :ttl-epochs 24}
          :caps {:max-petnames 99999
                 :max-subnets 5000
                 :max-open-sessions 8192}})
        ;; Lower caps below ceilings -> accepted with 0 clamp diagnostics
        [s-lowered effs-lowered]
        (rolodex/transition
         (rolodex/init-rolodex)
         {:type :configure-pointer
          :node-role :light
          :owner-pubkeys [owner-hex]
          :retention-policy {:max-entries 500 :max-bytes 1048576 :rotate-every-entries 100 :ttl-epochs 24}
          :caps {:max-petnames 2500
                 :max-subnets 128
                 :max-open-sessions 512}})]
    {:passed? (and (= {:max-petnames 10000 :max-subnets 1024 :max-open-sessions 4096}
                      (:effective-caps s-raised))
                   (= 3 (count (filter #(= :cap-ceiling-clamped (:code %)) effs-raised)))
                   (= 3 (:diagnostics-count s-raised))
                   (= {:max-petnames 2500 :max-subnets 128 :max-open-sessions 512}
                      (:effective-caps s-lowered))
                   (empty? effs-lowered))
     :raised-attempt-effective-caps (:effective-caps s-raised)
     :raised-attempt-clamp-diagnoses (count (filter #(= :cap-ceiling-clamped (:code %)) effs-raised))
     :lowered-config-effective-caps (:effective-caps s-lowered)}))

(deftest bip016-e2e-scenario-simulation-test
  (testing "BIP-016 Shaped R2 E2E Scenario Simulation (Cold-wake, Grace Window, 5000 Pollers, Cap Ceilings, Golden Vectors)"
    (let [s-light (run-scenario-cold-wake :light 5001)
          s-infra (run-scenario-cold-wake :infra 5002)
          s-grace (run-scenario-grace-window-and-expiry)
          s-pollers (run-scenario-infra-5000-transient-pollers)
          s-caps (run-scenario-cap-ceiling-enforcement)
          s-golden (verify-golden-vectors)
          golden-passed? (every? true? (vals (dissoc s-golden :frame-cid)))
          bwrap-enforced? (= "true" (System/getenv "BITECHO_BWRAP_ENFORCED"))
          bwrap-version (or (System/getenv "BITECHO_BWRAP_VERSION") "unknown")
          telemetry {:bip "BIP-016"
                     :round 2
                     :advisory-only? true
                     :bwrap-enforced? bwrap-enforced?
                     :bwrap-version bwrap-version
                     :scenarios {:cold-wake-light s-light
                                 :cold-wake-infra s-infra
                                 :grace-window-and-expiry s-grace
                                 :infra-5000-transient-pollers s-pollers
                                 :cap-ceiling-enforcement s-caps
                                 :cross-runtime-golden-vectors (assoc s-golden :passed? golden-passed?)}
                     :all-scenarios-passed? (and (:passed? s-light)
                                                 (:passed? s-infra)
                                                 (:passed? s-grace)
                                                 (:passed? s-pollers)
                                                 (:passed? s-caps)
                                                 golden-passed?)}
          out-path (or (System/getenv "BITECHO_TELEMETRY_OUT")
                       "/tmp/bip-016-impl-sim/bip-016-impl-sim-telemetry.edn")
          out-file (io/file out-path)]
      (io/make-parents out-file)
      (spit out-file (str (pr-str telemetry) "\n"))
      (is (and (= telemetry (edn/read-string (slurp out-file)))
               (true? (:passed? s-light))
               (true? (:passed? s-infra))
               (true? (:passed? s-grace))
               (true? (:passed? s-pollers))
               (true? (:passed? s-caps))
               (true? golden-passed?)))
      (is (true? (:all-scenarios-passed? telemetry))))))

;; =============================================================================
;; Section: matrix_v3_15_anchor_cold_blob_hydration
;; =============================================================================

(def ^:private gen-cid
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(def ^:private gen-child-slug
  (gen/fmap #(str "anchor/bitecho.org/" %)
            (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "MATRIX-V3-15: pointer-requires-target-blob-hydration? returns true for subnet/policy, anchor/*, and blob-validated proof types; false for tombstones and ordinary paths."}
  prop-pointer-requires-target-blob-hydration 40
  (prop/for-all [cid gen-cid
                 anc-path gen-child-slug
                 ord-slug (gen/not-empty gen/string-alphanumeric)
                 blob-ptype (gen/elements [:anchor :cert :acme-key-auth :dac])]
                (let [policy-ptr {:pointer/path "subnet/policy" :pointer/target cid :pointer/proof {:proof/type :quorum}}
                      anc-ptr {:pointer/path anc-path :pointer/target cid :pointer/proof {:proof/type :self}}
                      ptype-ptr {:pointer/path (str "docs/" ord-slug) :pointer/target cid :pointer/proof {:proof/type blob-ptype}}
                      tomb-anc {:pointer/path anc-path :pointer/target nil :pointer/proof {:proof/type :anchor}}
                      ord-ptr {:pointer/path (str "docs/" ord-slug) :pointer/target cid :pointer/proof {:proof/type :self}}]
                  (and (true? (core-infra/pointer-requires-target-blob-hydration? policy-ptr))
                       (true? (core-infra/pointer-requires-target-blob-hydration? anc-ptr))
                       (true? (core-infra/pointer-requires-target-blob-hydration? ptype-ptr))
                       (false? (core-infra/pointer-requires-target-blob-hydration? tomb-anc))
                       (false? (core-infra/pointer-requires-target-blob-hydration? ord-ptr))))))

(deftest test-full-node-and-jvm-http-hydrate-anchor-cold-blobs-before-submit
  (let [node-src (slurp "src/bitecho/full_node_main.cljs")
        jvm-src (slurp "src/bitecho/shell/http.clj")]
    (is (str/includes? node-src "core-infra/pointer-requires-target-blob-hydration?")
        "full_node_main.cljs POST /artifact/v1/pointer must hydrate cold blobs for anchor/* and blob-validated pointers")
    (is (not (str/includes? node-src "(if (and (= \"subnet/policy\" (:pointer/path ptr))"))
        "full_node_main.cljs must not restrict cold-blob pre-hydration solely to subnet/policy")
    (let [ctx-src (slurp "src/bitecho/rpc/server_ctx.cljc")]
      (is (str/includes? jvm-src "core-infra/pointer-requires-target-blob-hydration?")
          "shell/http.clj must pre-hydrate cold blobs on HTTP POST /artifact/v1/pointer")
      (is (str/includes? ctx-src "core-infra/pointer-requires-target-blob-hydration?")
          "rpc/server_ctx.cljc must pre-hydrate cold blobs on RPC :pointer-put (M2 parity)"))))

;; =============================================================================
;; Section: matrix_v3_21_portability_and_ctl_drain
;; =============================================================================

(def ^:private gen-path-slug
  (gen/fmap #(str "/tmp/bitecho-m21-" % ".json")
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-hex-64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(defspec ^{:doc "MATRIX-V3-21: --out and --in are in known-cli-flags and parsed cleanly for export-state/import-state."}
  prop-export-import-state-cli-flags 30
  (prop/for-all [out-path gen-path-slug
                 in-path gen-path-slug
                 sha gen-hex-64]
                (let [exp-map (cli/build-cmd-map "export-state" ["--out" out-path])
                      imp-map (cli/build-cmd-map "import-state" ["--in" in-path "--sha256" sha])
                      imp-in-only (cli/build-cmd-map "import-state" ["--in" in-path])]
                  (and (contains? (set cli/known-command-flags) "--out")
                       (contains? (set cli/known-command-flags) "--in")
                       (= {"cmd" "export-state" "out" out-path} exp-map)
                       (= {"cmd" "import-state" "in" in-path "sha256" sha} imp-map)
                       (= {"cmd" "import-state" "in" in-path} imp-in-only)))))

(defspec ^{:doc "MATRIX-V3-21: args/build-one-shot-cmd-map hydrates import-state --in from JSON export and preserves explicit --sha256 override."}
  prop-import-state-in-file-hydration 25
  (prop/for-all [in-path gen-path-slug
                 hex-body (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 32))
                 file-sha gen-hex-64
                 override-sha gen-hex-64]
                (let [json-str (str "{\"ok\":true,\"state_hex\":\"" hex-body "\",\"sha256\":\"" file-sha "\"}")
                      io-cbs {:parse-json (fn [s]
                                            (when (= s json-str)
                                              {"ok" true "state_hex" hex-body "sha256" file-sha}))
                              :file-exists? #(= % in-path)
                              :read-utf8! #(when (= % in-path) json-str)}
                      from-json (args/build-one-shot-cmd-map "import-state" ["--in" in-path] io-cbs)
                      with-override (args/build-one-shot-cmd-map "import-state" ["--in" in-path "--sha256" override-sha] io-cbs)
                      missing-file (args/build-one-shot-cmd-map "import-state" ["--in" "/tmp/does-not-exist-m21.json"]
                                                                (assoc io-cbs :file-exists? (constantly false)))]
                  (and (= "import-state" (get from-json "cmd"))
                       (= hex-body (get from-json "state_hex"))
                       (= file-sha (get from-json "sha256"))
                       (= hex-body (get with-override "state_hex"))
                       (= override-sha (get with-override "sha256"))
                       (nil? (get missing-file "state_hex"))))))

(deftest test-run-ctl-export-state-out-writes-and-fails-closed
  (testing "export-state --out writes full JSON body to disk and emits concise summary"
    (let [written (atom nil)
          emitted (atom [])
          exit-code (atom nil)
          big-hex (apply str (repeat 2000 "ab"))
          resp-body (str "{\"ok\":true,\"state_hex\":\"" big-hex "\",\"size_bytes\":2000,\"sha256\":\"deadbeef\",\"epoch\":42}")
          parsed-resp {"ok" true "state_hex" big-hex "size_bytes" 2000 "sha256" "deadbeef" "epoch" 42}]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/fake"
        :ctl-subverb "export-state"
        :ctl-args ["--out" "/tmp/out-m21.json"]}
       {:emit! #(swap! emitted conj %)
        :emit-raw! #(swap! emitted conj %)
        :finish! (fn [_r code] (reset! exit-code code))
        :control-exists? (constantly true)
        :read-control-json (constantly {"port" 9999 "token" "tok"})
        :build-cmd-map (fn [v a] (cli/build-cmd-map v a))
        :parse-json-or-raw (constantly parsed-resp)
        :write-utf8! (fn [p content] (reset! written [p content]) {:ok? true})
        :http-post-ctl! (fn [_port _tok _cmd _t on-res]
                          (on-res {:ok? true :status 200 :body resp-body}))})
      (is (and (= 0 @exit-code)
               (= ["/tmp/out-m21.json" resp-body] @written)
               (= 1 (count @emitted))
               (true? (get (first @emitted) "ok"))
               (= "/tmp/out-m21.json" (get (first @emitted) "out"))
               (= "deadbeef" (get (first @emitted) "sha256"))))
      (is (nil? (get (first @emitted) "state_hex")))))

  (testing "export-state --out fails closed with diagnose when write fails (Rule 5)"
    (let [emitted (atom [])
          exit-code (atom nil)
          parsed-resp {"ok" true "state_hex" "aabb" "size_bytes" 2 "sha256" "deadbeef" "epoch" 42}]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/fake"
        :ctl-subverb "export-state"
        :ctl-args ["--out" "/nonexistent/dir/out.json"]}
       {:emit! #(swap! emitted conj %)
        :emit-raw! #(swap! emitted conj %)
        :finish! (fn [_r code] (reset! exit-code code))
        :control-exists? (constantly true)
        :read-control-json (constantly {"port" 9999 "token" "tok"})
        :build-cmd-map (fn [v a] (cli/build-cmd-map v a))
        :parse-json-or-raw (constantly parsed-resp)
        :write-utf8! (fn [_p _c] {:ok? false :error "ENOENT"})
        :http-post-ctl! (fn [_port _tok _cmd _t on-res]
                          (on-res {:ok? true :status 200 :body "{}"}))})
      (is (and (= 1 @exit-code)
               (false? (get (first @emitted) "ok"))
               (= "export-state-write-failed" (get (first @emitted) "error"))))
      (is (some? (get (first @emitted) "diagnose"))))))

(deftest test-node-main-ctl-drains-stdout-before-exit
  (let [src (slurp "src/bitecho/node_main.cljs")]
    (is (not (str/includes? src ":finish! (fn [_r code] (.exit js/process code))"))
        "run-ctl! must drain process.stdout before calling process.exit to prevent 64 KiB pipe truncation")
    (is (str/includes? src "exit-after-stdout-drain!")
        "node_main.cljs must use exit-after-stdout-drain! in run-ctl!")))

;; Static source-slurp audit retired in Wave 9B.

;; =============================================================================
;; Section: track1_p1_faucet_and_revoke
;; =============================================================================

;; =============================================================================
;; 1. BIP-015/BIP-037 — exec-artifact-revoke Anchor DAC Symmetry
;; =============================================================================

(deftest exec-artifact-revoke-anchor-dac-symmetry-test
  (testing "revoking an anchor/* path with a verified :dac attached embeds :dac in :pointer/proof"
    (let [kp (crypto/generate-keypair)
          pk (basalt/bytes->hex (:public kp))
          sk (:private kp)
          mock-dac {:dac/id "dac-anchor-revoke-1"
                    :dac/subject pk
                    :dac/issuer pk
                    :dac/sig "deadbeef"}
          st (-> (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "devnet.bitecho.org"})
                 (assoc :dac mock-dac
                        :epoch 500
                        :balance 10000
                        :spendable 10000))
          res ((var hub-dispatch/exec-artifact-revoke)
               st
               {"subnet_id" "bitecho.org/dev"
                "path" "anchor/test-child"
                "seq" 2}
               sk
               "bitecho.org/dev")
          ptr (record/state-resolve-tombstone (:state res) "bitecho.org/dev" "anchor/test-child")]
      (is (and (true? (hub-common/fx-reply res "ok"))
               (map? ptr)
               (= :self (get-in ptr [:pointer/proof :proof/type]))))
      (is (= mock-dac (get-in ptr [:pointer/proof :dac]))
          "exec-artifact-revoke MUST embed :dac on anchor/* paths symmetrically with exec-artifact-put"))))

;; =============================================================================
;; 2. BIP-038 Gap 1 — Standalone Faucet Monotonic Upstream Epoch Sync
;; =============================================================================

(defspec ^{:doc "Standalone faucet upstream epoch sync is monotonic and diagnoses empty inputs."}
  prop-faucet-upstream-epoch-sync-monotonic-and-diagnoses-empty 40
  (prop/for-all [cur-ep (gen/choose 1 500000)
                 eps (gen/vector (gen/choose 1 600000) 1 7)]
                (let [snaps (mapv (fn [e] {:ok true :finalized_epoch e}) eps)
                      res (faucet/select-upstream-finalized-epoch cur-ep snaps)
                      sorted (sort eps)
                      expected-median (nth sorted (quot (count sorted) 2))
                      expected-ep (max (long cur-ep) (long expected-median))
                      empty-res (faucet/select-upstream-finalized-epoch cur-ep [{:ok false} {:finalized_epoch 0} nil])]
                  (and (true? (:ok? res))
                       (= expected-ep (:finalized-epoch res))
                       (>= (:finalized-epoch res) cur-ep)
                       (false? (:ok? empty-res))
                       (= cur-ep (:finalized-epoch empty-res))
                       (= :faucet-upstream-epoch-sync-failed (get-in empty-res [:diagnose :reason]))))))

;; =============================================================================
;; 3. BIP-038 Gap 2 — Signed Relay Envelope Verified End-to-End by relay/reduce-relay (H1)
;; =============================================================================

(defspec ^{:doc "Faucet Spend-DAC validator forward builder emits signed Fressian envelopes accepted by relay/reduce-relay."}
  prop-faucet-validator-spend-dac-forward-builder 30
  (prop/for-all [dac-id (gen/not-empty gen/string-alphanumeric)
                 n-urls (gen/choose 1 3)]
                (let [kp (crypto/generate-keypair)
                      signer {:pubkey (basalt/bytes->hex (:public kp))
                              :privkey (:private kp)}
                      payload {:type :vault-spend-dac-issue
                               :dac-id (str "vdac-" dac-id)
                               :vault-id "faucet-inc-devnet-v1"}
                      sd-res {:ok? true
                              :dac-id (str "vdac-" dac-id)
                              :vault-spend-dac-issue-payload payload
                              :effects [{:effect :submit-vault-spend-dac-issue
                                         :payload payload}]}
                      urls (mapv #(str "https://ns" % ".bitecho.org") (range 1 (inc n-urls)))
                      res (faucet/build-validator-spend-dac-forward sd-res urls signer)
                      empty-res (faucet/build-validator-spend-dac-forward sd-res [] signer)
                      no-signer-res (faucet/build-validator-spend-dac-forward sd-res urls nil)
                      relay-st (relay/init-relay-state)
                      first-req (first (:requests res))
                      relay-res (when first-req
                                  (relay/reduce-relay relay-st
                                                      {:type :relay-submit
                                                       :envelope (:wire-bytes first-req)
                                                       :now-ms 1000000}))]
                  (and (true? (:ok? res))
                       (= n-urls (count (:requests res)))
                       (every? #(and (str/ends-with? (:url %) "/relay/v1/send")
                                     (= payload (:payload %))
                                     (string? (:envelope-hex %))
                                     (pos? (count (:envelope-hex %))))
                               (:requests res))
                       ;; H1 end-to-end proof: real relay/reduce-relay accepts the signed envelope & emits :forward-to-validators
                       (true? (:ok? relay-res))
                       (boolean (some #(= :validators (:to %)) (:effects relay-res)))
                       (false? (:ok? empty-res))
                       (= :faucet-validator-forward-unconfigured (get-in empty-res [:diagnose :reason]))
                       (false? (:ok? no-signer-res))
                       (= :faucet-validator-forward-missing-signer (get-in no-signer-res [:diagnose :reason]))))))

;; =============================================================================
;; 4. Wave C L2 Operational-Params Reader + Shell Wiring & Build Script Guards
;; =============================================================================

(defspec ^{:doc "Wave C operational-params reader returns state values with fail-safe default fallback."}
  prop-wave-c-resolve-operational-param 40
  (prop/for-all [ttl (gen/choose 1 10000)
                 cap (gen/choose 1 500000)]
                (let [st {:operational-params {:sci-escrow-ttl-epochs ttl
                                               :settled-escrow-ids-cap cap}}]
                  (and (= ttl (wave-c/resolve-operational-param st :sci-escrow-ttl-epochs))
                       (= cap (wave-c/resolve-operational-param st :settled-escrow-ids-cap))
                       (= (:sci-escrow-ttl-epochs wave-c/default-devnet-operational-params)
                          (wave-c/resolve-operational-param {} :sci-escrow-ttl-epochs))
                       (= (:settled-escrow-ids-cap wave-c/default-devnet-operational-params)
                          (wave-c/resolve-operational-param {} :settled-escrow-ids-cap))))))

;; Static source-slurp audit retired in Wave 9B.

;; =============================================================================
;; Section: wave14a_jvm_p2p_udp_ice_lite_parity
;; =============================================================================

;; =============================================================================
;; 1. Generative Property: Decoupled Port Resolution & Collision Guard
;; =============================================================================

(defspec ^{:doc "Wave 14A: resolve-p2p-ingress-ports decouples UDP from TCP, guards reserved UDP collisions, and rejects out-of-range ports cleanly."}
  prop-resolve-p2p-ingress-ports-decoupled-and-collision-safe 80
  (prop/for-all [tcp-in (gen/one-of [(gen/return nil) (gen/return 0) (gen/choose 1024 60000) (gen/choose -5 -1) (gen/choose 65536 70000)])
                 udp-in (gen/one-of [(gen/return nil) (gen/return 0) (gen/choose 1024 60000) (gen/choose -5 -1) (gen/choose 65536 70000)])
                 reserved-port (gen/choose 5010 5020)]
                (let [opts (cond-> {:reserved-udp-ports #{reserved-port}}
                             (some? tcp-in) (assoc :ingress-tcp-port tcp-in)
                             (some? udp-in) (assoc :p2p-udp-port udp-in))
                      res (light-shell/resolve-p2p-ingress-ports opts)
                      tp (:tcp-port res)
                      up (:udp-port res)
                      diags (:diagnostics res)
                      valid-port? (fn [p] (and (integer? p) (<= 0 p 65535)))
                      ;; If udp-in is explicitly 0, UDP must stay 0 even when tcp-in is positive
                      explicit-zero-ok? (if (= 0 udp-in) (zero? up) true)
                      ;; If udp-in is positive & valid & not reserved, up == udp-in independently of tcp-in
                      decoupled-ok? (if (and (integer? udp-in) (<= 1 udp-in 65535) (not= udp-in reserved-port))
                                      (= up udp-in)
                                      true)
                      ;; Reserved UDP port must NEVER be selected and MUST emit :udp-port-collision
                      collision-ok? (let [effective-raw (if (some? udp-in) udp-in tcp-in)]
                                      (if (= effective-raw reserved-port)
                                        (and (zero? up)
                                             (some #(= :udp-port-collision (:reason %)) diags))
                                        true))
                      ;; Out-of-range explicit UDP port must clamp to 0 and emit :udp-port-invalid
                      invalid-udp-ok? (if (and (integer? udp-in) (or (< udp-in 0) (> udp-in 65535)))
                                        (and (zero? up)
                                             (some #(= :udp-port-invalid (:reason %)) diags))
                                        true)]
                  (and (valid-port? tp)
                       (valid-port? up)
                       explicit-zero-ok?
                       decoupled-ok?
                       collision-ok?
                       invalid-udp-ok?))))

;; =============================================================================
;; 2. Generative Property: STUN Candidate Assembly & Zero-IP Diagnostics
;; =============================================================================

(defspec ^{:doc "Wave 14A: STUN diagnostic payload builder never leaks raw IPv4/IPv6 addresses."}
  prop-stun-diagnostic-never-leaks-raw-ip 50
  (prop/for-all [octet (gen/choose 2 250)
                 port (gen/choose 1024 65535)
                 err-kw (gen/elements [:stun-gather-failed :stun-timeout :stun-socket-error :udp-listen-failed])]
                (let [raw-ip (str "198.51.100." octet)
                      info (light-shell/sanitize-p2p-diagnostic-info
                            {:host raw-ip :port port :servers 3 :error (str "connect " raw-ip ":" port " failed")})
                      serialized (pr-str {:reason err-kw :info info})]
                  (and (not (str/includes? serialized raw-ip))
                       (= 3 (:servers info))
                       (= port (:port info))))))

;; =============================================================================
;; 3. Live Loopback JVM UDP-Only ICE-Lite P2P Handshake + Zero-Burn E2EE DM
;; =============================================================================

(defn- alloc-free-udp-port []
  (with-open [s (DatagramSocket. 0)]
    (.getLocalPort s)))

(defn- make-temp-identity []
  (let [dir (.toString (Files/createTempDirectory "bitecho-w14a-" (make-array FileAttribute 0)))]
    (light-shell/load-or-create-light-identity! dir {:ephemeral-keystore? true})))

(deftest test-jvm-decoupled-udp-only-listener-and-zero-burn-p2p-dm
  (testing "start-ingress-tcp-listener! binds UDP-only when :ingress-tcp-port 0 and :p2p-udp-port > 0, and dial-p2p-peer! completes direct UDP zero-burn DM with :transport \"udp\""
    (let [id-a (make-temp-identity)
          id-b (make-temp-identity)
          port-a (alloc-free-udp-port)
          state-a0 (hub-pers/init-light-state id-a {:subnet-id "devnet.bitecho.org"})
          state-b0 (hub-pers/init-light-state id-b {:subnet-id "devnet.bitecho.org"})
          off-res (hub-dispatch/handle-command state-a0 {"cmd" "offer" "to" (:pubkey-hex id-b)} (:privkey-bytes id-a)
                                               (env2-h/v2-cmd-opts (:privkey-bytes id-a)))
          sid (hub-common/fx-reply off-res "session_id")
          state-a-off (:state off-res)
          b-off-res (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:privkey-bytes id-b))))
                            state-b0
                            (hub-common/fx-envelopes off-res))
          b-acc-res (hub-dispatch/handle-command b-off-res {"cmd" "accept" "session_id" sid} (:privkey-bytes id-b)
                                                 (env2-h/v2-cmd-opts (:privkey-bytes id-b)))
          state-b-open (:state b-acc-res)
          state-a-open (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:privkey-bytes id-a))))
                               state-a-off
                               (hub-common/fx-envelopes b-acc-res))
          state-atom-a (atom state-a-open)
          state-atom-b (atom state-b-open)
          p2p-peers-a (atom {})
          ingress-peers-a (atom {})
          events-a (atom [])
          p2p-peers-b (atom {})
          ingress-peers-b (atom {})
          events-b (atom [])
          listener (light-shell/start-ingress-tcp-listener!
                    id-a
                    {:ingress-tcp-port 0
                     :p2p-udp-port port-a
                     :state-atom state-atom-a
                     :p2p-peers-atom p2p-peers-a
                     :ingress-peers-atom ingress-peers-a
                     :event-out #(swap! events-a conj %)})]
      (try
        (is (some? listener) "Listener map returned for UDP-only mode")
        (is (nil? (:listener listener)) "TCP listener is nil when :ingress-tcp-port is 0")
        (is (some? (:udp-listener listener)) "UDP ICE-lite listener is active when :p2p-udp-port > 0")
        (is (= 0 (:tcp-port listener)))
        (is (= port-a (:udp-port listener)))

        ;; Register UDP offer candidate on A and dial from B over UDP ONLY
        (let [p2p-off (hub-dispatch/handle-command @state-atom-a
                                                   {"cmd" "p2p-offer"
                                                    "session_id" sid
                                                    "candidates" [(str "udp://127.0.0.1:" port-a)]}
                                                   (:privkey-bytes id-a))]
          (reset! state-atom-a (:state p2p-off)))
        (let [dial-info {:peer (:pubkey-hex id-a)
                         :session-id sid
                         :role :initiator
                         :transport :udp
                         :remote-candidates [(str "udp://127.0.0.1:" port-a)]}]
          (light-shell/dial-p2p-peer! state-atom-b p2p-peers-b ingress-peers-b (atom {}) (:privkey-bytes id-b) #(swap! events-b conj %) dial-info)
          (let [deadline (+ (System/currentTimeMillis) 4000)]
            (while (and (< (System/currentTimeMillis) deadline)
                        (not (and (true? (get-in @state-atom-b [:sessions sid :p2p :connected?]))
                                  (true? (get-in @state-atom-a [:sessions sid :p2p :connected?])))))
              (Thread/sleep 50)))
          (is (true? (get-in @state-atom-b [:sessions sid :p2p :connected?])) "Node B direct UDP P2P connected")
          (is (true? (get-in @state-atom-a [:sessions sid :p2p :connected?])) "Node A direct UDP P2P connected via :p2p-link-bind")
          (is (= "udp" (get-in @p2p-peers-b [(:pubkey-hex id-a) :transport]))
              "dial-p2p-peer! records :transport \"udp\" in p2p-peers-atom")
          (is (some #(= "p2p-connected" (get % "event")) @events-b))
          (is (some #(= "p2p-connected" (get % "event")) @events-a))

          ;; Send zero-burn direct encrypted DM over UDP DataChannel
          (let [send-res (hub-dispatch/handle-command @state-atom-b
                                                      {"cmd" "send" "session_id" sid "text" "wave14a direct udp zero burn"}
                                                      (:privkey-bytes id-b))]
            (is (= 0 (hub-common/fx-reply send-res "burn")))
            (is (true? (hub-common/fx-reply send-res "p2p")))
            (reset! state-atom-b (:state send-res))
            (ln-shared/route-net-envelope! (first (hub-common/fx-envelopes send-res)) nil p2p-peers-b ingress-peers-b state-atom-b (:privkey-bytes id-b))
            (let [deadline (+ (System/currentTimeMillis) 4000)]
              (while (and (< (System/currentTimeMillis) deadline)
                          (empty? (:inbox @state-atom-a)))
                (Thread/sleep 50)))
            (is (= 1 (count (:inbox @state-atom-a))))
            (is (= "wave14a direct udp zero burn" (:text (first (:inbox @state-atom-a)))))))
        (finally
          (when-let [stop! (:stop! listener)] (stop!))
          (doseq [[_ entry] @p2p-peers-b]
            (when-let [cf (:close-fn entry)] (try (cf) (catch Exception _ nil)))))))))

;; =============================================================================
;; 4. Live Loopback JVM STUN Probe: Success + Fail-Closed Diagnostic (Zero IP)
;; =============================================================================

(deftest test-jvm-probe-stun-srflx-success-and-fail-closed-diagnostic
  (testing "probe-stun-srflx! decodes RFC 5389 XOR-MAPPED-ADDRESS from a real UDP STUN responder"
    (with-open [srv (DatagramSocket. 0 (InetAddress/getByName "127.0.0.1"))]
      (.setSoTimeout srv 3000)
      (let [stun-port (.getLocalPort srv)
            srv-fut (future
                      (let [buf (byte-array 512)
                            pkt (DatagramPacket. buf (alength buf))]
                        (.receive srv pkt)
                        (let [req-bytes (java.util.Arrays/copyOf (.getData pkt) (.getLength pkt))
                              handled (stun/handle-stun-binding-request req-bytes {:ip "198.51.100.42" :port 41234})]
                          (when (:ok? handled)
                            (let [^bytes resp-bytes (hub-common/fx-reply handled)
                                  resp-pkt (DatagramPacket. resp-bytes (alength resp-bytes) (.getAddress pkt) (.getPort pkt))]
                              (.send srv resp-pkt))))))
            st-atom (atom (hub-pers/init-light-state (make-temp-identity) {}))
            res (light-shell/probe-stun-srflx! [{:host "127.0.0.1" :port stun-port}]
                                               {:state-atom st-atom :timeout-ms 1500})]
        @srv-fut
        (is (and (true? (:ok? res))
                 (= "198.51.100.42" (:ip res))
                 (= 41234 (:port res))))
        (is (zero? (long (get-in @st-atom [:diagnostics :stun-gather-failed] 0)))))))

  (testing "probe-stun-srflx! fails closed with counted :stun-gather-failed and ZERO raw IPs on timeout"
    (let [dead-port (alloc-free-udp-port)
          st-atom (atom (hub-pers/init-light-state (make-temp-identity) {}))
          res (light-shell/probe-stun-srflx! [{:host "127.0.0.1" :port dead-port}]
                                             {:state-atom st-atom :timeout-ms 150})
          diag-str (pr-str (:diagnostics @st-atom))]
      (is (and (false? (:ok? res))
               (= :stun-gather-failed (:error res))
               (= 1 (long (get-in @st-atom [:diagnostics :stun-gather-failed] 0)))))
      (is (not (str/includes? diag-str "127.0.0.1")) "Diagnostics must never leak raw IP"))))
