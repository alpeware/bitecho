(ns bitecho.d26-remediation-scenarios-test
  "Milestone D26 (v0.23.4) Remediation & Scenario Verification Suite (S16-S24)
   incorporating Circle and Axiom Amendments A-D26-1..5, A-CARB-D26-1..6, F-D26-1..13
   under strict TDD (Rules 1-6)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node :as shell]
            [bitecho.sieve.core :as sieve]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- fresh-d26-node
  ([] (fresh-d26-node nil))
  ([bal]
   (let [id (shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
         st (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})]
     {:id id :st (if bal (-> st (assoc-in [:account :balance] bal) (assoc-in [:account :spendable] bal)) st)})))

(defn- open-session-st
  [st sid peer-pub]
  (assoc-in st [:sessions sid]
            {:session-id sid :state "open" :peer peer-pub
             :p2p {:phase :open :connected? true :zero-burn? true :remote-candidates ["127.0.0.1:9001"]}
             :p2p-meta {:remote-candidates ["127.0.0.1:9001"]}}))

;; =============================================================================
;; Scenario S16: Accountz Fallback Removal & Fail-Closed Diagnostics
;; (F-D26-1 / F-D26-5 / A-CARB-D26-1)
;; =============================================================================

(deftest test-scenario-s16-accountz-fallback-removal-and-fail-closed
  (let [bootstrap {:nodes {:node1 {:pubkey "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111"
                                   :ip "127.0.0.1" :port 5010}}}
        no-inband (fn [& _] {:ok? false :error "no-inband-snapshots-returned"})]
    (testing "maybe-sync-account-state! fails closed without calling :8080 when (:accountz-fetcher opts) is nil"
      (let [{:keys [id st]} (fresh-d26-node)
            state-atom (atom st)
            res (shell/maybe-sync-account-state! state-atom bootstrap (or (:pubkey-hex id) (:pubkey id)) (:privkey-bytes id)
                                                 {:inband-snapshot-fetcher no-inband})]
        (is (false? (:ok? res)))
        (is (= "no-inband-snapshots-returned" (or (:error res) (:reason res))))
        (is (pos? (long (get-in @state-atom [:diagnostics :account-sync-inband-failed] 0))))
        (is (pos? (long (get-in @state-atom [:diagnostics :chain-state-sync-failed] 0))))))

    (testing "maybe-sync-account-state! invokes (:accountz-fetcher opts) when explicitly provided"
      (let [{:keys [id st]} (fresh-d26-node)
            state-atom (atom st)
            fetcher-called (atom false)
            mock-fetcher (fn [_ _ _]
                           (reset! fetcher-called true)
                           {:account {:balance 5000 :seq 1 :deps []} :spendable 5000 :finalized-epoch 1})
            res (shell/maybe-sync-account-state! state-atom bootstrap (or (:pubkey-hex id) (:pubkey id)) (:privkey-bytes id)
                                                 {:accountz-fetcher mock-fetcher :inband-snapshot-fetcher no-inband})]
        (is (true? @fetcher-called))
        (is (true? (:ok? res)))
        (is (= 5000 (get-in @state-atom [:account :balance])))))))

;; =============================================================================
;; Scenario S17: Second p2p-answer State & Response Preservation
;; (F-D26-2 / F-D26-4 / F-D26-9 / A-D26-2 / A-CARB-D26-2)
;; =============================================================================

(deftest test-scenario-s17-second-p2p-answer-preserves-open-state
  (testing "exec-p2p-answer preserves phase :open and connected? true when channel is already open"
    (let [{:keys [id st]} (fresh-d26-node)
          sid "test-open-session-sid-001"
          initial-st (open-session-st st sid (basalt/bytes->hex (:public (crypto/generate-keypair))))
          res (hub-dispatch/handle-command initial-st
                                           {"cmd" "p2p-answer" "session_id" sid "transport" "udp" "candidates" ["127.0.0.1:9002"]}
                                           (:privkey-bytes id))
          st' (:state res)
          sess' (get-in st' [:sessions sid])]
      (is (= {"ok" true "phase" "open" "connected" true} (select-keys (:response res) ["ok" "phase" "connected"])))
      (is (= {:phase :open :connected? true :zero-burn? true} (select-keys (:p2p sess') [:phase :connected? :zero-burn?])))
      (is (nil? (:p2p-dial res)))
      (is (pos? (long (get-in st' [:diagnostics :duplicate-p2p-answer-ignored] 0))))))

  (testing "exec-p2p-answer allows force_dial true to re-dial even if already open"
    (let [{:keys [id st]} (fresh-d26-node)
          sid "test-open-session-sid-002"
          initial-st (open-session-st st sid (basalt/bytes->hex (:public (crypto/generate-keypair))))
          answer-cmd {"cmd" "p2p-answer" "session_id" sid "transport" "udp" "candidates" ["127.0.0.1:9002"] "force_dial" true}
          res (hub-dispatch/handle-command initial-st answer-cmd (:privkey-bytes id))]
      (is (some? (:p2p-dial res)) ":p2p-dial must be present when force_dial true is passed"))))

;; =============================================================================
;; Scenario S18: Offer-Hash :network-uri Binding & Rolling Upgrade Tolerance
;; (F-D26-2 / F-D26-3 / A-D26-1 / A-CARB-D26-4)
;; =============================================================================

(deftest test-scenario-s18-offer-hash-network-binding-and-rolling-upgrade
  (testing "compute-offer-hash and sealed/offer-hash bind :network-uri into hash preimage"
    (let [base-offer {:session-id "sid-net-binding-test" :caller "caller-pubkey-hex" :callee "callee-pubkey-hex"
                      :caller-ephemeral-pub "eph-pubkey-hex" :epoch 10 :price 0 :home-node "node1"}
          hs (mapv #(hub-session/compute-offer-hash (assoc base-offer :network-uri %))
                   ["devnet.bitecho.org" "testnet.bitecho.org" "mainnet.bitecho.org"])
          hu (hub-session/compute-offer-hash base-offer)
          dev-offer (assoc base-offer :network-uri "devnet.bitecho.org")
          h5 #(basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str "caller-pubkey-hex-callee-pubkey-hex-eph-pubkey-hex-10-0" %))))]
      (is (= 4 (count (set (conj hs hu)))))
      (is (not= (sealed/offer-hash dev-offer) (sealed/offer-hash (assoc base-offer :network-uri "testnet.bitecho.org"))))
      (is (not= (sealed/offer-hash dev-offer) (sealed/offer-hash base-offer)))
      (is (= 3 (count (set (map h5 ["|net:devnet.bitecho.org" "|net:testnet.bitecho.org" ""])))))))

  (testing "matching-offer-hash? accepts both network-bound and legacy unbound during rolling upgrade across compute-offer-hash and sealed/offer-hash"
    (let [st {:network-uri "devnet.bitecho.org" :subnet-id "devnet.bitecho.org"}
          base-offer {:session-id "sid-rolling-upgrade-test" :caller "caller-pubkey-hex" :callee "callee-pubkey-hex"
                      :caller-ephemeral-pub "eph-pubkey-hex" :epoch 10 :price 0 :home-node "node1"}
          bound-offer (assoc base-offer :network-uri "devnet.bitecho.org")]
      (doseq [h [(hub-session/compute-offer-hash bound-offer) (hub-session/compute-offer-hash base-offer)
                 (sealed/offer-hash bound-offer) (sealed/offer-hash base-offer)]]
        (is (true? (hub-session/matching-offer-hash? bound-offer st h))))))

  (testing "handle-wire-offer rejects foreign :network-uri fail-closed"
    (let [{:keys [id st]} (fresh-d26-node)
          caller-kp (crypto/generate-keypair)
          caller-pub (basalt/bytes->hex (:public caller-kp))
          callee-pub (or (:pubkey-hex id) (:pubkey id))
          eph-pub "302a300506032b656e0321000102030405060708091011121314151617181920212223242526272829303132"
          foreign-offer {:session-id (hub-msg/compute-session-id caller-pub callee-pub eph-pub)
                         :caller caller-pub :callee callee-pub :caller-ephemeral-pub eph-pub
                         :epoch 0 :price 0 :burn 0 :home-node "node1" :network-uri "mainnet.bitecho.org"}
          off-hash (hub-session/compute-offer-hash foreign-offer)
          wire-msg (assoc foreign-offer :offer-hash off-hash
                          :signature (basalt/bytes->hex (crypto/sign (:private caller-kp) (fressian/utf8->bytes off-hash)))
                          :bitecho/type :channel-offer)
          wire-env (env2-h/wrap-v2 {:type :receive-gossip :subnet-id "devnet.bitecho.org"
                                    :message (assoc (sieve/wrap-message (fressian/encode-wire wire-msg) (:private caller-kp) (:public caller-kp) 0)
                                                    :recipient callee-pub :subnet-id "devnet.bitecho.org")}
                                   caller-pub (:private caller-kp))
          res (hub-dispatch/handle-wire-payload st (fressian/encode-wire wire-env) (:privkey-bytes id))]
      (is (empty? (get-in res [:state :pending-offers])))
      (is (pos? (long (get-in res [:state :diagnostics :network-replay-rejected] 0)))))))

;; =============================================================================
;; Scenario S19: BIP-000 Charter & Strict Admission Validation
;; (F-D26-1)
;; =============================================================================

(deftest test-scenario-s19-bip-000-charter-and-strict-admission
  (testing "BIP-000 charter EDN specification loads and passes validation"
    (let [charter-file (io/file "docs/bips/bip-000-charter.edn")]
      (is (.exists charter-file))
      (let [bip (edn/read-string (slurp charter-file))
            inv (:invariant-diff bip)
            rec (:oracle-receipts bip)]
        (is (= "BIP-000" (:bip-id bip)))
        (is (map? (:jurisdiction-map bip)))
        (is (= "2027-06-30" (:human-anchor-sunset bip)))
        (is (seq (:defspec-vars inv)))
        (doseq [k [:sans-io-pure? :diagnose-coverage? :co-committed-spec-and-flags?]] (is (true? (get inv k))))
        (doseq [k [:four-way-golden-oracle :vopr-jepsen-non-vacuity :bwrap-civilization-regression]] (is (true? (get-in rec [k :passed?]))))
        (is (string? (:deterministic-bundle-sha256 rec)))
        (is (not= "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" (:deterministic-bundle-sha256 rec)))
        (is (true? (:ok? (gov/verify-bip-admission-gates bip)))))))

  (testing "exec-bip-submit has zero fabricated passing defaults and admits BIP-000 with explicit spec"
    (let [{:keys [id st]} (fresh-d26-node 10000)
          res-empty (hub-dispatch/handle-command st {"cmd" "bip-submit" "bip_id" "BIP-999" "title" "Unadmitted BIP Without Spec" "burn" 100} (:privkey-bytes id))
          res-charter (hub-dispatch/handle-command st {"cmd" "bip-submit" "bip_id" "BIP-000" "subnet_id" "devnet.bitecho.org"
                                                       "spec_edn" (slurp "docs/bips/bip-000-charter.edn") "burn" 100} (:privkey-bytes id))]
      (is (= {"ok" false "error" "bip-admission-rejected"} (select-keys (:response res-empty) ["ok" "error"])))
      (is (seq (get-in res-empty [:response "missing_gates"])))
      (is (pos? (long (get-in res-empty [:state :diagnostics :bip-admission-rejected] 0))))
      (is (= {"ok" true "bip_id" "BIP-000" "status" "under-review"} (select-keys (:response res-charter) ["ok" "bip_id" "status"])))
      (let [consent-res (hub-dispatch/handle-command (:state res-charter)
                                                     {"cmd" "bip-consent" "bip_id" "BIP-000" "subnet_id" "devnet.bitecho.org"
                                                      "circle" "builders-stewards" "weight" 12 "burn" 100}
                                                     (:privkey-bytes id))
            rep-env (first (:net-envelopes consent-res))
            {peer-id :id peer-st-init :st} (fresh-d26-node)
            peer-st0 (-> peer-st-init
                         (assoc :governance (gov/register-circle-member (gov/init-governance-state) "devnet.bitecho.org" :builders-stewards (:pubkey id) {:verified-commits 12}))
                         (hub-dispatch/handle-wire-payload (fressian/encode-wire (first (:net-envelopes res-charter))) (:privkey-bytes peer-id))
                         :state)
            peer-res (hub-dispatch/handle-wire-payload peer-st0 (fressian/encode-wire rep-env) (:privkey-bytes peer-id))]
        (let [w (get-in rep-env [:body :weight])]
          (is (and (integer? w) (= 12 w))))
        (is (zero? (long (get-in peer-res [:state :diagnostics :governance-replication-rejected] 0))))))))

;; =============================================================================
;; Scenario S20: Release Proof Generator & Deploy Gate R7
;; (F-D26-3 / F-D26-6 / A-CARB-D26-3)
;; =============================================================================

(deftest test-scenario-s20-release-proof-generator-and-deploy-gate
  (testing "config/version is valid semver and config/legacy-unbound-offer-hash-sunset is defined (BIP-046 W1c 5.3)"
    (is (some? (re-matches #"^\d+\.\d+\.\d+$" config/version)))
    (is (= "2026-12-31" config/legacy-unbound-offer-hash-sunset)))

  (testing "scripts/cluster.sh and scripts/infra_cluster.sh contain verify_release_proof_gate"
    (doseq [p ["scripts/cluster.sh" "scripts/infra_cluster.sh"]
            :let [txt (slurp p)]
            s ["verify_release_proof_gate" "RELEASE_PROOF"]]
      (is (str/includes? txt s)))))

;; =============================================================================
;; Scenario S21: Multi-Cluster Network Profiles & Parameterization
;; (F-D26-7)
;; =============================================================================

(deftest test-scenario-s21-multi-cluster-network-profiles
  (testing "ops/networks profile files exist for devnet, testnet, and mainnet"
    (doseq [net ["devnet" "testnet" "mainnet"]
            :let [f (io/file (str "ops/networks/" net ".env"))]]
      (is (.exists f))
      (let [content (slurp f)]
        (doseq [k ["NETWORK_URI=" "GCP_PROJECT=" "BOOTSTRAP_FILE=" "TREASURY_PUBKEY="]]
          (is (str/includes? content k))))))

  (testing "scripts/cluster.sh and scripts/infra_cluster.sh parse --network and --project"
    (doseq [p ["scripts/cluster.sh" "scripts/infra_cluster.sh"]
            :let [txt (slurp p)]
            flag ["--network" "--project"]]
      (is (str/includes? txt flag)))))

;; =============================================================================
;; Scenario S22: Daemon Bridge Additions: wait-event & --min-balance Guard
;; (F-D26-8 / A-D26-4)
;; =============================================================================

(deftest test-scenario-s22-wait-event-broadcast-and-min-balance-guard
  (testing "cli/known-command-flags includes --min-broadcast-seq and --min-balance"
    (is (every? (set cli/known-command-flags) ["--min-broadcast-seq" "--min-balance"])))

  (testing "handle-command enforces --min-balance pre-transition guard on burn commands"
    (let [{:keys [id st]} (fresh-d26-node 150)
          res (hub-dispatch/handle-command st {"cmd" "broadcast" "text" "test min balance guard" "burn" 100 "min_balance" 100} (:privkey-bytes id))]
      (is (= {"ok" false "error" "below-min-balance" "spendable" 150 "required_burn" 100 "min_balance" 100}
             (select-keys (:response res) ["ok" "error" "spendable" "required_burn" "min_balance"])))
      (is (= 150 (get-in res [:state :account :spendable])))
      (is (pos? (long (get-in res [:state :diagnostics :below-min-balance-rejected] 0))))
      (is (some #(= "budget-floor-reached" (get % "event")) (:stdout-events res)))))

  (testing "handle-command allows burn command when spendable minus burn >= min-balance"
    (let [{:keys [id st]} (fresh-d26-node 250)
          res (hub-dispatch/handle-command st {"cmd" "broadcast" "text" "test min balance allowed" "burn" 100 "min_balance" 100} (:privkey-bytes id))]
      (is (true? (get-in res [:response "ok"])))
      (is (= 150 (get-in res [:state :account :spendable]))))))

;; =============================================================================
;; Scenario S23: Treasury-Managed Hardware-Key Faucet, Directory & Blog
;; (F-D26-11 / F-D26-12 / A-D26-3 / A-CARB-D26-5)
;; =============================================================================

(deftest test-scenario-s23-treasury-faucet-directory-and-blog
  (testing "faucet/issue-faucet-challenge generates 60s challenge bound to network-uri"
    (let [st (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"})
          c-res (faucet/issue-faucet-challenge st {:network-uri "devnet.bitecho.org"} 1000000)
          challenge (:challenge c-res)]
      (is (string? (:nonce challenge)))
      (is (= "devnet.bitecho.org" (:network-uri challenge)))
      (is (= 1060000 (:expires-at challenge)) "60 second TTL")))

  (testing "faucet/reduce-faucet-claim rejects expired challenges"
    (let [st (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"})
          c-res (faucet/issue-faucet-challenge st {:network-uri "devnet.bitecho.org"} 1000000)
          st' (:state c-res)
          nonce (get-in c-res [:challenge :nonce])
          claim-req {:nonce nonce
                     :network-uri "devnet.bitecho.org"
                     :claimant-pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                     :credential-id-hash "cred-hash-001"}
          res (faucet/reduce-faucet-claim st' claim-req 1060001)] ;; 1ms after expiry!
      (is (false? (:ok? res)))
      (is (= :faucet-challenge-expired (:error res)))
      (is (pos? (long (get-in res [:state :diagnostics :faucet-challenge-expired] 0))))))

  (testing "faucet/reduce-faucet-claim rejects duplicate claims for same credential id"
    (let [treasury-kp (crypto/generate-keypair)
          hw-kp (crypto/generate-keypair)
          cl1-kp (crypto/generate-keypair)
          cl2-kp (crypto/generate-keypair)
          hw-pk (basalt/bytes->hex (:public hw-kp))
          cred-bytes (fressian/utf8->bytes "cred-hash-unique-001")
          st (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                        :treasury-privkey (:private treasury-kp)
                                        :treasury-pubkey (basalt/bytes->hex (:public treasury-kp))
                                        :drip-amount-ech 1000000})
          run-claim (fn [f-st cl-kp t-iss t-claim]
                      (let [cl-pk (basalt/bytes->hex (:public cl-kp))
                            c-res (faucet/issue-faucet-challenge f-st {:network-uri "devnet.bitecho.org"} t-iss)
                            nonce (get-in c-res [:challenge :nonce])
                            att (faucet/build-test-hardware-attestation
                                 {:network-uri "devnet.bitecho.org" :nonce nonce :claimant-pubkey cl-pk
                                  :claimant-privkey (:private cl-kp) :hw-pubkey hw-pk :hw-privkey (:private hw-kp) :cred-id cred-bytes})
                            st-r (update (:state c-res) :trusted-root-fingerprints (fnil conj #{}) (:trusted-root-fingerprint att))]
                        (faucet/reduce-faucet-claim st-r {:nonce nonce :network-uri "devnet.bitecho.org"
                                                          :claimant-pubkey cl-pk :attestation (:attestation att)} t-claim)))
          res1 (run-claim st cl1-kp 1000000 1010000)
          res2 (run-claim (:state res1) cl2-kp 1020000 1025000)]
      (is (true? (:ok? res1)))
      (is (= 1000000 (get-in res1 [:transfer-intent :amount])))
      (is (string? (:nullifier-path res1)))
      (is (false? (:ok? res2)))
      (is (contains? #{:faucet-credential-already-claimed :faucet-hardware-already-claimed} (:error res2)))
      (is (pos? (long (or (get-in res2 [:state :diagnostics (:error res2)]) 0)))))))

;; =============================================================================
;; Scenario S24: SEA Build Script & SKILL.md Re-Grounding
;; (Direction 3)
;; =============================================================================

(deftest test-scenario-s24-sea-build-script-and-skill-regrounding
  (testing "BIP-046 W1c 5.1/5.2/5.4: retired SEA & stage3 migration scripts are absent and ops scripts are free of dead Debian systemd blocks"
    (doseq [p ["scripts/build-sea.sh" "scripts/gentoo-stage3-live-migrate.sh"]]
      (is (not (.exists (io/file p)))))
    (is (not (str/includes? (slurp "docs/SPEC.md") "build-sea.sh")))
    (let [harden-sh (slurp "scripts/harden-fleet-ssh-and-watchdog.sh")
          cluster-sh (slurp "scripts/cluster.sh")
          infra-sh (slurp "scripts/infra_cluster.sh")
          idx (str/index-of infra-sh "cmd_retire_clj_web()")
          retire-slice (when idx (subs infra-sh idx (min (count infra-sh) (+ idx 1200))))]
      (doseq [[txt bad] [[harden-sh "/etc/systemd/system"] [harden-sh "systemctl"]
                         [cluster-sh "version:-\"0.23.16\""] [cluster-sh "version:-0.23.16"]
                         [cluster-sh "/etc/systemd/system/bitecho.service"] [cluster-sh "systemctl restart bitecho.service"]
                         [(or retire-slice "") "sudo systemctl"] [(or retire-slice "") "bitecho.jar"]]]
        (is (not (str/includes? txt bad))))
      (is (some? retire-slice))))

  (testing "skill/SKILL.md documents v0.23.4 additions"
    (let [skill-md (slurp "skill/SKILL.md")
          verbs (set cli/supported-cli-verbs)]
      (doseq [s ["--min-broadcast-seq" "--min-balance" "bip-status"]] (is (str/includes? skill-md s)))
      (doseq [v ["bip-submit" "bip-consent"]] (is (contains? verbs v))))))

;; =============================================================================
;; Generative Invariant Properties (Rules 1 & 2)
;; =============================================================================

(defspec ^{:doc "Property: 5-field offer hash strictly binds network-uri while matching-offer-hash? supports rolling upgrade interop with legacy unbound hashes until sunset date."}
  prop-offer-hash-network-binding-and-rolling-upgrade 50
  (prop/for-all [sid gen/string-alphanumeric
                 caller gen/string-alphanumeric
                 callee gen/string-alphanumeric
                 eph gen/string-alphanumeric
                 epoch gen/nat
                 net-a (gen/elements ["devnet.bitecho.org" "testnet.bitecho.org" "mainnet.bitecho.org"])
                 net-b (gen/elements ["devnet.bitecho.org" "testnet.bitecho.org" "mainnet.bitecho.org"])]
                (let [base {:session-id sid :caller caller :callee callee :caller-ephemeral-pub eph :epoch epoch :price 0}
                      ha (hub-session/compute-offer-hash (assoc base :network-uri net-a))
                      hb (hub-session/compute-offer-hash (assoc base :network-uri net-b))
                      hunbound (hub-session/compute-offer-hash base)
                      st {:network-uri net-a :subnet-id net-a}]
                  (and (if (= net-a net-b)
                         (= ha hb)
                         (not= ha hb))
                       (not= ha hunbound)
                       (hub-session/matching-offer-hash? (assoc base :network-uri net-a) st ha)
                       (hub-session/matching-offer-hash? (assoc base :network-uri net-a) st hunbound)))))

(defonce ^:private prop-test-kp (crypto/generate-keypair "d26-prop-min-balance"))

(defspec ^{:doc "Property: Min-balance budget floor guard halts burn-bearing commands pre-transition without mutating account balance."}
  prop-min-balance-budget-floor-invariant 50
  (prop/for-all [initial-bal (gen/choose 200 10000)
                 required-burn (gen/choose 100 200)
                 min-bal (gen/choose 50 5000)]
                (let [id {:pubkey (basalt/bytes->hex (:public prop-test-kp))
                          :privkey-bytes (:private prop-test-kp)}
                      st (-> (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
                             (assoc-in [:account :balance] initial-bal)
                             (assoc-in [:account :spendable] initial-bal))
                      cmd {"cmd" "broadcast"
                           "text" "prop test"
                           "burn" required-burn
                           "min_balance" min-bal}
                      res (hub-dispatch/handle-command st cmd (:privkey-bytes id))
                      expected-reject? (< (- initial-bal required-burn) min-bal)]
                  (if expected-reject?
                    (and (false? (get-in res [:response "ok"]))
                         (= "below-min-balance" (get-in res [:response "error"]))
                         (= initial-bal (get-in res [:state :account :spendable])))
                    (and (true? (get-in res [:response "ok"]))
                         (= (- initial-bal required-burn) (get-in res [:state :account :spendable])))))))

(defspec ^{:doc "C3: Inbound :bip-response rejects spoofed :member-pubkey, ignores claimed :weight, and rejects unregistered signers fail-closed."}
  prop-c3-bip-response-fail-closed-auth 30
  (let [k-reg (env2-h/kp-from-seed 301)
        k-atk (env2-h/kp-from-seed 302)
        pub-reg (:spki-hex k-reg)
        pub-atk (:spki-hex k-atk)
        sub "devnet.bitecho.org"]
    (prop/for-all [circle (gen/elements [:builders-stewards :mesh-validators :anchor-agent-users])
                   true-w (gen/choose 5 50)
                   claimed-w (gen/choose 100 99999)]
                  (let [gov0 (gov/register-circle-member (gov/init-governance-state) sub circle pub-reg
                                                         {:verified-commits true-w :participation 1.0 :stake (max 250000 true-w) :trailing-burned-ech true-w})
                        st0 (assoc (hub-pers/init-light-state {:pubkey pub-reg} {:subnet-id sub}) :governance gov0)
                        send-resp (fn [kp mem]
                                    (let [s (:spki-hex kp)
                                          body {:subnet-id sub :bip-id "BIP-1" :circle circle :member-pubkey mem :weight claimed-w :response {:stance :consent}}
                                          sig (basalt/bytes->hex (crypto/sign-canonical (:private kp) (hub-sync/canonical-governance-replicate-payload sub :bip-response s 1 body)))]
                                      (wire-ingress/handle-wire-governance-replicate
                                       st0 {:type :governance-replicate :subnet-id sub :op :bip-response :sender s :epoch 1 :body body :signature sig})))
                        r-spoof (send-resp k-atk pub-reg)
                        r-unreg (send-resp k-atk pub-atk)
                        r-ok (send-resp k-reg pub-reg)
                        rec-w (get-in r-ok [:state :governance :circle-responses [sub "BIP-1"] circle pub-reg :weight])]
                    (and (= 1 (get-in r-spoof [:state :diagnostics :bip-response-signer-mismatch]))
                         (nil? (get-in r-spoof [:state :governance :circle-responses [sub "BIP-1"] circle pub-reg]))
                         (= 1 (get-in r-unreg [:state :diagnostics :bip-response-unauthorized-member]))
                         (nil? (get-in r-unreg [:state :governance :circles [sub circle] pub-atk]))
                         (= (get-in gov0 [:circles [sub circle] pub-reg :weight]) rec-w)
                         (not= (double claimed-w) rec-w))))))
