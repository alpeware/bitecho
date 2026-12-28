(ns bitecho.d83-bip038-spend-dac-hardening-test
  "BIP-038 — Strict TDD (Rules 1, 2, 5, 6):
   - Gate 1: #20 (`dac-attach` inline JSON/EDN + `--dac-file` + 3-DAC-schema separation)
     & #9 (canonical `put`/`list`/`spend` routes + flags for Spend-DACs).
   - Gate 2: Local-only (`\"mode\" \"local-only\"`) vs wired consensus `:vault-spend-dac-{issue,spend,revoke}`
     envelope emission verified end-to-end against `bitecho.circles.vault` / `bitecho.state-machine`.
   - Gate 4: Paid-read voucher hardening (`N4` fail-closed missing `:current-epoch` /
     empty `:trusted-dac-anchors` + `L3` pure server-side spend/nullifier replay & cap accounting)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            #?(:clj [clojure.data.json :as json])
            [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            #?(:clj [bitecho.economy.cell-shadow :as cell-shadow])
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.cli :as cli]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Gate 1: #20 (dac-attach JSON parsing & 3-DAC-schema separation) & #9 (CLI)
;; =============================================================================

(deftest bip038-gate1-canonical-cli-routing-test
  (testing "#9: canonical put/list/spend routes desugar Spend-DAC & anchor-DAC flags cleanly"
    (let [r-issue (cli/build-cmd-map "put" ["--spend-dac" "--dac-id" "sd-1" "--holder" "bob" "--cap" "500" "--vault-id" "v-1"])
          r-revoke (cli/build-cmd-map "put" ["--spend-dac" "--revoke" "--dac-id" "sd-1" "--vault-id" "v-1"])
          r-attach (cli/build-cmd-map "put" ["--dac" "--attach" "--dac-file" "/tmp/my-dac.json"])
          r-list (cli/build-cmd-map "list" ["--dacs"])
          r-spend (cli/build-cmd-map "spend" ["--spend-dac" "--dac-id" "sd-1" "--to" "bob" "--amount" "100" "--vault-id" "v-1"])]
      (is (= "spend-dac-issue" (get r-issue "cmd")))
      (is (= "put" (get r-issue "canonical_cmd")))
      (is (= "v-1" (get r-issue "vault_id")))
      (is (= 500 (get r-issue "cap")))

      (is (= "spend-dac-revoke" (get r-revoke "cmd")))
      (is (= "v-1" (get r-revoke "vault_id")))

      (is (= "dac-attach" (get r-attach "cmd")))
      (is (= "/tmp/my-dac.json" (get r-attach "dac_file")))

      (is (= "spend-dac-list" (get r-list "cmd")))
      (is (= "list" (get r-list "canonical_cmd")))

      (is (= "spend-dac-spend" (get r-spend "cmd")))
      (is (= "spend" (get r-spend "canonical_cmd")))
      (is (= "v-1" (get r-spend "vault_id")))
      (is (= 100 (get r-spend "amount"))))))

#?(:clj
   (deftest bip038-gate1-dac-attach-json-and-schema-separation-test
     (testing "#20: dac-attach parses inline JSON anchor DACs and rejects spend-dac schema with explicit error"
       (let [anchor (env2-h/gen-kp-hex)
             agent (env2-h/gen-kp-hex)
             anchor-dac (hub-econ/create-dac (:privkey-bytes anchor)
                                             {:anchor-pubkey (:pubkey-hex anchor)
                                              :agent-pubkey (:pubkey-hex agent)
                                              :issued-epoch 5
                                              :expires-epoch 100
                                              :max-spend-per-epoch 1000
                                              :scopes ["transfer"]})
             json-dac (json/write-str
                       {"dac_id" (:dac-id anchor-dac)
                        "anchor_pubkey" (:anchor-pubkey anchor-dac)
                        "agent_pubkey" (:agent-pubkey anchor-dac)
                        "issued_epoch" (:issued-epoch anchor-dac)
                        "expires_epoch" (:expires-epoch anchor-dac)
                        "max_spend_per_epoch" (:max-spend-per-epoch anchor-dac)
                        "scopes" (:scopes anchor-dac)
                        "signature" (:signature anchor-dac)})
             st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex agent)} {:epoch 10})
             res-ok (hub-dispatch/handle-command st0 {"cmd" "dac-attach" "dac" json-dac} (:privkey-bytes agent))
             ;; 3-DAC-schema separation: passing a bitecho-spend-dac-v1 to dac-attach MUST fail closed
             sdac (spend-dac/issue-spend-dac (:pubkey-hex anchor) (:privkey-bytes anchor)
                                             {:dac-id "sd-wrong-schema" :holder (:pubkey-hex agent) :cap 500 :issued-epoch 5 :expiry-epoch 100})
             res-wrong (hub-dispatch/handle-command st0 {"cmd" "dac-attach" "dac" sdac} (:privkey-bytes agent))
             res-bad (hub-dispatch/handle-command st0 {"cmd" "dac-attach" "dac" "{not-valid-json"} (:privkey-bytes agent))
             ;; Lumen M1: exec-dac-revoke parses inline JSON/EDN string revocation payloads
             rev-map (hub-econ/create-dac-revocation (:privkey-bytes anchor)
                                                     {:anchor-pubkey (:pubkey-hex anchor)
                                                      :agent-pubkey (:pubkey-hex agent)
                                                      :dac-id (:dac-id anchor-dac)
                                                      :revoked-epoch 12})
             rev-json (json/write-str
                       {"dac_id" (:dac-id rev-map)
                        "anchor_pubkey" (:anchor-pubkey rev-map)
                        "agent_pubkey" (:agent-pubkey rev-map)
                        "revoked_epoch" (:revoked-epoch rev-map)
                        "signature" (:signature rev-map)})
             res-rev-ok (hub-dispatch/handle-command (:state res-ok) {"cmd" "dac-revoke" "revocation" rev-json} (:privkey-bytes agent))
             ;; Axiom L3: real temp-file --dac-file / --revocation-file roundtrip through enrich-artifact-cmd-map
             tmp-dac (java.io.File/createTempFile "bip038-dac" ".json")
             tmp-rev (java.io.File/createTempFile "bip038-rev" ".json")]
         (try
           (spit tmp-dac json-dac)
           (spit tmp-rev rev-json)
           (let [enriched-att (#'jvm-ln/enrich-artifact-cmd-map "dac-attach" {"cmd" "dac-attach" "dac_file" (.getAbsolutePath tmp-dac)})
                 res-file-att (hub-dispatch/handle-command st0 enriched-att (:privkey-bytes agent))
                 enriched-rev (#'jvm-ln/enrich-artifact-cmd-map "dac-revoke" {"cmd" "dac-revoke" "revocation_file" (.getAbsolutePath tmp-rev)})
                 res-file-rev (hub-dispatch/handle-command (:state res-file-att) enriched-rev (:privkey-bytes agent))]
             (is (true? (get-in res-file-att [:response "ok"])) (pr-str (:response res-file-att)))
             (is (true? (get-in res-file-rev [:response "ok"])) (pr-str (:response res-file-rev)))
             (is (nil? (:dac (:state res-file-rev)))))
           (finally
             (.delete tmp-dac)
             (.delete tmp-rev)))
         (is (true? (get-in res-ok [:response "ok"])) (pr-str (:response res-ok)))
         (is (= (:dac-id anchor-dac) (get-in res-ok [:response "dac_id"])))
         (is (false? (get-in res-wrong [:response "ok"])))
         (is (= "wrong-dac-schema-use-spend-dac" (get-in res-wrong [:response "error"])))
         (is (false? (get-in res-bad [:response "ok"])))
         (is (true? (get-in res-rev-ok [:response "ok"])) (pr-str (:response res-rev-ok)))
         (is (nil? (:dac (:state res-rev-ok))))))))

;; =============================================================================
;; Gate 2: Local-Only vs Wired Consensus :vault-spend-dac-* Reconciliation
;; =============================================================================

(deftest bip038-gate2-local-vs-vault-consensus-reconciliation-test
  (testing "without --vault-id, exec-spend-dac-* explicitly reports mode=local-only and emits 0 envelopes"
    (let [issuer (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex issuer)} {:epoch 10})
          r-iss (hub-dispatch/handle-command st0
                                             {"cmd" "spend-dac-issue" "dac_id" "sd-loc-1" "holder" (:pubkey-hex holder) "cap" 500}
                                             (:privkey-bytes issuer))
          r-rev (hub-dispatch/handle-command (:state r-iss)
                                             {"cmd" "spend-dac-revoke" "dac_id" "sd-loc-1"}
                                             (:privkey-bytes issuer))]
      (is (true? (get-in r-iss [:response "ok"])))
      (is (= "local-only" (get-in r-iss [:response "mode"])))
      ;; Axiom M1: bare spend-dac-issue defaults to default-faucet-allowed-ops (never unrestricted nil)
      (is (seq (get-in r-iss [:response "allowed_ops"])))
      (is (empty? (:net-envelopes r-iss)))
      (is (true? (get-in r-rev [:response "ok"])))
      (is (= "local-only" (get-in r-rev [:response "mode"])))
      (is (empty? (:net-envelopes r-rev)))))

  (testing "with --vault-id, exec-spend-dac-{issue,spend,revoke} emit signed consensus envelopes accepted by vault.cljc"
    (let [root (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          recv (env2-h/gen-kp-hex)
          vid "vault-faucet-1"
          st-root (hub-pers/init-light-state {:pubkey (:pubkey-hex root)} {:epoch 10})
          st-holder (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)} {:epoch 12})
          ;; Build a real active custody vault in vault.cljc state matching st-root's network-uri
          v-st0 {:network-uri (str (or (:network-uri st-root) ""))
                 :network-genesis-cid (str (or (:network-genesis-cid st-root) ""))
                 :vaults {vid {:vault-id vid
                               :payer (:pubkey-hex root)
                               :owner-pubkey (:pubkey-hex root)
                               :balance 100000
                               :status :active}}
                 :vault-spend-dacs {}
                 :ledger {}}
          ;; 1. Issue vault-spend-dac
          r-iss (hub-dispatch/handle-command st-root
                                             {"cmd" "spend-dac-issue"
                                              "dac_id" "vdac-1"
                                              "vault_id" vid
                                              "holder" (:pubkey-hex holder)
                                              "max_per_epoch_bps" 500
                                              "expiry_epoch" 50}
                                             (:privkey-bytes root)
                                             (env2-h/v2-cmd-opts (:privkey-bytes root)))
          iss-env (first (:net-envelopes r-iss))
          iss-inner (core-mesh/unwrap-authenticated-agent-event iss-env)
          v-after-iss (vault/issue-vault-spend-dac v-st0 iss-inner)
          ;; 2. Holder spends via vault-spend-dac
          r-spd (hub-dispatch/handle-command st-holder
                                             {"cmd" "spend-dac-spend"
                                              "dac_id" "vdac-1"
                                              "vault_id" vid
                                              "to" (:pubkey-hex recv)
                                              "amount" 1000}
                                             (:privkey-bytes holder)
                                             (env2-h/v2-cmd-opts (:privkey-bytes holder)))
          spd-env (first (:net-envelopes r-spd))
          spd-inner (core-mesh/unwrap-authenticated-agent-event spd-env)
          v-after-spd (vault/spend-via-vault-dac (:state v-after-iss) spd-inner)
          ;; 3. Root revokes vault-spend-dac
          r-rev (hub-dispatch/handle-command st-root
                                             {"cmd" "spend-dac-revoke"
                                              "dac_id" "vdac-1"
                                              "vault_id" vid}
                                             (:privkey-bytes root)
                                             (env2-h/v2-cmd-opts (:privkey-bytes root)))
          rev-env (first (:net-envelopes r-rev))
          rev-inner (core-mesh/unwrap-authenticated-agent-event rev-env)
          v-after-rev (vault/revoke-vault-spend-dac (:state v-after-spd) rev-inner)
          ;; 4. Post-revocation spend fails closed in vault.cljc
          v-post-rev-spend (vault/spend-via-vault-dac (:state v-after-rev) (assoc spd-inner :epoch 13))]
      (is (= "consensus-vault" (get-in r-iss [:response "mode"])))
      (is (= :vault-spend-dac-issue (:type iss-inner)))
      (is (true? (:ok? v-after-iss)) (pr-str v-after-iss))

      (is (= "consensus-vault" (get-in r-spd [:response "mode"])))
      (is (= :vault-spend-dac-spend (:type spd-inner)))
      (is (true? (:ok? v-after-spd)) (pr-str v-after-spd))

      (is (= "consensus-vault" (get-in r-rev [:response "mode"])))
      (is (= :vault-spend-dac-revoke (:type rev-inner)))
      (is (true? (:ok? v-after-rev)) (pr-str v-after-rev))

      (is (false? (:ok? v-post-rev-spend))
          "post-revocation spend must fail closed")

      ;; Lumen H1 + H2 + H3: valid-network-event?, sm/handle-event, cross-epoch closing-ep != cur-ep, and [:bootstrap :network-uri]
      (is (true? (core-mesh/valid-network-event? iss-inner)))
      (is (true? (core-mesh/valid-network-event? spd-inner)))
      (is (true? (core-mesh/valid-network-event? rev-inner)))
      (let [sm0 (assoc v-st0 :epoch 14) ;; closing/validator epoch 14 != client cur-ep 10/12 (within <=5 skew, Lumen H2+M1!)
            sm1 (:state (sm/handle-event sm0 iss-inner))
            sm2 (:state (sm/handle-event sm1 spd-inner))
            ;; Lumen M1: backdated spend past DAC expiry (validator at epoch 60, spend signed at epoch 12) MUST fail closed!
            sm-backdated (:state (sm/handle-event (assoc sm1 :epoch 60) spd-inner))
            sm3 (:state (sm/handle-event sm2 rev-inner))]
        (is (some? (get-in sm1 [:vault-spend-dacs "vdac-1"])))
        (is (< (get-in sm2 [:vaults vid :balance]) 100000))
        (is (= 100000 (get-in sm-backdated [:vaults vid :balance])))
        (is (pos? (get-in sm-backdated [:diagnostics :vault-dac-expired-at-admission] 0)))
        (is (true? (get-in sm3 [:vault-spend-dacs "vdac-1" :revoked?]))))
      ;; Lumen H3 + L1 + L2: [:bootstrap :network-uri] fallback + auto-incrementing default nonce avoids receipt-id collisions
      (let [st-bs (assoc st-holder :network-uri nil :bootstrap {:network-uri "devnet.bitecho.org"})
            r-s1 (hub-dispatch/handle-command st-bs {"cmd" "spend-dac-spend" "dac_id" "vdac-1" "vault_id" vid "to" (:pubkey-hex recv) "amount" 50} (:privkey-bytes holder)
                                              (env2-h/v2-cmd-opts (:privkey-bytes holder)))
            r-s2 (hub-dispatch/handle-command (:state r-s1) {"cmd" "spend-dac-spend" "dac_id" "vdac-1" "vault_id" vid "to" (:pubkey-hex recv) "amount" 50} (:privkey-bytes holder)
                                              (env2-h/v2-cmd-opts (:privkey-bytes holder)))
            id1 (:receipt-id (core-mesh/unwrap-authenticated-agent-event (first (:net-envelopes r-s1))))
            id2 (:receipt-id (core-mesh/unwrap-authenticated-agent-event (first (:net-envelopes r-s2))))]
        (is (not= id1 id2))))))

;; =============================================================================
;; Gate 4: Paid-Read Voucher Hardening (N4 Fail-Closed Defaults + L3 Nullifier)
;; =============================================================================

(deftest bip038-gate4-n4-fail-closed-voucher-defaults-prop-test
  (testing "N4: valid-rpc-voucher? fails closed when :current-epoch or :trusted-dac-anchors are omitted"
    (let [issuer (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          dac (spend-dac/issue-spend-dac (:pubkey-hex issuer) (:privkey-bytes issuer)
                                         {:dac-id "dac-n4-1" :holder (:pubkey-hex holder) :cap 1000 :issued-epoch 1 :expiry-epoch 100})]
      ;; Omitting opts / current-epoch / trusted-dac-anchors MUST fail closed
      (is (false? (rpc/valid-rpc-voucher? dac)))
      (is (false? (rpc/valid-rpc-voucher? dac {:current-epoch 50})))
      (is (false? (rpc/valid-rpc-voucher? dac {:current-epoch 50 :trusted-dac-anchors #{}})))
      (is (false? (rpc/valid-rpc-voucher? dac {:trusted-dac-anchors #{(:pubkey-hex issuer)}})))
      ;; Providing both valid epoch and trusted anchor succeeds
      (is (true? (rpc/valid-rpc-voucher? dac {:current-epoch 50 :trusted-dac-anchors #{(:pubkey-hex issuer)}})))))

  (testing "Lumen M2: enforce-rpc-voucher-policy enforces :allowed-ops and wires :voucher-ledger-atom replay protection"
    (let [issuer (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          scoped-dac (spend-dac/issue-spend-dac (:pubkey-hex issuer) (:privkey-bytes issuer)
                                                {:dac-id "dac-m2-1"
                                                 :holder (:pubkey-hex holder)
                                                 :cap 100
                                                 :issued-epoch 1
                                                 :expiry-epoch 100
                                                 :allowed-ops #{:blob-get-chunk}})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          opts {:paid-reads-enabled? true
                :current-epoch 50
                :trusted-dac-anchors #{(:pubkey-hex issuer)}
                :voucher-ledger-read-fn #(deref ledger-atom)
                :voucher-charge-fn (fn [reduce-fn]
                                     (let [box (volatile! nil)]
                                       (swap! ledger-atom
                                              (fn [st]
                                                (let [[st' r] (reduce-fn st)]
                                                  (vreset! box r)
                                                  st')))
                                       @box))
                :charge-amount 20}
          req-ok (rpc/make-rpc-req "m2-1" :blob-get-chunk {:cid (apply str (repeat 64 "a")) :offset 0 :length 1024} scoped-dac)
          req-wrong-op (rpc/make-rpc-req "m2-2" :datalog-query {:query []} scoped-dac)
          r1 (rpc/enforce-rpc-voucher-policy :http req-ok opts)
          r-replay (rpc/enforce-rpc-voucher-policy :http req-ok opts)
          r-wrong-op (rpc/enforce-rpc-voucher-policy :http req-wrong-op opts)]
      (is (true? (:ok? r1)))
      (is (false? (:ok? r-replay)))
      (is (= :voucher-replay (:error r-replay)))
      (is (false? (:ok? r-wrong-op))))))

(deftest bip038-gate4-l3-server-side-voucher-nullifier-and-cap-prop-test
  (testing "L3: pure reduce-rpc-voucher-charge rejects replayed nullifiers and over-cap spends with counted :diagnose"
    (let [issuer (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          res (tc/quick-check
               30
               (prop/for-all
                [cap (gen/choose 100 500)
                 charge1 (gen/choose 10 80)]
                (let [dac (spend-dac/issue-spend-dac (:pubkey-hex issuer) (:privkey-bytes issuer)
                                                     {:dac-id (str "dac-l3-" cap "-" charge1)
                                                      :holder (:pubkey-hex holder)
                                                      :cap cap
                                                      :issued-epoch 1
                                                      :expiry-epoch 100})
                      opts {:current-epoch 50
                            :trusted-dac-anchors #{(:pubkey-hex issuer)}
                            :revoked-dacs #{}
                            :charge-amount charge1}
                      req1 (rpc/make-rpc-req "req-1" :blob-get-chunk {:cid (apply str (repeat 64 "a")) :offset 0 :length 1024} dac)
                      l0 (rpc/init-voucher-ledger-state)
                      [l1 r1] (rpc/reduce-rpc-voucher-charge l0 req1 opts)
                      ;; Replaying the exact same req-id / nullifier MUST fail closed
                      [l2 r-replay] (rpc/reduce-rpc-voucher-charge l1 req1 opts)
                      ;; Spending more than remaining cap MUST fail closed
                      req-over (rpc/make-rpc-req "req-over" :blob-get-chunk {:cid (apply str (repeat 64 "a")) :offset 0 :length 1024} dac)
                      [_ r-over] (rpc/reduce-rpc-voucher-charge l2 req-over (assoc opts :charge-amount (inc (- cap charge1))))]
                  (and (true? (:ok? r1))
                       (= charge1 (get-in l1 [:spent (:dac-id dac)]))
                       (false? (:ok? r-replay))
                       (= :voucher-replay (:error r-replay))
                       (= :fx/diagnose (get-in r-replay [:diagnose :fx/type]))
                       (false? (:ok? r-over))
                       (= :voucher-cap-exceeded (:error r-over))
                       (= :fx/diagnose (get-in r-over [:diagnose :fx/type]))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; Gate 3: `:vault-create` CLI/validator wiring & `:vault-spend-dacs` snapshot sync
;; =============================================================================

(deftest bip038-gate3-vault-create-cli-and-validator-wiring-test
  (testing "Gate 3: :vault-create is wired through CLI, light-node, core-mesh allowlists, and sm/handle-event"
    (is (contains? core-mesh/allowed-agent-events :vault-create))
    (is (contains? core-mesh/allowed-network-events :vault-create))
    (let [cli-res (cli/build-cmd-map "lock" ["--vault" "--vault-id" "v-gate3" "--amount" "10000"])]
      (is (= "vault-create" (get cli-res "cmd")))
      (is (= "v-gate3" (get cli-res "vault_id")))
      (is (= 10000 (get cli-res "amount"))))
    (let [owner (env2-h/gen-kp-hex)
          st0 (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                             {:epoch 100
                                              :network-uri "devnet.bitecho.org"
                                              :network-genesis-cid "gen-gate3"})
                  (assoc :epoch 100
                         :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}
                         :network-uri "devnet.bitecho.org"
                         :network-genesis-cid "gen-gate3"))
          hres (hub-dispatch/handle-command st0 {"cmd" "vault-create"
                                                 "vault_id" "v-gate3"
                                                 "amount" 10000}
                                            (:privkey-bytes owner))
          st1 (:state hres)
          envs (:net-envelopes hres)
          res (:response hres)
          create-env (some #(when (= :vault-create (get-in % [:event :type]))
                              (:event %))
                           envs)]
      (is (true? (get res "ok")) (pr-str res))
      (is (= "consensus-vault" (get res "mode")))
      (is (= "submitted" (get res "status")))
      (is (some? create-env))
      (is (= "v-gate3" (:vault-id create-env)))
      (is (map? st1))
      ;; Feed into sm/handle-event (non-consensus mode) -> vault created & payer debited
      (let [sm0 {:epoch 100
                 :network-uri "devnet.bitecho.org"
                 :network-genesis-cid "gen-gate3"
                 :ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                 :vaults {}
                 :vault-spend-dacs {}}
            sm1 (:state (sm/handle-event sm0 create-env))
            ;; Bounded epoch skew check: created-epoch 100 rejected at validator epoch 120
            sm-skew (:state (sm/handle-event (assoc sm0 :epoch 120) create-env))]
        (is (= 10000 (get-in sm1 [:vaults "v-gate3" :balance])))
        (is (= 40000 (get-in sm1 [:ledger (:pubkey-hex owner) :balance])))
        (is (nil? (get-in sm-skew [:vaults "v-gate3"])))
        (is (pos? (long (or (get-in sm-skew [:diagnostics :vault-create-epoch-skew-rejected]) 0))))))))

(deftest bip038-gate3-snapshot-sync-vault-spend-dacs-test
  (testing "Gate 3 (L1): signed chain-state-snapshot carries :vault-spend-dacs into holder list --dacs & fails closed on tampering"
    (let [val1 (env2-h/gen-kp-hex)
          val2 (env2-h/gen-kp-hex)
          owner (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          val-id-1 {:pubkey-hex (:pubkey-hex val1) :privkey-bytes (:privkey-bytes val1)}
          val-id-2 {:pubkey-hex (:pubkey-hex val2) :privkey-bytes (:privkey-bytes val2)}
          vdac {:dac-id "vdac-sync-1"
                :vault-id "v-sync-1"
                :holder-pubkey (:pubkey-hex holder)
                :max-per-epoch-bps 500
                :issued-epoch 10
                :expires-epoch 200
                :revoked? false}
          val-st {:node-pubkey (:pubkey-hex val1)
                  :last-executed-finalized-epoch 42
                  :ledger {(:pubkey-hex holder) {:balance 1000 :seq 1 :deps []}}
                  :vaults {"v-sync-1" {:vault-id "v-sync-1" :payer (:pubkey-hex owner) :balance 10000 :status :active}}
                  :vault-spend-dacs {"vdac-sync-1" vdac}}
          ;; 0-DAC snapshot stays backwards-compatible (no |vdacs: suffix)
          snap-empty (core-mesh/build-validator-chain-state-snapshot (assoc val-st :vault-spend-dacs {}) val-id-1 (:pubkey-hex holder) "n0")
          _ (is (not (str/includes? (hub-sync/canonical-chain-state-snapshot-str snap-empty) "|vdacs:")))
          ;; Signed snapshots from 2 validators carrying :vault-spend-dacs
          snap1 (core-mesh/build-validator-chain-state-snapshot val-st val-id-1 (:pubkey-hex holder) "n1")
          snap2 (core-mesh/build-validator-chain-state-snapshot (assoc val-st :node-pubkey (:pubkey-hex val2)) val-id-2 (:pubkey-hex holder) "n1")
          opts {:trusted-validators #{(:pubkey-hex val1) (:pubkey-hex val2)}
                :expected-pubkey (:pubkey-hex holder)
                :expected-nonce "n1"
                :quorum-size 2}
          v1 (hub-sync/verify-chain-state-snapshot snap1 opts)
          ;; Tampering with :vault-spend-dacs after signing MUST fail signature verification
          tampered (assoc-in snap1 [:vault-spend-dacs 0 :max-per-epoch-bps] 9999)
          v-tampered (hub-sync/verify-chain-state-snapshot tampered opts)
          q-res (hub-sync/verify-chain-state-quorum [snap1 snap2] opts)
          holder-st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)} {})
          holder-st1 (hub-sync/apply-verified-chain-state-snapshot holder-st0 (:snapshot q-res))
          list-res (:response (hub-dispatch/handle-command holder-st1 {"cmd" "spend-dac-list"} (:privkey-bytes holder)))]
      (is (true? (:ok? v1)) (pr-str v1))
      (is (= 1 (count (get-in v1 [:snapshot :vault-spend-dacs]))))
      (is (false? (:ok? v-tampered)))
      (is (true? (:ok? q-res)) (pr-str q-res))
      (is (= 1 (count (get list-res "vault_spend_dacs"))))
      (is (= "vdac-sync-1" (get-in list-res ["vault_spend_dacs" 0 "dac_id"])))
      (is (false? (get-in list-res ["vault_spend_dacs" 0 "revoked"])))
      ;; Revocation on validator propagates to holder on next snapshot
      (let [rev-st (-> val-st
                       (assoc-in [:vault-spend-dacs "vdac-sync-1" :revoked?] true)
                       (assoc :last-executed-finalized-epoch 43))
            snap1-r (core-mesh/build-validator-chain-state-snapshot rev-st val-id-1 (:pubkey-hex holder) "n2")
            snap2-r (core-mesh/build-validator-chain-state-snapshot (assoc rev-st :node-pubkey (:pubkey-hex val2)) val-id-2 (:pubkey-hex holder) "n2")
            q-rev (hub-sync/verify-chain-state-quorum [snap1-r snap2-r] (assoc opts :expected-nonce "n2"))
            holder-st2 (hub-sync/apply-verified-chain-state-snapshot holder-st1 (:snapshot q-rev))
            list-rev (:response (hub-dispatch/handle-command holder-st2 {"cmd" "spend-dac-list"} (:privkey-bytes holder)))]
        (is (true? (:ok? q-rev)))
        (is (true? (get-in list-rev ["vault_spend_dacs" 0 "revoked"])))))))

(deftest bip038-gate3-consensus-vault-receipts-strip-unserializable-shell-keys-test
  (testing "Gate 3 live bugfix: staged :vault-create and :vault-spend-dac-* receipts strip :rng/:sender-pubkey-bytes so Fressian & streamlet/hash-block succeed"
    (let [owner (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          recip (env2-h/gen-kp-hex)
          v1 (crypto/generate-keypair)
          v1p (basalt/bytes->hex (:public v1))
          v2 (crypto/generate-keypair)
          v2p (basalt/bytes->hex (:public v2))
          fake-rng #?(:clj (java.util.Random. 42) :cljs #js {:nextInt (fn [] 1)})
          fake-pub-bytes (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")
          owner-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                                  {:subnet-id "devnet.bitecho.org"})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}))
          holder-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)}
                                                   {:subnet-id "devnet.bitecho.org"})
                        (assoc :account {:balance 0 :spendable 0 :seq 0 :deps [] :finalized-epoch 100}))
          sm0 (-> (sm/init-state [v1p v2p] v1p
                                 (assoc config/devnet-config
                                        :keypair v1
                                        :network :devnet
                                        :network-uri "devnet.bitecho.org"
                                        :genesis-ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                                        :peers-map {v1p (:public v1) v2p (:public v2)}))
                  (assoc :epoch 101))
          ;; 1. :vault-create with injected :rng and :sender-pubkey-bytes
          c-env (:event (first (:net-envelopes (hub-dispatch/handle-command owner-st {"cmd" "vault-create" "vault_id" "v-fres" "amount" 10000} (:privkey-bytes owner)))))
          r-c (sm/handle-event sm0 (assoc c-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-c (:state r-c)
          c-rcpt (first (:pending-receipts sm-c))
          _ (is (some? c-rcpt))
          _ (is (not (contains? c-rcpt :rng)))
          _ (is (not (contains? c-rcpt :sender-pubkey-bytes)))
          _ (is (fressian/bytes? (fressian/encode-wire c-rcpt)))
          blk-c {:epoch 101 :parent-hash "genesis" :payload (:pending-receipts sm-c)}
          bh-c (streamlet/hash-block blk-c)
          sm-after-c (-> sm-c (assoc-in [:blocks bh-c] blk-c) (assoc :latest-finalized-block-hash bh-c :finalized-blocks #{bh-c}) sm/execute-finalized-blocks)
          ;; 2. :vault-spend-dac-issue with injected :rng
          i-env (:event (first (:net-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-issue" "dac_id" "vd-fres" "vault_id" "v-fres" "holder" (:pubkey-hex holder) "max_per_epoch_bps" 500 "ttl_epochs" 50} (:privkey-bytes owner)))))
          r-i (sm/handle-event sm-after-c (assoc i-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-i (:state r-i)
          i-rcpt (first (:pending-receipts sm-i))
          _ (is (some? i-rcpt))
          _ (is (not (contains? i-rcpt :rng)))
          _ (is (fressian/bytes? (fressian/encode-wire i-rcpt)))
          blk-i {:epoch 102 :parent-hash bh-c :payload (:pending-receipts sm-i)}
          bh-i (streamlet/hash-block blk-i)
          sm-after-i (-> sm-i (assoc :epoch 102) (assoc-in [:blocks bh-i] blk-i) (assoc :latest-finalized-block-hash bh-i :finalized-blocks #{bh-c bh-i}) sm/execute-finalized-blocks)
          ;; 3. :vault-spend-dac-spend with injected :rng
          s-env (:event (first (:net-envelopes (hub-dispatch/handle-command holder-st {"cmd" "spend-dac-spend" "dac_id" "vd-fres" "vault_id" "v-fres" "to" (:pubkey-hex recip) "amount" 200} (:privkey-bytes holder)))))
          r-s (sm/handle-event sm-after-i (assoc s-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-s (:state r-s)
          s-rcpt (first (:pending-receipts sm-s))
          _ (is (some? s-rcpt))
          _ (is (not (contains? s-rcpt :rng)))
          _ (is (fressian/bytes? (fressian/encode-wire s-rcpt)))
          blk-s {:epoch 103 :parent-hash bh-i :payload (:pending-receipts sm-s)}
          bh-s (streamlet/hash-block blk-s)
          sm-after-s (-> sm-s (assoc :epoch 103) (assoc-in [:blocks bh-s] blk-s) (assoc :latest-finalized-block-hash bh-s :finalized-blocks #{bh-c bh-i bh-s}) sm/execute-finalized-blocks)
          ;; 4. :vault-spend-dac-revoke with injected :rng
          v-env (:event (first (:net-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-revoke" "dac_id" "vd-fres" "vault_id" "v-fres"} (:privkey-bytes owner)))))
          r-v (sm/handle-event sm-after-s (assoc v-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-v (:state r-v)
          v-rcpt (first (:pending-receipts sm-v))
          _ (is (some? v-rcpt))
          _ (is (not (contains? v-rcpt :rng)))
          _ (is (fressian/bytes? (fressian/encode-wire v-rcpt)))
          blk-v {:epoch 104 :parent-hash bh-s :payload (:pending-receipts sm-v)}
          bh-v (streamlet/hash-block blk-v)
          sm-after-v (-> sm-v (assoc :epoch 104) (assoc-in [:blocks bh-v] blk-v) (assoc :latest-finalized-block-hash bh-v :finalized-blocks #{bh-c bh-i bh-s bh-v}) sm/execute-finalized-blocks)]
      (is (= 9800 (get-in sm-after-v [:vaults "v-fres" :balance])))
      (is (= 199 (get-in sm-after-v [:ledger (:pubkey-hex recip) :balance])))
      (is (true? (get-in sm-after-v [:vault-spend-dacs "vd-fres" :revoked?]))))))

(deftest bip038-gate3-vault-resolves-network-uri-from-config-network-keyword-test
  (testing "Gate 3 live bugfix: vault.cljc resolves :network-uri from [:config :network :devnet] when :network-uri is absent on persisted validator state (ns1..ns3)"
    (let [owner (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          recip (env2-h/gen-kp-hex)
          owner-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                                  {:subnet-id "devnet.bitecho.org"})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}))
          holder-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)}
                                                   {:subnet-id "devnet.bitecho.org"})
                        (assoc :account {:balance 0 :spendable 0 :seq 0 :deps [] :finalized-epoch 100}))
          ;; Persisted ns1..ns3 state: :network-uri nil, :config {:network :devnet}
          v-st0 {:epoch 100
                 :config {:network :devnet}
                 :ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                 :vaults {}
                 :vault-spend-dacs {}}
          c-env (:event (first (:net-envelopes (hub-dispatch/handle-command owner-st {"cmd" "vault-create" "vault_id" "v-ns1" "amount" 10000} (:privkey-bytes owner)))))
          r-c (vault/create-vault v-st0 c-env)
          i-env (:event (first (:net-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-issue" "dac_id" "vd-ns1" "vault_id" "v-ns1" "holder" (:pubkey-hex holder) "max_per_epoch_bps" 500 "ttl_epochs" 50} (:privkey-bytes owner)))))
          r-i (when (:ok? r-c) (vault/issue-vault-spend-dac (:state r-c) i-env))
          s-env (:event (first (:net-envelopes (hub-dispatch/handle-command holder-st {"cmd" "spend-dac-spend" "dac_id" "vd-ns1" "vault_id" "v-ns1" "to" (:pubkey-hex recip) "amount" 200} (:privkey-bytes holder)))))
          r-s (when (:ok? r-i) (vault/spend-via-vault-dac (:state r-i) s-env))
          v-env (:event (first (:net-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-revoke" "dac_id" "vd-ns1" "vault_id" "v-ns1"} (:privkey-bytes owner)))))
          r-v (when (:ok? r-s) (vault/revoke-vault-spend-dac (:state r-s) v-env))]
      (is (true? (:ok? r-c)) (pr-str (dissoc r-c :state)))
      (is (true? (:ok? r-i)) (pr-str (dissoc r-i :state)))
      (is (true? (:ok? r-s)) (pr-str (dissoc r-s :state)))
      (is (true? (:ok? r-v)) (pr-str (dissoc r-v :state))))))

(deftest bip038-gate3-sm-passes-state-network-uri-on-legacy-snapshot-test
  (testing "Gate 3 live bugfix (Axiom L4): sm/handle-event aligns vault.cljc with state-network-uri ('devnet.bitecho.org') even when persisted snapshot has :subnet-id 'global' and no :network-uri/:config"
    (let [owner (env2-h/gen-kp-hex)
          owner-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                                  {:subnet-id "devnet.bitecho.org"})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}))
          c-env (:event (first (:net-envelopes (hub-dispatch/handle-command owner-st {"cmd" "vault-create" "vault_id" "v-legacy-snap" "amount" 10000} (:privkey-bytes owner)))))
          ;; Exact persisted node1/ns1 snapshot shape: :subnet-id "global", :network-uri nil, :config nil
          legacy-sm {:epoch 100
                     :subnet-id "global"
                     :ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                     :vaults {}
                     :vault-spend-dacs {}}
          res (sm/handle-event legacy-sm c-env)]
      (is (= 10000 (get-in (:state res) [:vaults "v-legacy-snap" :balance])) (pr-str (:commands res)))
      (is (= 40000 (get-in (:state res) [:ledger (:pubkey-hex owner) :balance]))))))

(deftest gate-hh2a-vault-dac-pre-unlock-hardening-test
  (let [prov (pqc/default-mldsa65-provider)
        owner (env2-h/gen-kp-hex)
        holder (env2-h/gen-kp-hex)
        recip (env2-h/gen-kp-hex)
        net "devnet.bitecho.org"
        ph (apply str (repeat 64 "c"))
        make-pqc (fn [label]
                   (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes label)))
                         pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                     {:pid pid :pk (:public-key kp) :sk (:private-key kp)
                      :signer {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)}}))
        pqc-owner (make-pqc "hh2a-owner")
        pqc-holder (make-pqc "hh2a-holder")
        pqc-m2 (make-pqc "hh2a-m2")
        ms-desc {:version 1 :threshold 2 :members (vec (sort [(:pid pqc-owner) (:pid pqc-m2)]))}
        ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
        base-st (vault/init-vaults-state
                 {:network-uri net
                  :total-minted 100000
                  :ledger {(:pubkey-hex owner) {:balance 100000 :seq 0 :deps []}}})
        c-tup (vault/vault-create-signing-tuple
               {:network-uri net :network-genesis-cid "" :vault-id "v-hh2a" :entity-uri "ent/1"
                :custody-bucket nil :puzzle-hash ph :payer (:pubkey-hex owner) :balance 50000 :created-epoch 1})
        c-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) c-tup))
        st1 (:state (vault/create-vault base-st {:vault-id "v-hh2a" :entity-uri "ent/1" :custody-bucket nil
                                                 :puzzle-hash ph :balance 50000 :created-epoch 1
                                                 :payer (:pubkey-hex owner) :signature c-sig}))]

    (testing "Item 2a: issue-vault-spend-dac validates non-blank dac-id and expires-epoch > issued-epoch"
      (let [res (tc/quick-check
                 20
                 (prop/for-all [bad-id (gen/elements [nil "" "   "])
                                iss-ep (gen/choose 5 50)
                                delta (gen/choose 0 10)]
                               (let [exp-ep (- iss-ep delta)
                                     i-tup (vault/dac-issue-signing-tuple
                                            {:network-uri net :network-genesis-cid "" :dac-id "dac-bad-exp" :vault-id "v-hh2a"
                                             :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500
                                             :issued-epoch iss-ep :expires-epoch exp-ep})
                                     i-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) i-tup))
                                     r-id (vault/issue-vault-spend-dac
                                           st1 {:dac-id bad-id :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                                                :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 50
                                                :signer-pubkey (:pubkey-hex owner) :signature i-sig})
                                     r-exp (vault/issue-vault-spend-dac
                                            st1 {:dac-id "dac-bad-exp" :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                                                 :max-per-epoch-bps 500 :issued-epoch iss-ep :expires-epoch exp-ep
                                                 :signer-pubkey (:pubkey-hex owner) :signature i-sig})]
                                 (and (false? (:ok? r-id)) (= :invalid-dac-id (:error r-id)) (seq (:effects r-id))
                                      (false? (:ok? r-exp)) (= :invalid-dac-expiry (:error r-exp)) (seq (:effects r-exp))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Item 2b: same-epoch nonce replay guard in dac-spend-signing-tuple & spend-via-vault-dac"
      (let [i-tup (vault/dac-issue-signing-tuple
                   {:network-uri net :network-genesis-cid "" :dac-id "dac-nonce" :vault-id "v-hh2a"
                    :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100})
            i-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) i-tup))
            st2 (:state (vault/issue-vault-spend-dac
                         st1 {:dac-id "dac-nonce" :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                              :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100
                              :signer-pubkey (:pubkey-hex owner) :signature i-sig}))
            res (tc/quick-check
                 15
                 (prop/for-all [n1 (gen/fmap #(str "n-" %) (gen/choose 1 1000))
                                n2 (gen/fmap #(str "m-" %) (gen/choose 1 1000))]
                               (let [t1 (vault/dac-spend-signing-tuple
                                         {:network-uri net :network-genesis-cid "" :dac-id "dac-nonce" :vault-id "v-hh2a"
                                          :receiver (:pubkey-hex recip) :amount 100 :epoch 10 :nonce n1})
                                     s1 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes holder) t1))
                                     r1 (vault/spend-via-vault-dac
                                         st2 {:dac-id "dac-nonce" :receiver (:pubkey-hex recip) :amount 100
                                              :epoch 10 :nonce n1 :signature s1})
                                     r-rep (vault/spend-via-vault-dac
                                            (:state r1) {:dac-id "dac-nonce" :receiver (:pubkey-hex recip) :amount 100
                                                         :epoch 10 :nonce n1 :signature s1})
                                     t2 (vault/dac-spend-signing-tuple
                                         {:network-uri net :network-genesis-cid "" :dac-id "dac-nonce" :vault-id "v-hh2a"
                                          :receiver (:pubkey-hex recip) :amount 100 :epoch 10 :nonce n2})
                                     s2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes holder) t2))
                                     r2 (vault/spend-via-vault-dac
                                         (:state r1) {:dac-id "dac-nonce" :receiver (:pubkey-hex recip) :amount 100
                                                      :epoch 10 :nonce n2 :signature s2})]
                                 (and (true? (:ok? r1))
                                      (contains? (get-in (:state r1) [:vault-spend-dacs "dac-nonce" :used-nonces]) n1)
                                      (false? (:ok? r-rep))
                                      (= :vault-dac-nonce-replay (:error r-rep))
                                      (seq (:effects r-rep))
                                      (true? (:ok? r2))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Item 3a: :rotation-registry allows rotated v0->v1 0x03/0x04 owner & holder proofs under :require-pqc-identity?"
      (let [rot-reg {:prev->new {(:pubkey-hex owner) {:v1-id (:pid pqc-owner) :epoch 2}
                                 (:pubkey-hex holder) {:v1-id (:pid pqc-holder) :epoch 2}}
                     :new->prev {(:pid pqc-owner) {:prev-id (:pubkey-hex owner) :epoch 2}
                                 (:pid pqc-holder) {:prev-id (:pubkey-hex holder) :epoch 2}}}
            st-rot (assoc st1 :rotation-registry rot-reg :require-pqc-identity? true)
            i-tup (vault/dac-issue-signing-tuple
                   {:network-uri net :network-genesis-cid "" :dac-id "dac-rot" :vault-id "v-hh2a"
                    :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500 :issued-epoch 2 :expires-epoch 100})
            i-proof (:proof (principal/sign-principal-proof (assoc (:signer pqc-owner) :context :tx)
                                                            (crypto/canonical-signing-bytes i-tup) prov))
            r-iss (vault/issue-vault-spend-dac
                   st-rot {:dac-id "dac-rot" :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                           :max-per-epoch-bps 500 :issued-epoch 2 :expires-epoch 100 :principal-proof i-proof})
            _ (is (true? (:ok? r-iss)) (pr-str (dissoc r-iss :state)))
            s-tup (vault/dac-spend-signing-tuple
                   {:network-uri net :network-genesis-cid "" :dac-id "dac-rot" :vault-id "v-hh2a"
                    :receiver (:pubkey-hex recip) :amount 100 :epoch 5 :nonce "rot-n1"})
            s-proof (:proof (principal/sign-principal-proof (assoc (:signer pqc-holder) :context :tx)
                                                            (crypto/canonical-signing-bytes s-tup) prov))
            r-sp (vault/spend-via-vault-dac
                  (:state r-iss) {:dac-id "dac-rot" :receiver (:pubkey-hex recip) :amount 100
                                  :epoch 5 :nonce "rot-n1" :principal-proof s-proof})
            _ (is (true? (:ok? r-sp)) (pr-str (dissoc r-sp :state)))
            v-tup (vault/dac-revoke-signing-tuple {:network-uri net :network-genesis-cid "" :dac-id "dac-rot" :vault-id "v-hh2a"})
            v-proof (:proof (principal/sign-principal-proof (assoc (:signer pqc-owner) :context :tx)
                                                            (crypto/canonical-signing-bytes v-tup) prov))
            r-rev (vault/revoke-vault-spend-dac (:state r-sp) {:dac-id "dac-rot" :principal-proof v-proof})]
        (is (true? (:ok? r-rev)) (pr-str (dissoc r-rev :state)))))

    (testing "Item 3c: hub/economy hex-normalizes :principal-proof for :mldsa65, :hybrid, and :multisig-mldsa65 on draw/issue/revoke"
      (let [h-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)} {:subnet-id net})
                     (assoc :principal-id (:pid pqc-holder)))
            draw-mldsa (hub-econ/build-faucet-vault-draw
                        h-st {:dac-id "dac-p1" :vault-id "v-hh2a" :recip-pk (:pubkey-hex recip) :amount 50
                              :nonce "draw-1" :holder-priv (:privkey-bytes holder) :privkey-bytes (:privkey-bytes holder)
                              :opts {:pqc-signer (:signer pqc-holder) :dsa-provider prov}})
            hyb-signer {:signer-alg :hybrid-ed25519-mldsa65
                        :signer-pk {:ed25519-pk (:pubkey-hex holder) :mldsa65-pk (:pk pqc-holder)}
                        :signer-sk {:ed25519-sk (:privkey-bytes holder) :mldsa65-sk (:sk pqc-holder)}}
            draw-hyb (hub-econ/build-faucet-vault-draw
                      h-st {:dac-id "dac-p2" :vault-id "v-hh2a" :recip-pk (:pubkey-hex recip) :amount 50
                            :nonce "draw-2" :holder-priv (:privkey-bytes holder) :privkey-bytes (:privkey-bytes holder)
                            :opts {:pqc-signer hyb-signer :dsa-provider prov}})
            ms-signer {:signer-alg :multisig-mldsa65 :principal-id ms-pid
                       :multisig-descriptor ms-desc :member-signers [(:signer pqc-owner) (:signer pqc-m2)]}
            draw-ms (hub-econ/build-faucet-vault-draw
                     h-st {:dac-id "dac-p3" :vault-id "v-hh2a" :recip-pk (:pubkey-hex recip) :amount 50
                           :nonce "draw-3" :holder-priv (:privkey-bytes holder) :privkey-bytes (:privkey-bytes holder)
                           :opts {:pqc-signer ms-signer :dsa-provider prov}})
            iss-res (hub-econ/exec-spend-dac-issue
                     h-st {"cmd" "spend-dac-issue" "dac_id" "dac-p4" "vault_id" "v-hh2a"
                           "holder" (:pubkey-hex holder) "max_per_epoch_bps" 500 "ttl_epochs" 20}
                     (:privkey-bytes owner) {:pqc-signer (:signer pqc-owner) :dsa-provider prov})
            rev-res (hub-econ/exec-spend-dac-revoke
                     h-st {"cmd" "spend-dac-revoke" "dac_id" "dac-p4" "vault_id" "v-hh2a"}
                     (:privkey-bytes owner) {:pqc-signer (:signer pqc-owner) :dsa-provider prov})]
        (doseq [p [(get-in draw-mldsa [:payload :principal-proof])
                   (get-in draw-hyb [:payload :principal-proof])
                   (get-in draw-ms [:payload :principal-proof])
                   (get-in (first (:net-envelopes iss-res)) [:event :principal-proof])
                   (get-in (first (:net-envelopes rev-res)) [:event :principal-proof])]]
          (is (map? p))
          (is (not (str/includes? (pr-str p) "#object")) (str "Hex-normalized proof must not have #object: " (pr-str p))))))

    #?(:clj
       (testing "Item 1: Schema v3 :active-cutover fails closed with :diagnose and preserves INV-C1 when cell ops fail"
         (let [st-cut (assoc base-st :cell-shadow-mode :active-cutover :cells {} :cell-by-origin {})
               ;; 1a: direct-lock-cell failure in create-vault must NOT debit payer or violate INV-C1
               r-lock-fail (with-redefs [cell-shadow/direct-lock-cell (fn [_ _] {:ok? false :error :injected-lock-fail})]
                             (vault/create-vault st-cut {:vault-id "v-cut-1" :entity-uri "ent/1" :custody-bucket nil
                                                         :puzzle-hash ph :balance 50000 :created-epoch 1
                                                         :payer (:pubkey-hex owner) :signature c-sig}))
               ;; Create vault normally in :active-cutover
               c-tup2 (vault/vault-create-signing-tuple
                       {:network-uri net :network-genesis-cid "" :vault-id "v-cut-ok" :entity-uri "ent/1"
                        :custody-bucket nil :puzzle-hash ph :payer (:pubkey-hex owner) :balance 50000 :created-epoch 1})
               c-sig2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) c-tup2))
               st-cut1 (:state (vault/create-vault st-cut {:vault-id "v-cut-ok" :entity-uri "ent/1" :custody-bucket nil
                                                           :puzzle-hash ph :balance 50000 :created-epoch 1
                                                           :payer (:pubkey-hex owner) :signature c-sig2}))
               i-tup2 (vault/dac-issue-signing-tuple
                       {:network-uri net :network-genesis-cid "" :dac-id "dac-cut" :vault-id "v-cut-ok"
                        :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100})
               i-sig2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) i-tup2))
               st-cut2 (:state (vault/issue-vault-spend-dac
                                st-cut1 {:dac-id "dac-cut" :vault-id "v-cut-ok" :holder-pubkey (:pubkey-hex holder)
                                         :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100
                                         :signer-pubkey (:pubkey-hex owner) :signature i-sig2}))
               s-tup2 (vault/dac-spend-signing-tuple
                       {:network-uri net :network-genesis-cid "" :dac-id "dac-cut" :vault-id "v-cut-ok"
                        :receiver (:pubkey-hex recip) :amount 100 :epoch 10 :nonce "cut-n1"})
               s-sig2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes holder) s-tup2))
               ;; 1b: direct-relock-cell failure in spend-via-vault-dac must fail closed & preserve INV-C1
               r-relock-fail (with-redefs [cell-shadow/direct-relock-cell (fn [_ _] {:ok? false :error :injected-relock-fail})]
                               (vault/spend-via-vault-dac
                                st-cut2 {:dac-id "dac-cut" :receiver (:pubkey-hex recip) :amount 100
                                         :epoch 10 :nonce "cut-n1" :signature s-sig2}))]
           (is (false? (:ok? r-lock-fail)))
           (is (seq (:effects r-lock-fail)))
           (is (= 100000 (get-in (:state r-lock-fail) [:ledger (:pubkey-hex owner) :balance])))
           (is (true? (:ok? (vault/verify-8-bucket-conservation (:state r-lock-fail)))))
           (is (false? (:ok? r-relock-fail)))
           (is (seq (:effects r-relock-fail)))
           (is (nil? (get-in (:state r-relock-fail) [:ledger (:pubkey-hex recip) :balance])))
           (is (true? (:ok? (vault/verify-8-bucket-conservation (:state r-relock-fail))))))))))

(deftest gate-hh2b-vault-dac-l1-l2-l3-and-opt-in-test
  (let [prov (pqc/default-mldsa65-provider)
        owner (env2-h/gen-kp-hex)
        holder (env2-h/gen-kp-hex)
        recip (env2-h/gen-kp-hex)
        net "devnet.bitecho.org"
        ph (apply str (repeat 64 "d"))
        make-pqc (fn [label]
                   (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes label)))
                         pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                     {:pid pid :pk (:public-key kp) :sk (:private-key kp)
                      :pk-hex (basalt/bytes->hex (:public-key kp))
                      :sk-hex (basalt/bytes->hex (:private-key kp))
                      :signer {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)}}))
        pqc-owner (make-pqc "hh2b-owner")
        pqc-holder (make-pqc "hh2b-holder")
        pqc-m2 (make-pqc "hh2b-m2")
        ms-desc {:version 1 :threshold 2 :members (vec (sort [(:pid pqc-owner) (:pid pqc-m2)]))}
        ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
        hyb-pid (:principal-id (principal/derive-principal-id
                                :hybrid-ed25519-mldsa65
                                {:ed25519-pk (:pubkey-hex holder) :mldsa65-pk (:pk pqc-holder)}))
        base-st (vault/init-vaults-state
                 {:network-uri net
                  :total-minted 100000
                  :ledger {(:pubkey-hex owner) {:balance 100000 :seq 0 :deps []}}})
        c-tup (vault/vault-create-signing-tuple
               {:network-uri net :network-genesis-cid "" :vault-id "v-hh2b" :entity-uri "ent/2b"
                :custody-bucket nil :puzzle-hash ph :payer (:pubkey-hex owner) :balance 50000 :created-epoch 1})
        c-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) c-tup))
        st1 (:state (vault/create-vault base-st {:vault-id "v-hh2b" :entity-uri "ent/2b" :custody-bucket nil
                                                 :puzzle-hash ph :balance 50000 :created-epoch 1
                                                 :payer (:pubkey-hex owner) :signature c-sig}))]

    (testing "L1: build-pqc-vault-proof normalizes string-keyed JSON pqc_opts (snake_case & kebab-case) for 0x03, Hybrid, and 0x04"
      (let [h-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)} {:subnet-id net})
                     (assoc :epoch 10))
            ;; 0x03 via JSON snake_case flat keys ("principal_id", "sig_alg", "public_key", "mldsa65_sig_priv")
            r-03-snake (hub-econ/exec-spend-dac-spend
                        h-st {"cmd" "spend-dac-spend" "dac_id" "dac-l1-03" "vault_id" "v-hh2b"
                              "to" (:pubkey-hex recip) "amount" 100 "nonce" "l1-n1"
                              "pqc_opts" {"principal_id" (:pid pqc-holder)
                                          "sig_alg" "mldsa65"
                                          "public_key" (:pk-hex pqc-holder)
                                          "mldsa65_sig_priv" (:sk-hex pqc-holder)}}
                        (:privkey-bytes holder))
            ;; 0x03 via JSON kebab-case pqc-signer
            r-03-kebab (hub-econ/exec-spend-dac-issue
                        h-st {"cmd" "spend-dac-issue" "dac_id" "dac-l1-03k" "vault_id" "v-hh2b"
                              "holder" (:pid pqc-holder) "max_per_epoch_bps" 500 "ttl_epochs" 20
                              "pqc-opts" {"pqc-signer" {"signer-alg" "mldsa65"
                                                        "signer-pk" (:pk-hex pqc-owner)
                                                        "signer-sk" (:sk-hex pqc-owner)}}}
                        (:privkey-bytes owner))
            ;; Hybrid via JSON snake_case flat keys ("ed25519_sig_priv", "mldsa65_sig_priv")
            r-hyb-snake (hub-econ/exec-spend-dac-spend
                         h-st {"cmd" "spend-dac-spend" "dac_id" "dac-l1-hyb" "vault_id" "v-hh2b"
                               "to" (:pubkey-hex recip) "amount" 100 "nonce" "l1-n2"
                               "pqc_opts" {"principal_id" hyb-pid
                                           "sig_alg" "hybrid_ed25519_mldsa65"
                                           "public_key" (:pk-hex pqc-holder)
                                           "ed25519_sig_priv" (basalt/bytes->hex (:privkey-bytes holder))
                                           "mldsa65_sig_priv" (:sk-hex pqc-holder)}}
                         (:privkey-bytes holder))
            ;; 0x04 multisig via JSON snake_case nested pqc_signer + multisig_descriptor + member_signers
            r-04-snake (hub-econ/exec-spend-dac-revoke
                        h-st {"cmd" "spend-dac-revoke" "dac_id" "dac-l1-04" "vault_id" "v-hh2b"
                              "pqc_opts" {"pqc_signer"
                                          {"signer_alg" "multisig_mldsa65"
                                           "principal_id" ms-pid
                                           "multisig_descriptor" {"version" 1 "threshold" 2
                                                                  "members" (:members ms-desc)}
                                           "member_signers" [{"signer_alg" "mldsa65"
                                                              "signer_pk" (:pk-hex pqc-owner)
                                                              "signer_sk" (:sk-hex pqc-owner)}
                                                             {"signer_alg" "mldsa65"
                                                              "signer_pk" (:pk-hex pqc-m2)
                                                              "signer_sk" (:sk-hex pqc-m2)}]}}}
                        (:privkey-bytes owner))
            p-03 (get-in (first (:net-envelopes r-03-snake)) [:event :principal-proof])
            p-03k (get-in (first (:net-envelopes r-03-kebab)) [:event :principal-proof])
            p-hyb (get-in (first (:net-envelopes r-hyb-snake)) [:event :principal-proof])
            p-04 (get-in (first (:net-envelopes r-04-snake)) [:event :principal-proof])]
        (is (= :mldsa65 (:signer-alg p-03)) (pr-str p-03))
        (is (= (:pid pqc-holder) (:principal-id p-03)))
        (is (= :mldsa65 (:signer-alg p-03k)) (pr-str p-03k))
        (is (= (:pid pqc-owner) (:principal-id p-03k)))
        (is (= :hybrid-ed25519-mldsa65 (:signer-alg p-hyb)) (pr-str p-hyb))
        (is (= hyb-pid (:principal-id p-hyb)))
        (is (= :multisig-mldsa65 (:signer-alg p-04)) (pr-str p-04))
        (is (= ms-pid (:principal-id p-04)))
        (is (= 2 (count (:member-proofs p-04))))
        ;; Generative parity: keyword-keyed vs snake_case string-keyed vs kebab-case string-keyed
        ;; all produce proofs accepted by vault/spend-via-vault-dac under :require-pqc-identity?
        (let [st-v (assoc st1
                          :require-pqc-identity? true
                          :vault-spend-dacs {"dac-l1-gen" {:dac-id "dac-l1-gen" :vault-id "v-hh2b"
                                                           :holder-pubkey (:pid pqc-holder)
                                                           :max-per-epoch-bps 5000
                                                           :issued-epoch 1 :expires-epoch 100
                                                           :epoch-spent {} :revoked? false}})
              prop-res (tc/quick-check
                        10
                        (prop/for-all [amt (gen/choose 10 100)
                                       ep (gen/choose 2 50)
                                       style (gen/elements [:kw :snake :kebab])]
                                      (let [nonce (str "l1-" (name style) "-" ep "-" amt)
                                            pqc-opts (case style
                                                       :kw {:pqc-signer (:signer pqc-holder)}
                                                       :snake {"pqc_signer" {"signer_alg" "mldsa65"
                                                                             "signer_pk" (:pk-hex pqc-holder)
                                                                             "signer_sk" (:sk-hex pqc-holder)}}
                                                       :kebab {"pqc-signer" {"signer-alg" "mldsa65"
                                                                             "signer-pk" (:pk-hex pqc-holder)
                                                                             "signer-sk" (:sk-hex pqc-holder)}})
                                            cmd (cond-> {"cmd" "spend-dac-spend" "dac_id" "dac-l1-gen"
                                                         "vault_id" "v-hh2b" "to" (:pubkey-hex recip)
                                                         "amount" amt "nonce" nonce}
                                                  (= style :snake) (assoc "pqc_opts" pqc-opts)
                                                  (= style :kebab) (assoc "pqc-opts" pqc-opts))
                                            r-cmd (hub-econ/exec-spend-dac-spend
                                                   (assoc h-st :epoch ep) cmd (:privkey-bytes holder)
                                                   (when (= style :kw) pqc-opts))
                                            ev (get-in (first (:net-envelopes r-cmd)) [:event])
                                            v-res (vault/spend-via-vault-dac st-v ev)]
                                        (and (true? (:ok? v-res))
                                             (= :mldsa65 (get-in ev [:principal-proof :signer-alg]))))))]
          (is (:pass? prop-res) (pr-str prop-res)))))

    (testing "L2: :used-nonces is pruned on epoch advance, blocks same-epoch replay, and stays compatible with legacy sets"
      (let [i-tup (vault/dac-issue-signing-tuple
                   {:network-uri net :network-genesis-cid "" :dac-id "dac-l2" :vault-id "v-hh2b"
                    :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 5000 :issued-epoch 1 :expires-epoch 200})
            i-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) i-tup))
            st2 (:state (vault/issue-vault-spend-dac
                         st1 {:dac-id "dac-l2" :vault-id "v-hh2b" :holder-pubkey (:pubkey-hex holder)
                              :max-per-epoch-bps 5000 :issued-epoch 1 :expires-epoch 200
                              :signer-pubkey (:pubkey-hex owner) :signature i-sig}))
            spend-at (fn [st ep n]
                       (let [t (vault/dac-spend-signing-tuple
                                {:network-uri net :network-genesis-cid "" :dac-id "dac-l2" :vault-id "v-hh2b"
                                 :receiver (:pubkey-hex recip) :amount 10 :epoch ep :nonce n})
                             s (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes holder) t))]
                         (vault/spend-via-vault-dac st {:dac-id "dac-l2" :receiver (:pubkey-hex recip)
                                                        :amount 10 :epoch ep :nonce n :signature s})))
            prop-res (tc/quick-check
                      15
                      (prop/for-all [ep1 (gen/choose 2 30)
                                     delta (gen/choose 1 10)
                                     n1 (gen/fmap #(str "e1-" %) (gen/choose 1 500))
                                     n2 (gen/fmap #(str "e2-" %) (gen/choose 1 500))]
                                    (let [ep2 (+ ep1 delta)
                                          r1 (spend-at st2 ep1 n1)
                                          r-rep (spend-at (:state r1) ep1 n1)
                                          r2 (spend-at (:state r1) ep2 n2)
                                          un2 (get-in (:state r2) [:vault-spend-dacs "dac-l2" :used-nonces])
                                          ;; Also check apply-bootstrap-sunset prunes on epoch advance
                                          sunset-st (:state (vault/apply-bootstrap-sunset (:state r2) (inc ep2)))
                                          un3 (get-in sunset-st [:vault-spend-dacs "dac-l2" :used-nonces])]
                                      (and (true? (:ok? r1))
                                           (false? (:ok? r-rep))
                                           (= :vault-dac-nonce-replay (:error r-rep))
                                           (true? (:ok? r2))
                                           (map? un2)
                                           (not (contains? un2 n1))
                                           (contains? un2 n2)
                                           (= 1 (count un2))
                                           (empty? un3)))))]
        (is (:pass? prop-res) (pr-str prop-res))
        ;; Legacy set compatibility: existing #{legacy-n} still rejects replay and migrates cleanly
        (let [st-leg (assoc-in st2 [:vault-spend-dacs "dac-l2" :used-nonces] #{"legacy-n1"})
              r-leg-rep (spend-at st-leg 10 "legacy-n1")
              r-leg-ok (spend-at st-leg 10 "fresh-n1")
              r-leg-rep2 (spend-at (:state r-leg-ok) 10 "legacy-n1")
              r-leg-next (spend-at (:state r-leg-ok) 11 "next-ep-n1")
              un-next (get-in (:state r-leg-next) [:vault-spend-dacs "dac-l2" :used-nonces])]
          (is (false? (:ok? r-leg-rep)))
          (is (= :vault-dac-nonce-replay (:error r-leg-rep)))
          (is (true? (:ok? r-leg-ok)))
          (is (false? (:ok? r-leg-rep2)) "Legacy nonce must remain protected in same epoch after migration")
          (is (true? (:ok? r-leg-next)))
          (is (= {"next-ep-n1" 11} un-next)))))

    (testing "L3: :vault-spend-dac-spend requires non-blank string :nonce when :require-pqc-identity? or PQC proof is active"
      (let [st-pqc (assoc st1
                          :require-pqc-identity? true
                          :vault-spend-dacs {"dac-l3" {:dac-id "dac-l3" :vault-id "v-hh2b"
                                                       :holder-pubkey (:pid pqc-holder)
                                                       :max-per-epoch-bps 5000
                                                       :issued-epoch 1 :expires-epoch 100
                                                       :epoch-spent {} :revoked? false}})
            prop-res (tc/quick-check
                      12
                      (prop/for-all [bad-nonce (gen/elements [nil "" "   " 42])
                                     good-nonce (gen/fmap #(str "pqc-n-" %) (gen/choose 1 999))]
                                    (let [t-bad (vault/dac-spend-signing-tuple
                                                 {:network-uri net :network-genesis-cid "" :dac-id "dac-l3" :vault-id "v-hh2b"
                                                  :receiver (:pubkey-hex recip) :amount 50 :epoch 10 :nonce bad-nonce})
                                          p-bad (:proof (principal/sign-principal-proof
                                                         (assoc (:signer pqc-holder) :context :tx)
                                                         (crypto/canonical-signing-bytes t-bad) prov))
                                          r-bad (vault/spend-via-vault-dac
                                                 st-pqc {:dac-id "dac-l3" :receiver (:pubkey-hex recip) :amount 50
                                                         :epoch 10 :nonce bad-nonce :principal-proof p-bad})
                                          t-ok (vault/dac-spend-signing-tuple
                                                {:network-uri net :network-genesis-cid "" :dac-id "dac-l3" :vault-id "v-hh2b"
                                                 :receiver (:pubkey-hex recip) :amount 50 :epoch 10 :nonce good-nonce})
                                          p-ok (:proof (principal/sign-principal-proof
                                                        (assoc (:signer pqc-holder) :context :tx)
                                                        (crypto/canonical-signing-bytes t-ok) prov))
                                          r-ok (vault/spend-via-vault-dac
                                                st-pqc {:dac-id "dac-l3" :receiver (:pubkey-hex recip) :amount 50
                                                        :epoch 10 :nonce good-nonce :principal-proof p-ok})
                                          r-rep (vault/spend-via-vault-dac
                                                 (:state r-ok) {:dac-id "dac-l3" :receiver (:pubkey-hex recip) :amount 50
                                                                :epoch 10 :nonce good-nonce :principal-proof p-ok})]
                                      (and (false? (:ok? r-bad))
                                           (= :vault-spend-dac-missing-nonce (:error r-bad))
                                           (seq (:effects r-bad))
                                           (true? (:ok? r-ok))
                                           (false? (:ok? r-rep))
                                           (= :vault-dac-nonce-replay (:error r-rep))))))]
        (is (:pass? prop-res) (pr-str prop-res))))

    #?(:clj
       (testing "Ops Opt-In: run-infra-node.sh & run-validator-node.sh support default-OFF BITECHO_ENABLE_VAULT_DAC_ISSUANCE"
         (let [infra-sh (slurp "scripts/run-infra-node.sh")
               val-sh (slurp "scripts/run-validator-node.sh")]
           (doseq [[label src] [["run-infra-node.sh" infra-sh] ["run-validator-node.sh" val-sh]]]
             (is (str/includes? src "BITECHO_ENABLE_VAULT_DAC_ISSUANCE:-false")
                 (str label " must default BITECHO_ENABLE_VAULT_DAC_ISSUANCE to false"))
             (is (str/includes? src "--enable-vault-dac-issuance")
                 (str label " must pass --enable-vault-dac-issuance when opted in"))
             (is (str/includes? src "BITECHO_ENABLE_PLUGIN_RPC:-false")
                 (str label " must default BITECHO_ENABLE_PLUGIN_RPC to false"))
             (is (str/includes? src "BITECHO_PLUGIN_ALLOW_DESCRIBE:-false")
                 (str label " must default BITECHO_PLUGIN_ALLOW_DESCRIBE to false"))
             (is (str/includes? src "BITECHO_ENABLE_PEER_DEVOPS_ADMIN:-false")
                 (str label " must default BITECHO_ENABLE_PEER_DEVOPS_ADMIN to false"))
             (is (str/includes? src "--enable-peer-devops-admin")
                 (str label " must pass --enable-peer-devops-admin when opted in"))))))))
