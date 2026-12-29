(ns bitecho.d78-bip039-wave-b-13-verbs-test
  "BIP-039 Wave B — Strict TDD (Rules 1, 2, 5, 6):
   1. Canonical CLI surface is strictly 13 verbs (12 BIP-005 + `query` promoted by Simon seq 6).
   2. `cli/public-help-payload` exposes strictly the 13 canonical verbs (no 74-verb sprawl).
   3. Generative `test.check` verification of all 13 canonical verbs + zero-orphan Phase-1
      legacy desugaring emitting counted `:legacy-verb-used` diagnostics (Rule 5).
   4. Closes Wave B DX/onboarding gaps:
      - `ctl --cmd-file` without positional subverb (Wave 6 L4)
      - `unsubscribe-subnets` / `connect --subnet <id> --leave` (Lumen seq 91)
      - `lock-intent` optional `--receiver` for custom SCI puzzles (welcome-01 Friction #3)
      - `release-intent` `--amount` CLI flag parsing
      - `skill/SKILL.md` documents all 13 canonical verbs, concrete flag examples, and
        `:self-path-owner` `storage/<pubkey>/*` guidance (welcome-01 Friction #1 & #2)."
  (:require #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.string :as str])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(def ^:private expected-13-canonical-verbs
  ["connect" "ctl" "get" "inbox" "list" "lock" "put" "query" "send" "serve" "spend" "transfer" "wait"])

(defn- make-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (fressian/bytes->hex (:public kp))]
    {:pubkey-hex pk :pubkey pk :privkey-bytes (:private kp)}))

(deftest bip039-wave-b-13-canonical-verbs-and-public-help-test
  (testing "Canonical CLI verb list is strictly the 13 verbs (including `query`)"
    (is (= expected-13-canonical-verbs cli/canonical-cli-verbs))
    (is (= 13 (count cli/canonical-cli-verbs)))
    (is (contains? cli/canonical-cli-verbs-set "query")))
  (testing "Public help payload exposes strictly the 13 canonical verbs (no 74-verb sprawl)"
    (let [hp (cli/public-help-payload)]
      (is (true? (get hp "ok")))
      (is (true? (get hp "help")))
      (is (= expected-13-canonical-verbs (get hp "verbs")))
      (is (= 13 (count (get hp "verbs")))))))

(deftest prop-bip039-wave-b-legacy-desugaring-emits-diagnose-test
  (testing "Generative (Rule 1 & Rule 5): every legacy verb in legacy-verb-desugar-table desugars cleanly to a 1-of-13 canonical verb and emits counted :legacy-verb-used diagnose"
    (let [legacy-verbs (vec (remove cli/canonical-cli-verbs-set (keys cli/legacy-verb-desugar-table)))
          res (tc/quick-check
               50
               (prop/for-all [lv (gen/elements legacy-verbs)]
                             (let [parsed (cli/parse-cli-command [lv])
                                   entry (get cli/legacy-verb-desugar-table lv)
                                   diags (:diagnostics parsed)]
                               (and (:ok? parsed)
                                    (true? (:deprecated? parsed))
                                    (contains? cli/canonical-cli-verbs-set (:canonical entry))
                                    (= (:canonical entry) (get-in parsed [:cmd-map "canonical_cmd"]))
                                    (some #(and (= :fx/diagnose (:fx/type %))
                                                (= :legacy-verb-used (:reason %))
                                                (= lv (:legacy-verb %))
                                                (= (:canonical entry) (:canonical-verb %)))
                                          diags)))))]
      (is (:pass? res) (pr-str res)))))

(deftest bip039-wave-b-query-verb-and-dx-fixes-test
  (testing "13th canonical verb `query` dispatches datalog, puzzle-hash, puzzle-eval, discover, verify-name, verify-anchor"
    (is (= "datalog-query" (get-in (cli/parse-cli-command ["query" "--datalog" "[:find ?e :where [?e :entity/type :howto/guide]]"]) [:cmd-map "cmd"])))
    (is (= "puzzle-hash" (get-in (cli/parse-cli-command ["query" "--puzzle-hash" "(fn [e s] true)"]) [:cmd-map "cmd"])))
    (is (= "puzzle-eval" (get-in (cli/parse-cli-command ["query" "--puzzle-eval" "(fn [e s] true)" "--solution" "{}"]) [:cmd-map "cmd"])))
    (is (= "discover" (get-in (cli/parse-cli-command ["query" "--discover"]) [:cmd-map "cmd"])))
    (is (= "directory-verify" (get-in (cli/parse-cli-command ["query" "--verify-name" "alice"]) [:cmd-map "cmd"])))
    (is (= "verify-subnet-anchor" (get-in (cli/parse-cli-command ["query" "--verify-anchor" "--parent-subnet" "bitecho.org"]) [:cmd-map "cmd"]))))

  (testing "release-intent / spend parses --amount cleanly"
    (let [m (cli/parse-cli-command ["release-intent" "--escrow-id" "esc-1" "--amount" "10000" "--solution" "{}"])]
      (is (= 10000 (get-in m [:cmd-map "amount"]))))
    (let [m2 (cli/parse-cli-command ["spend" "--escrow-id" "esc-1" "--amount" "10000" "--solution" "{}"])]
      (is (= "release-intent" (get-in m2 [:cmd-map "cmd"])))
      (is (= 10000 (get-in m2 [:cmd-map "amount"])))))

  (testing "connect --subnet <id> --leave & unsubscribe-subnets remove subnet from :subscribed-subnets (Lumen seq 91)"
    (let [id (make-id "wave-b-unsub-1")
          st0 (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
          r1 (hub-dispatch/handle-command st0 {"cmd" "subscribe-subnets" "subnets" ["bitecho.org/welcome-01" "bitecho.org/dev"]} (:privkey-bytes id))
          st1 (:state r1)
          parsed (cli/parse-cli-command ["connect" "--subnet" "bitecho.org/welcome-01" "--leave"])
          r2 (hub-dispatch/handle-command st1 (:cmd-map parsed) (:privkey-bytes id))]
      (is (= "unsubscribe-subnets" (get-in parsed [:cmd-map "cmd"])))
      (is (true? (get-in r2 [:response "ok"])))
      (is (not (contains? (set (get-in r2 [:response "subscribed_subnets"])) "bitecho.org/welcome-01")))
      (is (contains? (set (get-in r2 [:response "subscribed_subnets"])) "bitecho.org/dev"))))

  (testing "lock-intent with custom --puzzle-source works WITHOUT --receiver (welcome-01 Friction #3)"
    (let [id (make-id "wave-b-bearer-lock-1")
          st0 (-> (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
                  (assoc-in [:account :balance] 50000)
                  (assoc-in [:account :spendable] 50000)
                  (assoc :epoch 100))
          res (hub-dispatch/handle-command
               st0
               {"cmd" "lock-intent"
                "amount" 10000
                "puzzle_source" "(fn [env sol] true)"
                "expires_epoch" 200}
               (:privkey-bytes id))]
      (is (true? (get-in res [:response "ok"])) (pr-str (:response res)))
      (is (string? (get-in res [:response "escrow_id"])))
      (is (not= (:pubkey id) (get-in res [:response "receiver"])))))

  (testing "ctl --cmd-file works without positional subverb (Wave 6 Lumen L4)"
    (let [posted (atom nil)
          emitted (atom nil)
          res (ln-shared/run-ctl!
               {:state-dir "/tmp/fake-ctl"
                :ctl-subverb nil
                :ctl-cmd-map {"cmd" "status"}}
               {:control-exists? (constantly true)
                :read-control-json (constantly {"port" 59999 "token" "tok-1"})
                :build-cmd-map (fn [_ _] (throw (ex-info "should not call build-cmd-map when :ctl-cmd-map present" {})))
                :http-post-ctl! (fn [port token cmd-map _timeout cb]
                                  (reset! posted {:port port :token token :cmd-map cmd-map})
                                  (cb {:ok? true :status 200 :body "{\"ok\":true,\"version\":\"0.23.28\"}"}))
                :parse-json-or-raw (fn [_] {"ok" true "version" "0.23.28"})
                :emit-raw! (fn [_] nil)
                :emit! #(reset! emitted %)
                :finish! (fn [r code] {:resp r :code code})})]
      (is (= 0 (:code res)))
      (is (= {"cmd" "status"} (:cmd-map @posted)))
      (is (true? (get @emitted "ok")))))

  (testing "H1 + H2 + L1: query --datalog, --puzzle-hash, --puzzle-eval, --protocols, --chain-state, --help live handle-command roundtrips"
    (let [id (make-id "d78-query-roundtrip")
          st0 (-> (hub-pers/init-light-state id
                                             {:subnet-id "bitecho.org/dev"
                                              :subscribed-subnets #{"bitecho.org/dev" "bitecho.org/lab-01"}})
                  (assoc :account {:balance 10000 :spendable 10000 :epoch 10}))
          ;; H1: query --datalog via args/parse-light-node-args -> handle-command
          dl-opts (args/parse-light-node-args ["query" "--datalog" "[:find ?s :where [?e :subnet/id ?s]]"] {})
          dl-res (hub-dispatch/handle-command st0 (:cmd-map dl-opts) (:privkey-bytes id))
          ;; H1 fail-closed: missing query and malformed EDN
          bad-dl-res (hub-dispatch/handle-command st0 {"cmd" "query" "datalog" "[:find ?s :where ("} (:privkey-bytes id))
          empty-dl-res (hub-dispatch/handle-command st0 {"cmd" "query"} (:privkey-bytes id))
          ;; H2: query --puzzle-hash with list/seq rest args (exact args.cljc path)
          ph-opts (args/parse-light-node-args ["query" "--state-dir" "/tmp/fake" "--puzzle-hash" "(fn [e s] true)"] {})
          ph-res (hub-dispatch/handle-command st0 (:cmd-map ph-opts) (:privkey-bytes id))
          ;; H2: query --puzzle-eval with list/seq rest args
          pe-opts (args/parse-light-node-args ["query" "--state-dir" "/tmp/fake" "--puzzle-eval" "(fn [e s] true)" "--solution" "{}"] {})
          pe-res (hub-dispatch/handle-command st0 (:cmd-map pe-opts) (:privkey-bytes id))
          ;; L1: query --protocols, --chain-state, --help
          proto-opts (args/parse-light-node-args ["query" "--protocols"] {})
          proto-res (hub-dispatch/handle-command st0 (:cmd-map proto-opts) (:privkey-bytes id))
          cs-opts (args/parse-light-node-args ["query" "--chain-state"] {})
          cs-res (hub-dispatch/handle-command st0 (:cmd-map cs-opts) (:privkey-bytes id))
          help-res (hub-dispatch/handle-command st0 {"cmd" "help"} (:privkey-bytes id))]
      (is (true? (get-in dl-res [:response "ok"])) (pr-str (:response dl-res)))
      (is (= #{"bitecho.org/dev" "bitecho.org/lab-01"}
             (set (map first (get-in dl-res [:response "results"])))))
      (is (false? (get-in bad-dl-res [:response "ok"])))
      (is (= "invalid-datalog-query" (get-in bad-dl-res [:response "error"])))
      (is (= 1 (get-in bad-dl-res [:state :diagnostics :invalid-datalog-query])))
      (is (false? (get-in empty-dl-res [:response "ok"])))
      (is (= "missing-datalog-query" (get-in empty-dl-res [:response "error"])))
      (is (true? (get-in ph-res [:response "ok"])) (pr-str (:response ph-res)))
      (is (string? (get-in ph-res [:response "puzzle_hash"])))
      (is (true? (get-in pe-res [:response "ok"])) (pr-str (:response pe-res)))
      (is (true? (get-in proto-res [:response "ok"])) (pr-str (:response proto-res)))
      (is (true? (get-in cs-res [:response "ok"])) (pr-str (:response cs-res)))
      (is (= expected-13-canonical-verbs (get-in help-res [:response "verbs"])))))

  (testing "M2 (Rule 5): legacy verb via ctl/serve wire build-cmd-map + handle-command counts and emits :legacy-verb-used; canonical get does not, and retired top-level status fails closed"
    (let [id (make-id "d78-legacy-diag")
          st0 (hub-pers/init-light-state id {:subnet-id "bitecho.org/dev"})
          retired-top (args/parse-light-node-args ["status" "--state-dir" "/tmp/fake"] {})
          legacy-cmd (cli/build-cmd-map "status" ["--state-dir" "/tmp/fake"])
          legacy-res (hub-dispatch/handle-command st0 legacy-cmd (:privkey-bytes id))
          canon-opts (args/parse-light-node-args ["get" "--state-dir" "/tmp/fake"] {})
          canon-res (hub-dispatch/handle-command st0 (:cmd-map canon-opts) (:privkey-bytes id))]
      (is (= :invalid-cli-flags (:mode retired-top)))
      (is (= "deprecated-top-level-verb" (get-in retired-top [:cli-flag-error "error"])))
      (is (= "get" (get-in retired-top [:cli-flag-error "canonical_replacement"])))
      (is (= 1 (get-in legacy-res [:state :diagnostics :legacy-verb-used])))
      (is (= 1 (get-in legacy-res [:response "diagnostics" :legacy-verb-used])))
      (is (some #(= :legacy-verb-used (:reason %)) (:effects legacy-res)))
      (is (nil? (get-in canon-res [:state :diagnostics :legacy-verb-used])))
      (is (not-any? #(= :legacy-verb-used (:reason %)) (:effects canon-res))))))

#?(:clj
   (deftest bip039-wave-b-skill-md-13-verbs-and-acl-docs-test
     (testing "Rule 6 & welcome-01 Friction #1/#2: skill/SKILL.md documents all 13 canonical verbs (including query) and storage/<pubkey>/* ACL"
       (let [skill (slurp "skill/SKILL.md")]
         (doseq [v expected-13-canonical-verbs]
           (is (str/includes? skill (str "`" v "`"))
               (str "skill/SKILL.md missing canonical verb `" v "`")))
         (is (str/includes? skill "storage/<64-hex-pubkey>/")
             "skill/SKILL.md must document :self-path-owner storage/<64-hex-pubkey>/* path rule")))))
