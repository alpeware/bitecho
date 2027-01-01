(ns bitecho.faucet-claim-cli-test
  "Strict TDD generative & E2E tests for the native `faucet-claim` CLI verb (BIP-038 onboarding DX):
   - Pure Sans-IO `faucet/build-spend-dac-claim-request` verified directly against `faucet/reduce-faucet-spend-dac-issue`
   - Fail-closed validation with counted `:diagnose` effects (Rule 5)
   - CLI parsing, desugaring (`ctl`), and flag inventory registration (`--faucet-url`, `--invite-code`) (Rule 6)
   - Pure `hub-sync/prepare-faucet-claim` and `hub-sync/commit-faucet-claim-outcome`
   - Live JVM HTTP E2E `light-node/handle-jvm-faucet-claim!` against `http-shell/handle-faucet-endpoint`."
  (:require    [bitecho.config.flags :as config-flags]
               [bitecho.core.protocol.faucet :as faucet]
               [bitecho.crypto :as crypto]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.persistence :as hub-pers]
               [bitecho.hub.sync :as hub-sync]
               [bitecho.light-node.cli :as cli]
               [bitecho.light-node.conn :as light-rt]
               [bitecho.shell.http :as http-shell]
               [bitecho.shell.light-node :as light-node]
               [bitecho.test-envelope-helpers :as env2-h]
               [clojure.string :as str]
               [clojure.test :refer [deftest is testing]]
               [clojure.test.check.clojure-test :refer [defspec]]
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.net InetSocketAddress]))

(defn- start-test-faucet-http-server
  [faucet-atom config]
  (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        port (.getPort (.getAddress srv))]
    (.createContext srv "/faucet/v1/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [uri (.getRequestURI ex)
                              req {:request/method (keyword (.getRequestMethod ex))
                                   :request/uri {:path (.getPath uri)
                                                 :query (.getRawQuery uri)}
                                   :request/remote-ip "127.0.0.1"}]
                          (http-shell/handle-faucet-endpoint ex req faucet-atom config nil nil)))))
    (.start srv)
    {:port port :stop! #(.stop srv 0)}))

(defspec ^{:doc "Pure Sans-IO `faucet/issue-faucet-challenge` without `:rng`/`:nonce` is 100% deterministic for fixed `(state, net-uri, now-ms)` and strictly advances `:challenge-seq` with distinct 32-hex nonces."}
  prop-issue-faucet-challenge-deterministic-replay 25
  (prop/for-all [net-suffix (gen/not-empty gen/string-alphanumeric)
                 now-ms gen/nat
                 init-seq gen/nat]
                (let [net-uri (str "net-" net-suffix ".bitecho.org")
                      st0 (assoc (faucet/init-faucet-state) :challenge-seq init-seq)
                      r1a (faucet/issue-faucet-challenge st0 {:network-uri net-uri} now-ms)
                      r1b (faucet/issue-faucet-challenge st0 {:network-uri net-uri} now-ms)
                      r2 (faucet/issue-faucet-challenge (:state r1a) {:network-uri net-uri} now-ms)
                      n1 (get-in r1a [:challenge :nonce])
                      n2 (get-in r2 [:challenge :nonce])]
                  (and (= r1a r1b)
                       (string? n1)
                       (re-matches #"[0-9a-f]{32}" n1)
                       (= (inc init-seq) (get-in r1a [:state :challenge-seq]))
                       (= (+ init-seq 2) (get-in r2 [:state :challenge-seq]))
                       (not= n1 n2)))))

(defspec ^{:doc "Pure Sans-IO `faucet/build-spend-dac-claim-request` signs canonical v2 Fressian PoP accepted by `faucet/reduce-faucet-spend-dac-issue`."}
  prop-build-spend-dac-claim-request-accepted-by-faucet-reducer 25
  (prop/for-all [seed (gen/not-empty gen/string-alphanumeric)
                 invite-suffix (gen/not-empty gen/string-alphanumeric)
                 net-suffix (gen/not-empty gen/string-alphanumeric)]
                (let [faucet-kp (crypto/generate-keypair (str "fc-faucet-" seed))
                      holder-kp (crypto/generate-keypair (str "fc-holder-" seed))
                      faucet-pk (env2-h/kp->pk-hex faucet-kp)
                      holder-pk (env2-h/kp->pk-hex holder-kp)
                      net-uri (str "net-" (str/lower-case net-suffix) ".bitecho.org")
                      invite-code (str "INV-" invite-suffix)
                      f-st0 (faucet/init-faucet-state
                             {:network-uri net-uri
                              :network-genesis-cid "abcd"
                              :spend-dac-endpoint-enabled? true
                              :faucet-vault-id "v-prop-faucet"
                              :treasury-pubkey faucet-pk
                              :treasury-privkey (:private faucet-kp)})
                      f-st1 (:state (faucet/register-faucet-invite f-st0 {:invite-code invite-code :expires-epoch 1000}))
                      ch-res (faucet/issue-faucet-challenge f-st1 {:network-uri net-uri} 1000)
                      nonce (hub-sync/extract-challenge-nonce {"challenge" {"nonce" (or (get-in ch-res [:challenge :nonce]) (:nonce ch-res))}})
                      req-res (hub-sync/build-spend-dac-claim-request
                               {:holder-privkey (:private holder-kp)
                                :holder-pubkey holder-pk
                                :network-uri net-uri
                                :nonce nonce
                                :invite-code invite-code})
                      body (:body req-res)
                      issue-res (faucet/reduce-faucet-spend-dac-issue
                                 (:state ch-res)
                                 {:nonce (get body "nonce")
                                  :network-uri (get body "network_uri")
                                  :holder-pubkey (get body "holder_pubkey")
                                  :holder-pop-sig (get body "holder_pop_sig")
                                  :invite-code (get body "invite_code")
                                  :epoch 10}
                                 2000)]
                  (and (true? (:ok? req-res))
                       (= nonce (get body "nonce"))
                       (= holder-pk (get body "holder_pubkey"))
                       (true? (:ok? issue-res))
                       (= holder-pk (:holder issue-res))
                       (map? (:signed-spend-dac issue-res))))))

(defspec ^{:doc "Pure Sans-IO `faucet/build-spend-dac-claim-request` fails closed with counted `:diagnose` effect on missing/invalid inputs (Rule 5)."}
  prop-build-spend-dac-claim-request-fails-closed-on-invalid-inputs 25
  (prop/for-all [bad-case (gen/elements [:missing-invite :blank-nonce :nil-privkey :bad-pubkey])]
                (let [holder-kp (crypto/generate-keypair "fc-bad-case")
                      holder-pk (env2-h/kp->pk-hex holder-kp)
                      base {:holder-privkey (:private holder-kp)
                            :holder-pubkey holder-pk
                            :network-uri "devnet.bitecho.org"
                            :nonce "nonce-123"
                            :invite-code "INV-OK"}
                      req (case bad-case
                            :missing-invite (assoc base :invite-code "   ")
                            :blank-nonce (assoc base :nonce "")
                            :nil-privkey (assoc base :holder-privkey nil)
                            :bad-pubkey (assoc base :holder-pubkey "not-a-pubkey"))
                      res (hub-sync/build-spend-dac-claim-request req)]
                  (and (false? (:ok? res))
                       (keyword? (:error res))
                       (some #(= :fx/diagnose (:fx/type %)) (:effects res))))))

(deftest test-cli-parse-faucet-claim-verb-and-flags
  (testing "faucet-claim parses flags, desugars cleanly to ctl, and registers --faucet-url / --invite-code in inventory"
    (let [parsed (cli/parse-cli-command
                  "faucet-claim --invite-code TRIAL-999 --faucet-url https://faucet.ingress.bitecho.org --subnet-id devnet.bitecho.org")
          cmd-map (:cmd-map parsed)
          desugared (cli/desugar-cli-cmd-map cmd-map)
          known-flags (set cli/known-command-flags)
          reg-flags (set (map :flag config-flags/flag-registry))
          cls (light-rt/classify-command-execution "faucet-claim" cmd-map {} nil)]
      (is (and (true? (:ok? parsed))
               (= "faucet-claim" (get cmd-map "cmd"))
               (= "TRIAL-999" (get cmd-map "invite_code"))
               (= "https://faucet.ingress.bitecho.org" (get cmd-map "faucet_url"))
               (= "devnet.bitecho.org" (get cmd-map "subnet_id"))
               (= "ctl" (get desugared "canonical_cmd"))
               (= "faucet-claim" (get desugared "cmd"))
               (contains? cli/all-recognized-cli-verbs-set "faucet-claim")
               (= 13 (count cli/canonical-cli-verbs))
               (contains? known-flags "--faucet-url")
               (contains? known-flags "--invite-code")
               (contains? reg-flags "--faucet-url")
               (contains? reg-flags "--invite-code")))
      (is (true? (:faucet-claim-verb? cls))))))

(deftest test-prepare-and-commit-faucet-claim-lifecycle
  (testing "prepare-faucet-claim validates & defaults URL; commit-faucet-claim-outcome records success or counted failure"
    (let [kp (crypto/generate-keypair "fc-prep")
          pk (env2-h/kp->pk-hex kp)
          st0 (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "devnet.bitecho.org"})
          bad-missing (hub-sync/prepare-faucet-claim st0 {"cmd" "faucet-claim"})
          bad-url (hub-sync/prepare-faucet-claim st0 {"cmd" "faucet-claim"
                                                      "invite_code" "INV-1"
                                                      "faucet_url" "ftp://evil.example"})
          ok-prep (hub-sync/prepare-faucet-claim st0 {"cmd" "faucet-claim"
                                                      "invite_code" "INV-1"})]
      (is (and (false? (:ok? bad-missing))
               (= 1 (get-in bad-missing [:state :diagnostics :faucet-claim-invalid-request]))
               (some #(= :fx/diagnose (:fx/type %)) (:effects bad-missing))
               (false? (:ok? bad-url))
               (= 1 (get-in bad-url [:state :diagnostics :faucet-claim-invalid-request]))
               (true? (:ok? ok-prep))
               (= "https://faucet.ingress.bitecho.org/faucet/v1/challenge" (:challenge-url ok-prep))
               (= "https://faucet.ingress.bitecho.org/faucet/v1/spend-dac" (:spend-dac-url ok-prep))))
      (let [fail-commit (hub-sync/commit-faucet-claim-outcome
                         st0 ok-prep {:ok? false :stage :spend-dac :status 403 :error "invalid-invite-code"})
            ok-commit (hub-sync/commit-faucet-claim-outcome
                       st0 ok-prep {:ok? true
                                    :status 200
                                    :parsed {"ok" true
                                             "dac_id" "dac-001"
                                             "vault_id" "v-faucet"
                                             "cap" 25000
                                             "holder" pk
                                             "spend_dac" {"dac_id" "dac-001" "holder" pk}}})]
        (is (and (false? (hub-common/fx-reply fail-commit "ok"))
                 (false? (hub-common/fx-reply fail-commit "claimed"))
                 (= 403 (hub-common/fx-reply fail-commit "http_status"))
                 (= 1 (get-in fail-commit [:state :diagnostics :faucet-claim-failed]))
                 (some #(= :fx/diagnose (:fx/type %)) (:effects fail-commit))
                 (true? (hub-common/fx-reply ok-commit "ok"))
                 (true? (hub-common/fx-reply ok-commit "claimed"))
                 (= "dac-001" (hub-common/fx-reply ok-commit "dac_id"))
                 (= "v-faucet" (hub-common/fx-reply ok-commit "vault_id"))))
        (is (map? (get-in ok-commit [:state :faucet-spend-dacs "dac-001"])))))))

(deftest test-jvm-handle-faucet-claim-e2e-against-live-http-faucet
  (testing "JVM handle-jvm-faucet-claim! claims single-use Spend-DAC over live HTTP and fails closed on replay"
    (let [faucet-kp (crypto/generate-keypair "fc-e2e-faucet")
          holder-kp (crypto/generate-keypair "fc-e2e-holder")
          faucet-pk (env2-h/kp->pk-hex faucet-kp)
          holder-pk (env2-h/kp->pk-hex holder-kp)
          f-st0 (faucet/init-faucet-state
                 {:network-uri "devnet.bitecho.org"
                  :network-genesis-cid "abcd"
                  :spend-dac-endpoint-enabled? true
                  :faucet-vault-id "v-e2e-faucet"
                  :treasury-pubkey faucet-pk
                  :treasury-privkey (:private faucet-kp)})
          f-st1 (:state (faucet/register-faucet-invite f-st0 {:invite-code "E2E-INVITE-42" :expires-epoch 1000}))
          f-atom (atom f-st1)
          srv (start-test-faucet-http-server f-atom {:network-uri "devnet.bitecho.org"})]
      (try
        (let [base-url (str "http://127.0.0.1:" (:port srv))
              state-atom (atom (hub-pers/init-light-state {:pubkey-hex holder-pk} {:subnet-id "devnet.bitecho.org"}))
              identity {:pubkey-hex holder-pk :privkey-bytes (:private holder-kp)}
              cmd-map {"cmd" "faucet-claim"
                       "faucet_url" base-url
                       "invite_code" "E2E-INVITE-42"
                       "subnet_id" "devnet.bitecho.org"}
              res1 (light-node/handle-jvm-faucet-claim! cmd-map state-atom identity)
              res2 (light-node/handle-jvm-faucet-claim! cmd-map state-atom identity)]
          (is (and (true? (hub-common/fx-reply res1 "ok"))
                   (true? (hub-common/fx-reply res1 "claimed"))
                   (= holder-pk (hub-common/fx-reply res1 "holder_pubkey"))
                   (= "v-e2e-faucet" (hub-common/fx-reply res1 "vault_id"))
                   (string? (hub-common/fx-reply res1 "dac_id"))
                   (false? (hub-common/fx-reply res2 "ok"))
                   (false? (hub-common/fx-reply res2 "claimed"))))
          (is (= 1 (get-in @state-atom [:diagnostics :faucet-claim-failed]))))
        (finally
          ((:stop! srv)))))))
