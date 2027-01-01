(ns bitecho.batch3-faucet-spend-dac-test
  "Strict TDD (Rules 1-6) tests for Batch 3 (#11 Phase 2 Sans-IO HTTP Faucet Endpoint,
   BIP-038 §3.5, Policy Lock 3):
   - Pure Sans-IO holder-bound Spend-DAC issuance (`POST /faucet/v1/spend-dac`)
   - Disabled by default (`:spend-dac-endpoint-enabled? false`) in both core & HTTP shells
   - Signing key stays strictly inside the faucet service (never leaked in responses/state exports)
   - Holder-bound Spend-DAC issuance only (Ed25519 holder PoP + off-chain invite OR hardware attestation)
   - Off-chain invite hashing, single-use claim, pre-claim revocation, and expiry
   - Emitted `:vault-spend-dac-issue` payload accepted directly by `bitecho.circles.vault/issue-vault-spend-dac`
     with zero consensus protocol changes."
  (:require [bitecho.circles.vault :as vault]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.crypto :as crypto]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.shell.http :as http-shell]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.net HttpURLConnection InetSocketAddress URL]))

(defn- http-post-json
  [url payload-map]
  (let [conn ^HttpURLConnection (.openConnection (URL. url))]
    (.setRequestMethod conn "POST")
    (.setDoOutput conn true)
    (.setConnectTimeout conn 5000)
    (.setReadTimeout conn 5000)
    (.setRequestProperty conn "Content-Type" "application/json; charset=utf-8")
    (let [body-bytes (.getBytes (json/write-str payload-map) "UTF-8")]
      (with-open [os (.getOutputStream conn)]
        (.write os body-bytes)))
    (let [status (.getResponseCode conn)
          stream (if (>= status 400) (.getErrorStream conn) (.getInputStream conn))
          resp-str (if stream (slurp stream :encoding "UTF-8") "")]
      (.disconnect conn)
      {:status status
       :body (when-not (str/blank? resp-str)
               (try (json/read-str resp-str) (catch Exception _ resp-str)))})))

(defn- http-get-json
  [url]
  (let [conn ^HttpURLConnection (.openConnection (URL. url))]
    (.setRequestMethod conn "GET")
    (.setConnectTimeout conn 5000)
    (.setReadTimeout conn 5000)
    (let [status (.getResponseCode conn)
          stream (if (>= status 400) (.getErrorStream conn) (.getInputStream conn))
          resp-str (if stream (slurp stream :encoding "UTF-8") "")]
      (.disconnect conn)
      {:status status
       :body (when-not (str/blank? resp-str)
               (try (json/read-str resp-str) (catch Exception _ resp-str)))})))

(defspec ^{:doc "Lock 3: `reduce-faucet-spend-dac-issue` MUST fail closed with `:faucet-spend-dac-disabled` and a counted `:diagnose` effect whenever `:spend-dac-endpoint-enabled?` is not explicitly enabled (default false)."}
  prop-faucet-spend-dac-disabled-by-default-fail-closed 30
  (prop/for-all [seed-int gen/small-integer
                 cap-ech (gen/choose 100 50000)]
                (let [faucet-kp (crypto/generate-keypair (str "b3-dis-faucet-" seed-int))
                      holder-kp (crypto/generate-keypair (str "b3-dis-holder-" seed-int))
                      faucet-pk (env2-h/kp->pk-hex faucet-kp)
                      holder-pk (env2-h/kp->pk-hex holder-kp)
                      now-ms 1796608000000
          ;; Default init-faucet-state MUST leave :spend-dac-endpoint-enabled? false
                      st0 (faucet/init-faucet-state
                           {:network-uri "devnet.bitecho.org"
                            :network-genesis-cid "abcd"
                            :faucet-vault-id "v-faucet-1"
                            :treasury-pubkey faucet-pk
                            :treasury-privkey (:private faucet-kp)})
                      ch-res (faucet/issue-faucet-challenge st0 {:network-uri "devnet.bitecho.org"} now-ms)
                      nonce (get-in ch-res [:challenge :nonce])
                      pop-sig (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) "devnet.bitecho.org" nonce holder-pk)
                      res (faucet/reduce-faucet-spend-dac-issue
                           (:state ch-res)
                           {:nonce nonce
                            :network-uri "devnet.bitecho.org"
                            :holder-pubkey holder-pk
                            :holder-pop-sig pop-sig
                            :invite-code "any-invite"
                            :cap cap-ech
                            :epoch 10}
                           (+ now-ms 1000))]
                  (and (false? (:spend-dac-endpoint-enabled? st0))
                       (false? (:ok? res))
                       (= :faucet-spend-dac-disabled (:error res))
                       (= 1 (get-in res [:state :diagnostics :faucet-spend-dac-disabled]))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :faucet-spend-dac-disabled (:reason %)))
                             (:effects res))))))

(defspec ^{:doc "Lock 3 + BIP-038 §3.5: Invite-authorized holder-bound Spend-DAC issuance verifies holder PoP, hashes invite codes (never storing plaintext), enforces single-use / revocation / expiry / policy bounds, never leaks the faucet signing key, and produces a `:vault-spend-dac-issue` payload accepted directly by `bitecho.circles.vault/issue-vault-spend-dac`."}
  prop-faucet-spend-dac-invite-holder-bound-lifecycle 25
  (prop/for-all [seed-int gen/small-integer
                 cap-ech (gen/choose 1000 50000)
                 bps (gen/choose 100 500)
                 ttl (gen/choose 10 100)]
                (let [faucet-kp (crypto/generate-keypair (str "b3-inv-faucet-" seed-int))
                      holder-kp (crypto/generate-keypair (str "b3-inv-holder-" seed-int))
                      other-kp (crypto/generate-keypair (str "b3-inv-other-" seed-int))
                      faucet-pk (env2-h/kp->pk-hex faucet-kp)
                      holder-pk (env2-h/kp->pk-hex holder-kp)
                      other-pk (env2-h/kp->pk-hex other-kp)
                      net-uri "devnet.bitecho.org"
                      gen-cid "deadbeef"
                      vault-id "v-faucet-main"
                      invite-code (str "INVITE-SECRET-" seed-int)
                      revoked-code (str "INVITE-REVOKED-" seed-int)
                      expired-code (str "INVITE-EXPIRED-" seed-int)
                      now-ms 1796608000000
                      cur-ep 100
                      st0 (faucet/init-faucet-state
                           {:network-uri net-uri
                            :network-genesis-cid gen-cid
                            :spend-dac-endpoint-enabled? true
                            :faucet-vault-id vault-id
                            :treasury-pubkey faucet-pk
                            :treasury-privkey (:private faucet-kp)
                            :spend-dac-max-cap-ech 100000
                            :spend-dac-max-per-epoch-bps 500
                            :spend-dac-max-ttl-epochs 720
                            :epoch-spend-dac-cap-ech 1000000})
                      reg1 (faucet/register-faucet-invite st0 {:invite-code invite-code :expires-epoch 500})
                      reg2 (faucet/register-faucet-invite (:state reg1) {:invite-code revoked-code :expires-epoch 500})
                      rev2 (faucet/revoke-faucet-invite (:state reg2) revoked-code)
                      reg3 (faucet/register-faucet-invite (:state rev2) {:invite-code expired-code :expires-epoch 50})
                      st-ready (:state reg3)
          ;; Plaintext invite code MUST NOT appear anywhere in serialized faucet state
                      state-str (pr-str (dissoc st-ready :treasury-privkey))
                      no-plaintext-invite? (not (str/includes? state-str invite-code))

          ;; 1. Valid holder PoP + valid invite -> issues holder-bound Spend-DAC
                      ch1 (faucet/issue-faucet-challenge st-ready {:network-uri net-uri} now-ms)
                      nonce1 (get-in ch1 [:challenge :nonce])
                      pop1 (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce1 holder-pk)
                      res1 (faucet/reduce-faucet-spend-dac-issue
                            (:state ch1)
                            {:nonce nonce1
                             :network-uri net-uri
                             :holder-pubkey holder-pk
                             :holder-pop-sig pop1
                             :invite-code invite-code
                             :cap cap-ech
                             :max-per-epoch-bps bps
                             :ttl-epochs ttl
                             :epoch cur-ep}
                            (+ now-ms 500))
          ;; Consensus vault acceptance test (zero consensus changes required!)
                      vault-state (:state (cell-shadow/direct-lock-cell
                                           {:network-uri net-uri
                                            :network-genesis-cid gen-cid}
                                           {:origin-kind :vault :origin-id vault-id :owner faucet-pk
                                            :meta {:payer faucet-pk}
                                            :amount 1000000 :asset-id :ECHO :epoch 0}))
                      v-res (when (:ok? res1)
                              (vault/issue-vault-spend-dac vault-state (:vault-spend-dac-issue-payload res1)))
          ;; Signing key MUST NEVER appear in response or effects
                      resp-public (dissoc res1 :state)
                      no-privkey-leak? (not (contains? resp-public :treasury-privkey))

          ;; 2. Replay same invite with a fresh challenge -> :invite-already-claimed
                      ch2 (faucet/issue-faucet-challenge (:state res1) {:network-uri net-uri} (+ now-ms 1000))
                      nonce2 (get-in ch2 [:challenge :nonce])
                      pop2 (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce2 holder-pk)
                      res-replay (faucet/reduce-faucet-spend-dac-issue
                                  (:state ch2)
                                  {:nonce nonce2 :network-uri net-uri :holder-pubkey holder-pk
                                   :holder-pop-sig pop2 :invite-code invite-code :epoch cur-ep}
                                  (+ now-ms 1200))

          ;; 3. Pre-claim revoked invite -> :invite-revoked
                      ch3 (faucet/issue-faucet-challenge (:state res-replay) {:network-uri net-uri} (+ now-ms 2000))
                      nonce3 (get-in ch3 [:challenge :nonce])
                      pop3 (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce3 holder-pk)
                      res-revoked (faucet/reduce-faucet-spend-dac-issue
                                   (:state ch3)
                                   {:nonce nonce3 :network-uri net-uri :holder-pubkey holder-pk
                                    :holder-pop-sig pop3 :invite-code revoked-code :epoch cur-ep}
                                   (+ now-ms 2200))

          ;; 4. Expired invite -> :invite-expired
                      ch4 (faucet/issue-faucet-challenge (:state res-revoked) {:network-uri net-uri} (+ now-ms 3000))
                      nonce4 (get-in ch4 [:challenge :nonce])
                      pop4 (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce4 holder-pk)
                      res-expired (faucet/reduce-faucet-spend-dac-issue
                                   (:state ch4)
                                   {:nonce nonce4 :network-uri net-uri :holder-pubkey holder-pk
                                    :holder-pop-sig pop4 :invite-code expired-code :epoch cur-ep}
                                   (+ now-ms 3200))

          ;; 5. Wrong holder PoP signature (signed by other-kp for holder-pk) -> :invalid-holder-pop
                      ch5 (faucet/issue-faucet-challenge (:state res-expired) {:network-uri net-uri} (+ now-ms 4000))
                      nonce5 (get-in ch5 [:challenge :nonce])
                      bad-pop (hub-sync/sign-holder-spend-dac-pop (:private other-kp) net-uri nonce5 holder-pk)
                      res-bad-pop (faucet/reduce-faucet-spend-dac-issue
                                   (:state ch5)
                                   {:nonce nonce5 :network-uri net-uri :holder-pubkey holder-pk
                                    :holder-pop-sig bad-pop :invite-code invite-code :epoch cur-ep}
                                   (+ now-ms 4200))

          ;; 6. Over-policy cap (> 100,000) -> :invalid-spend-dac-cap
                      reg4 (faucet/register-faucet-invite (:state res-bad-pop) {:invite-code (str "INV-CAP-" seed-int) :expires-epoch 500})
                      ch6 (faucet/issue-faucet-challenge (:state reg4) {:network-uri net-uri} (+ now-ms 5000))
                      nonce6 (get-in ch6 [:challenge :nonce])
                      pop6 (hub-sync/sign-holder-spend-dac-pop (:private other-kp) net-uri nonce6 other-pk)
                      res-over-cap (faucet/reduce-faucet-spend-dac-issue
                                    (:state ch6)
                                    {:nonce nonce6 :network-uri net-uri :holder-pubkey other-pk
                                     :holder-pop-sig pop6 :invite-code (str "INV-CAP-" seed-int)
                                     :cap 100001 :epoch cur-ep}
                                    (+ now-ms 5200))

          ;; 7. Non-integer cap (Lumen L1) -> fail closed :invalid-spend-dac-cap (no ClassCastException)
                      ch7 (faucet/issue-faucet-challenge (:state res-over-cap) {:network-uri net-uri} (+ now-ms 6000))
                      nonce7 (get-in ch7 [:challenge :nonce])
                      pop7 (hub-sync/sign-holder-spend-dac-pop (:private other-kp) net-uri nonce7 other-pk)
                      res-non-int-cap (faucet/reduce-faucet-spend-dac-issue
                                       (:state ch7)
                                       {:nonce nonce7 :network-uri net-uri :holder-pubkey other-pk
                                        :holder-pop-sig pop7 :invite-code (str "INV-CAP-" seed-int)
                                        :cap "5000" :epoch cur-ep}
                                       (+ now-ms 6200))

          ;; 8. Re-registering an existing claimed or revoked invite (Axiom M2) -> fail closed :invite-already-registered
                      rereg-claimed (faucet/register-faucet-invite (:state res1) {:invite-code invite-code :expires-epoch 999})
                      rereg-revoked (faucet/register-faucet-invite (:state rev2) {:invite-code revoked-code :expires-epoch 999})]
                  (and (:ok? reg1)
                       (:ok? rev2)
                       no-plaintext-invite?
                       no-privkey-leak?
                       (:ok? res1)
                       (= holder-pk (:holder res1))
                       (= vault-id (:vault-id res1))
                       (= cap-ech (:cap res1))
                       (= bps (:max-per-epoch-bps res1))
                       (= (+ cur-ep ttl) (:expires-epoch res1))
                       (= :invite (:auth-mode res1))
           ;; Consensus vault accepts the faucet-signed :vault-spend-dac-issue payload!
                       (:ok? v-res)
                       (= holder-pk (get-in v-res [:state :vault-spend-dacs (:dac-id res1) :holder-pubkey]))
           ;; Off-chain Spend-DAC voucher verifies cleanly AND matches vault expiry (Axiom M1)!
                       (true? (spend-dac/verify-spend-dac-signature (:signed-spend-dac res1)))
                       (= holder-pk (get-in res1 [:signed-spend-dac :holder]))
                       (= (+ cur-ep ttl) (get-in res1 [:signed-spend-dac :expiry-epoch]))
           ;; All fail-closed negative cases
                       (false? (:ok? res-replay)) (= :invite-already-claimed (:error res-replay))
                       (false? (:ok? res-revoked)) (= :invite-revoked (:error res-revoked))
                       (false? (:ok? res-expired)) (= :invite-expired (:error res-expired))
                       (false? (:ok? res-bad-pop)) (= :invalid-holder-pop (:error res-bad-pop))
                       (false? (:ok? res-over-cap)) (= :invalid-spend-dac-cap (:error res-over-cap))
                       (false? (:ok? res-non-int-cap)) (= :invalid-spend-dac-cap (:error res-non-int-cap))
                       (false? (:ok? rereg-claimed)) (= :invite-already-registered (:error rereg-claimed))
                       (true? (get-in rereg-claimed [:state :invites (:invite-hash reg1) :claimed?]))
                       (false? (:ok? rereg-revoked)) (= :invite-already-registered (:error rereg-revoked))
                       (true? (get-in rereg-revoked [:state :invites (:invite-hash reg2) :revoked?]))))))

(defspec ^{:doc "Lock 3: Hardware-attestation authorized Spend-DAC issuance verifies WebAuthn attestation, issues holder-bound Spend-DAC + unlinkable nullifier, and deduplicates hardware nullifier fail-closed."}
  prop-faucet-spend-dac-hardware-attestation-and-nullifier-dedup 10
  (prop/for-all [seed-int gen/small-integer]
                (let [faucet-kp (crypto/generate-keypair (str "b3-hw-faucet-" seed-int))
                      hw-kp (crypto/generate-keypair (str "b3-hw-key-" seed-int))
                      holder-kp (crypto/generate-keypair (str "b3-hw-holder-" seed-int))
                      faucet-pk (env2-h/kp->pk-hex faucet-kp)
                      hw-pk (env2-h/kp->pk-hex hw-kp)
                      holder-pk (env2-h/kp->pk-hex holder-kp)
                      net-uri "devnet.bitecho.org"
                      now-ms 1796608000000
                      ch0 (faucet/issue-faucet-challenge
                           (faucet/init-faucet-state {:network-uri net-uri})
                           {:network-uri net-uri}
                           now-ms)
                      nonce1 (get-in ch0 [:challenge :nonce])
                      att-bundle (faucet/build-test-hardware-attestation
                                  {:network-uri net-uri
                                   :nonce nonce1
                                   :claimant-pubkey holder-pk
                                   :claimant-privkey (:private holder-kp)
                                   :hw-pubkey hw-pk
                                   :hw-privkey (:private hw-kp)
                                   :cred-id (fressian/utf8->bytes (str "cred-" seed-int))})
                      st0 (faucet/init-faucet-state
                           {:network-uri net-uri
                            :network-genesis-cid "abcd"
                            :spend-dac-endpoint-enabled? true
                            :faucet-vault-id "v-hw-faucet"
                            :treasury-pubkey faucet-pk
                            :treasury-privkey (:private faucet-kp)
                            :trusted-root-fingerprints #{(:trusted-root-fingerprint att-bundle)}})
                      ch1 (faucet/issue-faucet-challenge st0 {:network-uri net-uri :nonce nonce1} now-ms)
                      pop1 (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce1 holder-pk)
                      res1 (faucet/reduce-faucet-spend-dac-issue
                            (:state ch1)
                            {:nonce nonce1
                             :network-uri net-uri
                             :holder-pubkey holder-pk
                             :holder-pop-sig pop1
                             :attestation (:attestation att-bundle)
                             :epoch 20}
                            (+ now-ms 500))
          ;; Second attempt with same hardware key (fresh nonce & fresh credential-id) MUST fail closed
                      ch2 (faucet/issue-faucet-challenge (:state res1) {:network-uri net-uri} (+ now-ms 1000))
                      nonce2 (get-in ch2 [:challenge :nonce])
                      att-bundle2 (faucet/build-test-hardware-attestation
                                   {:network-uri net-uri
                                    :nonce nonce2
                                    :claimant-pubkey holder-pk
                                    :claimant-privkey (:private holder-kp)
                                    :hw-pubkey hw-pk
                                    :hw-privkey (:private hw-kp)
                                    :cred-id (fressian/utf8->bytes (str "cred-2-" seed-int))})
                      pop2 (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce2 holder-pk)
                      res2 (faucet/reduce-faucet-spend-dac-issue
                            (update (:state ch2) :trusted-root-fingerprints conj (:trusted-root-fingerprint att-bundle2))
                            {:nonce nonce2
                             :network-uri net-uri
                             :holder-pubkey holder-pk
                             :holder-pop-sig pop2
                             :attestation (:attestation att-bundle2)
                             :epoch 20}
                            (+ now-ms 1500))]
                  (and (:ok? res1)
                       (= :hardware-attestation (:auth-mode res1))
                       (some? (:nullifier-blob res1))
                       (some? (:hardware-nullifier res1))
                       (false? (:ok? res2))
                       (= :faucet-hardware-already-claimed (:error res2))))))

(defn- start-test-faucet-http-server
  [faucet-atom config]
  (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        port (.getPort (.getAddress srv))]
    (.createContext srv "/faucet/v1/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [uri (.getRequestURI ex)
                              req {:request/method (keyword (.getRequestMethod ex))
                                   :request/uri {:path (.getPath uri) :query (.getRawQuery uri)}
                                   :request/remote-ip "127.0.0.1"}]
                          (http-shell/handle-faucet-endpoint ex req faucet-atom config nil nil)))))
    (.start srv)
    {:port port :stop! #(.stop srv 0)}))

(deftest test-faucet-spend-dac-http-shell-disabled-by-default-and-opt-in
  (testing "HTTP POST /faucet/v1/spend-dac is disabled by default (403) and works when opted in (200)"
    (let [faucet-kp (crypto/generate-keypair "b3-http-faucet")
          holder-kp (crypto/generate-keypair "b3-http-holder")
          faucet-pk (env2-h/kp->pk-hex faucet-kp)
          holder-pk (env2-h/kp->pk-hex holder-kp)
          ;; 1. Default server (faucet spend-dac endpoint disabled by default)
          srv-disabled (start-test-faucet-http-server
                        (atom (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"}))
                        {:network-uri "devnet.bitecho.org"})]
      (try
        (let [base-url (str "http://127.0.0.1:" (:port srv-disabled))
              ch-resp (http-get-json (str base-url "/faucet/v1/challenge"))
              nonce (get-in ch-resp [:body "challenge" "nonce"])
              pop-sig (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) "devnet.bitecho.org" nonce holder-pk)
              resp (http-post-json (str base-url "/faucet/v1/spend-dac")
                                   {"nonce" nonce
                                    "holder_pubkey" holder-pk
                                    "holder_pop_sig" pop-sig
                                    "invite_code" "test-invite"})]
          (is (and (= 200 (:status ch-resp))
                   (= 403 (:status resp))
                   (false? (get-in resp [:body "ok"]))))
          (is (= "faucet-spend-dac-disabled" (get-in resp [:body "error"]))))
        (finally
          ((:stop! srv-disabled))))

      ;; 2. Explicitly opted-in server with registered invite
      (let [f-st0 (faucet/init-faucet-state
                   {:network-uri "devnet.bitecho.org"
                    :network-genesis-cid "abcd"
                    :spend-dac-endpoint-enabled? true
                    :faucet-vault-id "v-http-faucet"
                    :treasury-pubkey faucet-pk
                    :treasury-privkey (:private faucet-kp)})
            f-st1 (:state (faucet/register-faucet-invite f-st0 {:invite-code "LIVE-INVITE-1" :expires-epoch 1000}))
            f-atom (atom f-st1)
            srv-enabled (start-test-faucet-http-server f-atom {:network-uri "devnet.bitecho.org"})]
        (try
          (let [base-url (str "http://127.0.0.1:" (:port srv-enabled))
                ch-resp (http-get-json (str base-url "/faucet/v1/challenge"))
                nonce (get-in ch-resp [:body "challenge" "nonce"])
                pop-sig (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) "devnet.bitecho.org" nonce holder-pk)
                resp (http-post-json (str base-url "/faucet/v1/spend-dac")
                                     {"nonce" nonce
                                      "holder_pubkey" holder-pk
                                      "holder_pop_sig" pop-sig
                                      "invite_code" "LIVE-INVITE-1"
                                      "cap" 25000
                                      "max_per_epoch_bps" 400
                                      "ttl_epochs" 50})]
            (is (and (= 200 (:status resp))
                     (true? (get-in resp [:body "ok"]))
                     (= holder-pk (get-in resp [:body "holder"]))
                     (= "v-http-faucet" (get-in resp [:body "vault_id"]))
                     (= 25000 (get-in resp [:body "cap"]))
                     (string? (get-in resp [:body "dac_id"]))
                     (map? (get-in resp [:body "vault_spend_dac_issue_payload"]))))
            (is (nil? (get-in resp [:body "treasury_privkey"]))))
          (finally
            ((:stop! srv-enabled))))))))
