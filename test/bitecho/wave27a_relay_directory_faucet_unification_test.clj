(ns bitecho.wave27a-relay-directory-faucet-unification-test
  "Wave 27A RED-first TDD & generative property tests (`clojure.test.check`) verifying:
   1. Pure `/relay/v1/{send,poll,ack,chain-state}` parsing, status classification, RPC inline
      response shaping, and poll wake-up response building unified in `bitecho.shell.server-shared`.
   2. Pure `/directory/v1/*` route parsing and authority countersign + signed blob/pointer building
      unified across `bitecho.full-node-main` and `bitecho.shell.http`.
   3. Pure `/faucet/v1/{claim,spend-dac}` attestation normalization, fail-closed request builders
      (`:authenticator-verified? false`), and response shapers unified across both server shells.
   4. Static Northstar ratchets: `0` new atoms (`full_node_main.cljs <= 3`, `shell/http.clj <= 3`,
      `server_shared.cljc = 0`), `0/0/0` server dup `defn`s held, browser-safe `server_shared.cljc`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (Rule 1: Strict TDD)
;; =============================================================================

(def ^:private gen-token
  (gen/such-that #(pos? (count %)) gen/string-alphanumeric 50))

(defspec ^{:doc "parse-relay-poll-inputs respects body > query > header precedence, clamps wait-ms in [0, 25000], and detects invalid waits & query PoP."}
  prop-parse-relay-poll-inputs
  50
  (prop/for-all [pk gen-token
                 since-seq (gen/choose 0 10000)
                 since-bseq (gen/choose 0 10000)
                 wait-raw (gen/choose -500 50000)
                 subs (gen/vector gen-token 0 4)
                 with-query-sig? gen/boolean]
                (let [qparams (cond-> {"since_seq" (str since-seq)}
                                with-query-sig? (assoc "sig" "deadbeef"))
                      hdrs {"x-bitecho-pubkey" pk
                            "x-bitecho-since-broadcast-seq" (str since-bseq)
                            "x-bitecho-wait-ms" (str wait-raw)
                            "x-bitecho-subnets" (str/join "," subs)}
                      parsed (server-shared/parse-relay-poll-inputs
                              {:body-json nil
                               :query-params qparams
                               :header-fn #(get hdrs %)})]
                  (and (= pk (:pubkey parsed))
                       (= since-seq (:since-seq parsed))
                       (= since-bseq (:since-broadcast-seq parsed))
                       (<= 0 (:wait-ms-clamped parsed) 25000)
                       (= (or (neg? wait-raw) (> wait-raw 25000)) (:invalid-wait? parsed))
                       (= with-query-sig? (:missing-query-pop? parsed))
                       (= (when (seq subs) subs) (:subnets parsed))))))

(defspec ^{:doc "parse-relay-ack-inputs and parse-relay-chain-state-inputs normalize snake/kebab keys & local-only flags deterministically."}
  prop-parse-relay-ack-and-chain-state-inputs
  50
  (prop/for-all [pk gen-token
                 ack-seq (gen/choose 0 100000)
                 ack-bseq (gen/choose 0 100000)
                 ep (gen/choose 0 500000)
                 local-flag (gen/elements ["true" "1" "TRUE" "false" "0" "" nil])]
                (let [ack (server-shared/parse-relay-ack-inputs
                           {:body-json {"up_to_seq" ack-seq "ack-broadcast-seq" ack-bseq "nonce" "n1" "sig" "s1"}
                            :query-params {"pubkey" pk}
                            :header-fn (constantly nil)})
                      cs (server-shared/parse-relay-chain-state-inputs
                          {:body-json {"pubkey" pk "epoch" ep "local_only" local-flag}
                           :query-params {}
                           :header-fn (constantly nil)})]
                  (and (= pk (:pubkey ack) (:pubkey cs))
                       (= ack-seq (:ack-seq ack))
                       (= ack-bseq (:ack-broadcast-seq ack))
                       (= ep (:epoch cs))
                       (= (contains? #{"true" "1"} (str/lower-case (str (or local-flag ""))))
                          (:local-only? cs))))))

(defspec ^{:doc "parse-directory-route handles both single-segment and multi-segment /directory/v1/* paths with lowercase trimmed net-uri."}
  prop-parse-directory-route
  50
  (prop/for-all [default-net gen-token
                 seg1 gen-token
                 extra-segs (gen/vector gen-token 0 3)]
                (let [clean-path (str "/directory/v1/" (str/join "/" (cons seg1 extra-segs)))
                      res (server-shared/parse-directory-route clean-path default-net)]
                  (if (seq extra-segs)
                    (and (= (str/lower-case seg1) (:net-uri res))
                         (= (str/join "/" extra-segs) (:dir-path res)))
                    (and (= (str/lower-case default-net) (:net-uri res))
                         (= seg1 (:dir-path res)))))))

(defspec ^{:doc "build-faucet-claim-req ALWAYS forces :authenticator-verified? false regardless of client JSON fields."}
  prop-faucet-claim-req-always-fails-closed
  50
  (prop/for-all [nonce gen-token
                 pk gen-token
                 cred gen-token
                 spoofed gen/boolean
                 bound? gen/boolean
                 ep (gen/one-of [(gen/return nil) (gen/choose 0 500000)])]
                (let [body {"nonce" nonce
                            "claimant_pubkey" pk
                            "credential_id_hash" cred
                            "authenticator_verified" spoofed
                            "authenticator-verified?" spoofed
                            "attestation" {"hw_pubkey" "hw1" "cred_hash_bound?" bound?}}
                      req (server-shared/build-faucet-claim-req body {:default-net-uri "devnet.bitecho.org" :epoch ep})]
                  (and (false? (:authenticator-verified? req))
                       (= nonce (:nonce req))
                       (= pk (:claimant-pubkey req))
                       (= cred (:credential-id-hash req))
                       (= bound? (get-in req [:attestation :cred-hash-bound?]))
                       (= ep (:epoch req))))))

(defspec ^{:doc "build-relay-poll-wakeup-response filters inbox by effective since-seq & TTL and returns canonical map."}
  prop-build-relay-poll-wakeup-response
  40
  (prop/for-all [pk gen-token
                 since-seq (gen/choose 0 5)
                 msg-count (gen/choose 0 6)]
                (let [now-ms 1000000
                      inbox (mapv (fn [i] {:relay-seq (inc i) :received-at (- now-ms 1000)}) (range msg-count))
                      relay-st {:relay-id "relay-test"
                                :ttl-ms 60000
                                :inbox-seqs {pk msg-count}
                                :inboxes {pk inbox}
                                :broadcasts []
                                :next-broadcast-seq 0}
                      resp (server-shared/build-relay-poll-wakeup-response
                            relay-st {:norm-pk pk :since-seq since-seq :since-bseq 0 :sub-filter-set nil :now-ms now-ms})
                      eff-since (if (> since-seq msg-count) 0 since-seq)
                      expected-count (max 0 (- msg-count eff-since))]
                  (and (true? (get resp "ok"))
                       (= pk (get resp "pubkey"))
                       (= "relay-test" (get resp "relay_id"))
                       (= expected-count (count (get resp "messages")))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest relay-error-classification-and-rpc-inline-response-test
  (testing "classify-relay-send-error-status maps every relay send error deterministically"
    (is (= 413 (server-shared/classify-relay-send-error-status :payload-too-large)))
    (is (= 413 (server-shared/classify-relay-send-error-status :lobby-payload-too-large)))
    (is (= 402 (server-shared/classify-relay-send-error-status :insufficient-balance-at-relay)))
    (is (= 429 (server-shared/classify-relay-send-error-status :unsolicited-p2p-rate-limited)))
    (is (= 403 (server-shared/classify-relay-send-error-status :invalid-signature)))
    (is (= 403 (server-shared/classify-relay-send-error-status :subnet-speak-denied)))
    (is (= 403 (server-shared/classify-relay-send-error-status :cleartext-rejected-on-encrypted-subnet)))
    (is (= 403 (server-shared/classify-relay-send-error-status :encrypted-broadcast-epoch-revoked)))
    (is (= 400 (server-shared/classify-relay-send-error-status :malformed-envelope))))

  (testing "build-relay-rpc-dispatch-opts defaults :envelope-v2-read? true and includes :net-uri"
    (is (= {:async? true :envelope-v2-read? true}
           (server-shared/build-relay-rpc-dispatch-opts {} true)))
    (is (= {:async? false :envelope-v2-read? false :net-uri "devnet.bitecho.org"}
           (server-shared/build-relay-rpc-dispatch-opts {:envelope-v2-read? false :network-uri "devnet.bitecho.org"} false))))

  (testing "build-relay-rpc-inline-response handles ok and error rpc-out maps"
    (let [ok-r (server-shared/build-relay-rpc-inline-response
                {:status 200 :rpc-res {:ok? true :req-id "r1"} :rpc-res-hex "aabb"})
          err-r (server-shared/build-relay-rpc-inline-response
                 {:status 402 :rpc-res {:ok? false :req-id "r2" :error :payment-required} :rpc-res-hex "ccdd"})]
      (is (= 200 (:status ok-r)))
      (is (= {"ok" true "req_id" "r1" "rpc_res_hex" "aabb"} (:body ok-r)))
      (is (= 402 (:status err-r)))
      (is (= {"ok" false "req_id" "r2" "rpc_res_hex" "ccdd" "error" "payment-required"} (:body err-r))))))

(deftest directory-signed-blob-and-pointer-builder-test
  (testing "build-directory-signed-blob-and-pointer countersigns valid PoP and produces signed blob + pointer"
    (let [agent-kp (crypto/generate-keypair "wave27a-dir-agent")
          agent-pk (basalt/bytes->hex (:public agent-kp))
          pop-map (hub-identity/create-directory-pop
                   (:private agent-kp) {:domain "bitecho.org" :nickname "alice" :pubkey agent-pk :epoch 10})
          res (server-shared/build-directory-signed-blob-and-pointer
               {:rt {}
                :inst {:policy {:subnet/id "bitecho.org"} :data {:pointers {}}}
                :net-uri "bitecho.org"
                :ptr-path "dir/bitecho.org/alice"
                :pop-map pop-map
                :current-epoch 10
                :now-ms 123456789
                :fressian? true})]
      (is (true? (:ok? res)))
      (is (string? (:auth-pub res)))
      (is (some? (get-in res [:blob :blob/cid])))
      (is (= 1 (get-in res [:pointer :pointer/seq])))
      (is (= "dir/bitecho.org/alice" (get-in res [:pointer :pointer/path]))))))

(deftest faucet-claim-and-spend-dac-response-helpers-test
  (testing "build-faucet-claim-response and build-faucet-spend-dac-response map status & optional fields"
    (let [c-err (server-shared/build-faucet-claim-response {:ok? false :error :bad-nonce :reason "expired"})
          c-ok (server-shared/build-faucet-claim-response
                {:ok? true :mode :direct :nullifier-path "n/1" :nullifier-cid "c1"
                 :hardware-nullifier "h1" :signed-transfer {:amount 100}})
          sd-dis (server-shared/build-faucet-spend-dac-response {:ok? false :error :faucet-spend-dac-disabled :reason "off"})
          sd-ok (server-shared/build-faucet-spend-dac-response
                 {:ok? true :dac-id "d1" :vault-id "v1" :issuer "i1" :holder "h1"
                  :cap 100 :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 10
                  :auth-mode :invite :vault-spend-dac-issue-payload {} :signed-spend-dac {}}
                 {:fwd-targets ["node1"]})]
      (is (= 400 (:status c-err)))
      (is (= "bad-nonce" (get (:body c-err) "error")))
      (is (= 200 (:status c-ok)))
      (is (= {:amount 100} (get (:body c-ok) "signed_transfer")))
      (is (= 403 (:status sd-dis)))
      (is (= 200 (:status sd-ok)))
      (is (= ["node1"] (get (:body sd-ok) "validator_forward_targets"))))))

;; =============================================================================
;; 3. Static Structural Ratchets (Northstar Atom Ceiling, Unification & 0/0/0)
;; =============================================================================

(defn- extract-defn-names
  [src]
  (->> (re-seq #"(?m)^\(defn-?\s+(?:\^[^\s]+\s+)?([a-zA-Z0-9_*+?!<>=-]+)" src)
       (map second)
       set))

(deftest wave27a-structural-ratchets-test
  (let [fnm-src (slurp "src/bitecho/full_node_main.cljs")
        http-src (slurp "src/bitecho/shell/http.clj")
        infra-src (slurp "src/bitecho/shell/infra.clj")
        mesh-src (slurp "src/bitecho/shell/mesh.clj")
        shared-src (slurp "src/bitecho/shell/server_shared.cljc")
        fnm-defns (extract-defn-names fnm-src)]
    (testing "shell atom ceilings hold (0 new atoms)"
      (is (<= (count (re-seq #"\(atom\s" fnm-src)) 3))
      (is (<= (count (re-seq #"\(atom\s" http-src)) 3))
      (is (zero? (count (re-seq #"\(atom\s" shared-src)))))
    (testing "shared Wave 27A helpers wired into BOTH full_node_main.cljs and shell/http.clj"
      (doseq [sym ["server-shared/parse-relay-poll-inputs"
                   "server-shared/build-relay-poll-wakeup-response"
                   "server-shared/parse-relay-ack-inputs"
                   "server-shared/parse-relay-chain-state-inputs"
                   "server-shared/parse-directory-route"
                   "server-shared/build-directory-signed-blob-and-pointer"]]
        (is (str/includes? fnm-src sym) (str "full_node_main.cljs missing " sym))
        (is (str/includes? http-src sym) (str "shell/http.clj missing " sym)))
      (doseq [faucet-fn ["build-faucet-claim-req" "build-faucet-spend-dac-req"]]
        (is (or (str/includes? fnm-src (str "server-shared/" faucet-fn))
                (and (str/includes? fnm-src "server-shared/execute-faucet-endpoint!")
                     (str/includes? shared-src faucet-fn)))
            (str "full_node_main.cljs missing " faucet-fn))
        (is (or (str/includes? http-src (str "server-shared/" faucet-fn))
                (and (str/includes? http-src "server-shared/execute-faucet-endpoint!")
                     (str/includes? shared-src faucet-fn)))
            (str "shell/http.clj missing " faucet-fn))))
    (testing "shell/http.clj uses send-http-json! broadly (<= 5 raw json/write-str sites remaining)"
      (is (<= (count (re-seq #"json/write-str" http-src)) 5)))
    (testing "0/0/0 duplicate defns across all 3 server shell pairs held"
      (is (empty? (set/intersection fnm-defns (extract-defn-names http-src))))
      (is (empty? (set/intersection fnm-defns (extract-defn-names infra-src))))
      (is (empty? (set/intersection fnm-defns (extract-defn-names mesh-src)))))
    (testing "server_shared.cljc remains 100% browser-safe (zero node:* imports)"
      (is (not (str/includes? shared-src "\"node:"))))))
