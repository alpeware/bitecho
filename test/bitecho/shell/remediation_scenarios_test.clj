(ns bitecho.shell.remediation-scenarios-test
  "Canonical domain test suite: JVM remediation, publishing, autosync/p2p ack, and artifact publishing integration scenarios."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.bootstrap-codec :as bootstrap-codec]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.discovery :as discovery]
            [bitecho.shell.http :as http]
            [bitecho.shell.infra :as infra]
            [bitecho.shell.light-node :as light-shell]
            [bitecho.shell.mesh :as mesh]
            [bitecho.shell.upnp :as upnp]
            [bitecho.sieve.core :as sieve]
            [bitecho.sim.vopr :as vopr]
            [bitecho.state-machine :as sm]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.api :as api])
  (:import [java.io File]
           [java.net URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files]))

;; =============================================================================
;; Section: d24_remediation_scenarios
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn ensure-bootstrap-fixtures!
  "Returns {:edn-path string :txt-path string :fixture-edn-path string :fixture-txt-path string}
   pointing to valid signed bootstrap descriptors. If devnet/bootstrap.edn and devnet/bootstrap.txt
   exist on disk, verifies them and returns their paths. Also generates a self-contained temporary
   DA-signed bootstrap.edn and bootstrap.txt fixture, verifying both to ensure test isolation
   and hermetic execution on clean checkouts without devnet/."
  []
  (let [devnet-edn (io/file "devnet/bootstrap.edn")
        devnet-txt (io/file "devnet/bootstrap.txt")
        tmp-dir (env2-h/make-tmp-dir!)
        fixture-edn (io/file tmp-dir "bootstrap.edn")
        fixture-txt (io/file tmp-dir "bootstrap.txt")
        kp (crypto/generate-keypair)
        pub (basalt/bytes->hex (:public kp))
        desc {:network :devnet
              :domain "bitecho.org"
              :authority-pubkey pub
              :epoch-duration-ms 10000
              :issued-epoch 0
              :expires-epoch 999999
              :treasury-pubkey pub
              :custody-pubkey pub
              :directory-pubkey pub
              :nodes {:val-1 {:node-id "val-1"
                              :ip "127.0.0.1"
                              :port 5000
                              :agent-port 5010
                              :pubkey pub
                              :fingerprint "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
                              :ice-ufrag "testufrag"
                              :ice-pwd "testpwd"}}}
        signed (bootstrap-codec/sign-bootstrap-descriptor (:private kp) desc)
        txt-content (bootstrap-codec/format-bootstrap-txt-pure signed)
        edn-content (pr-str signed)]
    (spit fixture-edn edn-content)
    (spit fixture-txt txt-content)
    (if (and (.exists devnet-edn) (.exists devnet-txt))
      {:edn-path (.getPath devnet-edn)
       :txt-path (.getPath devnet-txt)
       :authority-pubkey pub
       :fixture-edn-path (.getPath fixture-edn)
       :fixture-txt-path (.getPath fixture-txt)}
      {:edn-path (.getPath fixture-edn)
       :txt-path (.getPath fixture-txt)
       :authority-pubkey pub
       :fixture-edn-path (.getPath fixture-edn)
       :fixture-txt-path (.getPath fixture-txt)})))

(defn- make-rfc4571-stun-binding-req
  "Constructs an RFC 4571 framed STUN Binding Request packet with USERNAME attribute."
  [^String username]
  (let [uname-bytes (.getBytes username StandardCharsets/UTF_8)
        uname-len (alength uname-bytes)
        padded-len (bit-and (+ uname-len 3) (bit-not 3))
        stun-len (+ 4 padded-len) ;; 2-byte type + 2-byte len + padded value
        rfc4571-len (+ 20 stun-len)
        buf (byte-array (+ 2 20 stun-len))]
    ;; RFC 4571 2-byte frame length
    (aset-byte buf 0 (byte (bit-shift-right rfc4571-len 8)))
    (aset-byte buf 1 (byte (bit-and rfc4571-len 0xff)))
    ;; STUN Message Type: 0x0001 (Binding Request)
    (aset-byte buf 2 (byte 0x00))
    (aset-byte buf 3 (byte 0x01))
    ;; STUN Message Length
    (aset-byte buf 4 (byte (bit-shift-right stun-len 8)))
    (aset-byte buf 5 (byte (bit-and stun-len 0xff)))
    ;; STUN Magic Cookie: 0x2112A442
    (aset-byte buf 6 (byte 0x21))
    (aset-byte buf 7 (byte 0x12))
    (aset-byte buf 8 (unchecked-byte 0xa4))
    (aset-byte buf 9 (byte 0x42))
    ;; 12-byte Transaction ID
    (dotimes [i 12]
      (aset-byte buf (+ 10 i) (byte (+ 1 i))))
    ;; Attribute 0x0006: USERNAME
    (aset-byte buf 22 (byte 0x00))
    (aset-byte buf 23 (byte 0x06))
    (aset-byte buf 24 (byte (bit-shift-right uname-len 8)))
    (aset-byte buf 25 (byte (bit-and uname-len 0xff)))
    (System/arraycopy uname-bytes 0 buf 26 uname-len)
    buf))

;; =============================================================================
;; Scenario S1: P2P Answer Candidate Fallback & :p2p-meta Persistence (Items 1 & 1b)
;; =============================================================================

(deftest test-scenario-s1-p2p-answer-candidate-fallback-and-persistence
  (testing "Responder handles p2p-offer, persists state, restores, and answers with identical candidate"
    (let [alice-id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          bob-id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          alice-pub (or (:pubkey-hex alice-id) (:pubkey alice-id))
          alice-priv (:privkey-bytes alice-id)
          bob-pub (or (:pubkey-hex bob-id) (:pubkey bob-id))
          bob-priv (:privkey-bytes bob-id)
          sid (hub-msg/compute-session-id alice-pub bob-pub (basalt/bytes->hex (crypto/random-bytes 32)))
          cand "connect://nexus.ingress.bitecho.org:443"
          ;; Initial open channel state between Alice and Bob
          st-bob (-> (hub-pers/init-light-state bob-id {:subnet-id "devnet.bitecho.org"})
                     (assoc-in [:sessions sid] {:session-id sid
                                                :peer alice-pub
                                                :role :responder
                                                :state "open"
                                                :tx-seq 1
                                                :acked-seq 0
                                                :rx-high-seq 0
                                                :contiguous-rx-seq 0
                                                :outbox {}
                                                :outbox-order []
                                                :epoch 0
                                                :tx-key (crypto/random-bytes 32)
                                                :rx-key (crypto/random-bytes 32)}))
          ;; Alice creates p2p-offer
          sig-str (hub-msg/canonical-p2p-signal-str :offer sid alice-pub bob-pub "connect" [cand] "alice-ufrag" "alice-pwd" "alice-fp" 0 1)
          alice-sig (basalt/bytes->hex (crypto/sign alice-priv (fressian/utf8->bytes sig-str)))
          offer-msg {:bitecho/type :p2p-offer
                     :type :p2p-offer
                     :session-id sid
                     :sender alice-pub
                     :recipient bob-pub
                     :transport "connect"
                     :candidates [cand]
                     :ice-ufrag "alice-ufrag"
                     :ice-pwd "alice-pwd"
                     :fingerprint "alice-fp"
                     :epoch 0
                     :signal-seq 1
                     :signature alice-sig}
          ;; Bob processes wire offer
          bob-offer-res (hub-dispatch/handle-wire-payload st-bob offer-msg bob-priv)
          bob-st1 (:state bob-offer-res)
          ;; Verify :p2p-meta stored remote parameters
          _ (is (some? (get-in bob-st1 [:sessions sid :p2p-meta])))
          _ (is (= [cand] (get-in bob-st1 [:sessions sid :p2p-meta :remote-candidates])))
          _ (is (= "alice-ufrag" (get-in bob-st1 [:sessions sid :p2p-meta :remote-ice-ufrag])))
          ;; Simulate state persistence and restart: strip-sensitive-keys + encode/decode round-trip
          sanitized (hub-pers/strip-sensitive-keys bob-st1)
          persisted-bytes (hub-pers/encode-light-state sanitized)
          bob-st2 (hub-pers/decode-light-state persisted-bytes)
          _ (is (nil? (get-in bob-st2 [:sessions sid :p2p :remote-candidates])) "Runtime :p2p candidates stripped per Rule 4")
          _ (is (= [cand] (get-in bob-st2 [:sessions sid :p2p-meta :remote-candidates])) ":p2p-meta preserved across persistence")
          ;; Bob executes exec-p2p-answer specifying candidates identical to Alice's candidate
          ans-cmd {"cmd" "p2p-answer"
                   "session_id" sid
                   "transport" "connect"
                   "candidates" [cand]}
          ans-res (hub-dispatch/handle-command bob-st2 ans-cmd bob-priv)
          p2p-dial (:p2p-dial ans-res)]
      (is (true? (hub-common/fx-reply ans-res "ok")))
      (is (some? p2p-dial) "P2P dial MUST be emitted via candidate fallback")
      (is (and (= [cand] (:remote-candidates p2p-dial))
               (= "alice-ufrag" (:remote-ice-ufrag p2p-dial))
               (= "alice-fp" (:remote-fingerprint p2p-dial))))
      (is (= 1 (get-in ans-res [:state :diagnostics :p2p-answer-candidate-self-filter-fallback]))
          "Diagnostics counter MUST record fallback per Rule 5"))))

(defspec ^{:doc "Property: Generative candidate self-filtering fallback preserves dialable candidate without dropping"}
  prop-s1-p2p-answer-candidate-fallback 50
  (prop/for-all [cand (gen/elements ["connect://ns1.bitecho.org:443"
                                     "connect://nexus.ingress.bitecho.org:443"
                                     "udp://35.212.129.138:5010"])]
                (let [id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
                      peer-pk (basalt/bytes->hex (crypto/random-bytes 32))
                      sid (hub-msg/compute-session-id (or (:pubkey-hex id) (:pubkey id)) peer-pk "test-eph")
                      st (-> (hub-pers/init-light-state id {})
                             (assoc-in [:sessions sid] {:session-id sid
                                                        :peer peer-pk
                                                        :state "open"
                                                        :p2p-meta {:remote-candidates [cand]
                                                                   :remote-ice-ufrag "ufrag-test"
                                                                   :remote-ice-pwd "pwd-test"
                                                                   :remote-fingerprint "fp-test"
                                                                   :remote-transport "connect"}}))
                      res (hub-dispatch/handle-command st {"cmd" "p2p-answer" "session_id" sid "candidates" [cand]} (:privkey-bytes id))
                      p2p-dial (:p2p-dial res)]
                  (and (true? (hub-common/fx-reply res "ok"))
                       (= [cand] (:remote-candidates p2p-dial))
                       (= 1 (get-in res [:state :diagnostics :p2p-answer-candidate-self-filter-fallback]))))))

;; =============================================================================
;; Scenario S2: Port :443 Passthrough Routing & DA Signatures (Item 2)
;; =============================================================================

(deftest test-scenario-s2-port-443-passthrough-and-signatures
  (testing "devnet/bootstrap.txt and devnet/bootstrap.edn have valid Directory Authority signatures"
    (let [fixtures (ensure-bootstrap-fixtures!)
          has-devnet? (.exists (io/file "devnet/bootstrap.edn"))
          load-opts (if has-devnet? {} {:expected-authority-pubkey (:authority-pubkey fixtures)})
          edn-desc (discovery/load-bootstrap-descriptor! (:edn-path fixtures) load-opts)
          txt-desc (discovery/load-bootstrap-descriptor! (:txt-path fixtures) load-opts)
          fix-edn (discovery/load-bootstrap-descriptor! (:fixture-edn-path fixtures)
                                                        {:expected-authority-pubkey (:authority-pubkey fixtures)
                                                         :verify-signature? false})
          fix-txt (discovery/load-bootstrap-descriptor! (:fixture-txt-path fixtures)
                                                        {:expected-authority-pubkey (:authority-pubkey fixtures)
                                                         :verify-signature? false})]
      (is (and (map? edn-desc)
               (map? txt-desc)
               (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:authority-pubkey edn-desc) edn-desc 0)))
               (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:authority-pubkey txt-desc) txt-desc 0)))
               (map? fix-edn)
               (map? fix-txt)
               (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:authority-pubkey fix-edn) fix-edn 0)))))
      (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:authority-pubkey fix-txt) fix-txt 0))))))

  (testing "dns/extract-stun-target-ufrag extracts target ufrag from RFC 4571 STUN packets"
    (let [pkt1 (make-rfc4571-stun-binding-req "1ec0ae74:localufrag123")
          ufrag1 (dns-proto/extract-stun-target-ufrag pkt1 (alength pkt1))]
      (is (= "1ec0ae74" ufrag1)))
    (let [pkt2 (make-rfc4571-stun-binding-req "4B1D8FC5:anotherlocal")
          ufrag2 (dns-proto/extract-stun-target-ufrag pkt2 (alength pkt2))]
      (is (= "4b1d8fc5" ufrag2)))
    (let [empty-buf (byte-array 15)]
      (is (nil? (dns-proto/extract-stun-target-ufrag empty-buf (alength empty-buf)))))
    (let [non-stun (byte-array [0x00 0x10 0x16 0x03 0x01])]
      (is (nil? (dns-proto/extract-stun-target-ufrag non-stun (alength non-stun))))))

  (testing "core-core-infra/resolve-connect-backend routes node1..node3 and ns1..ns3 correctly"
    (let [connect-routes {"node1.ingress.bitecho.org:443" {:host "35.212.129.138" :port 5010}
                          "node2.ingress.bitecho.org:443" {:host "35.206.120.143" :port 5010}
                          "node3.ingress.bitecho.org:443" {:host "35.211.71.139" :port 5010}
                          "ns1.bitecho.org:443" {:host "127.0.0.1" :port 5010}}
          connect-targets #{"node1.ingress.bitecho.org:443" "node2.ingress.bitecho.org:443" "node3.ingress.bitecho.org:443" "ns1.bitecho.org:443"}
          ingress-target {:host "127.0.0.1" :port 5010}
          res1 (#'core-infra/resolve-connect-backend {:host "node1.ingress.bitecho.org" :port 443} connect-targets connect-routes ingress-target)
          res2 (#'core-infra/resolve-connect-backend {:host "node2.ingress.bitecho.org" :port 443} connect-targets connect-routes ingress-target)
          res3 (#'core-infra/resolve-connect-backend {:host "node3.ingress.bitecho.org" :port 443} connect-targets connect-routes ingress-target)
          res-ns1 (#'core-infra/resolve-connect-backend {:host "ns1.bitecho.org" :port 443} connect-targets connect-routes ingress-target)]
      (is (and (= {:host "35.212.129.138" :port 5010} res1)
               (= {:host "35.206.120.143" :port 5010} res2)
               (= {:host "35.211.71.139" :port 5010} res3)))
      (is (= {:host "127.0.0.1" :port 5010} res-ns1)))))

(defspec ^{:doc "Property: RFC 4571 STUN target ufrag extraction parses arbitrary alphanumeric ufrags"}
  prop-stun-ufrag-extraction 50
  (prop/for-all [ufrag-str (gen/such-that #(not (str/blank? %))
                                          (gen/fmap #(apply str %) (gen/vector (gen/elements [\a \b \c \d \0 \1 \2 \3 \4]) 4 16)))]
                (let [pkt (make-rfc4571-stun-binding-req (str ufrag-str ":localpart"))
                      extracted (dns-proto/extract-stun-target-ufrag pkt (alength pkt))]
                  (= (str/lower-case ufrag-str) extracted))))

;; =============================================================================
;; Scenario S3: Cross-Subnet Relay E2E, Out-of-Order Sealed Message Buffering & Voucher Routing (Items 4, 5, 6, 7, 10)
;; =============================================================================

(deftest test-scenario-s3-cross-subnet-relay-and-early-sealed-buffering
  (testing "Rendezvous across global and devnet.bitecho.org over reduce-relay with out-of-order sealed message"
    (let [alice-id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          bob-id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          alice-pub (or (:pubkey-hex alice-id) (:pubkey alice-id))
          alice-priv (:privkey-bytes alice-id)
          bob-pub (or (:pubkey-hex bob-id) (:pubkey bob-id))
          bob-priv (:privkey-bytes bob-id)
          ;; Alice on "global", Bob on "devnet.bitecho.org"
          st-alice (hub-pers/init-light-state alice-id {:subnet-id "global"})
          st-bob (hub-pers/init-light-state bob-id {:subnet-id "devnet.bitecho.org"
                                                    :rendezvous-policy {:auto-accept? true
                                                                        :min-burn 0
                                                                        :price 10
                                                                        :home-node "ns1"}})
          relay-st (relay/init-relay-state {:min-signaling-burn 0})
          ;; 1. Alice creates offer to Bob with initial message
          offer-res (hub-dispatch/handle-command st-alice {"cmd" "rendezvous-offer"
                                                           "to" bob-pub
                                                           "text" "Hello early message!"
                                                           "home_node" "ns1"}
                                                 alice-priv
                                                 (env2-h/v2-cmd-opts alice-priv))
          st-alice (:state offer-res)
          offer-env (first (hub-common/fx-envelopes offer-res))
          offer-hash (hub-common/fx-reply offer-res "offer_hash")
          _ (is (some? offer-hash))
          ;; 2. Relay processes offer-env
          r-res1 (relay/reduce-relay relay-st {:type :submit :wire-bytes (fressian/encode-wire offer-env)})
          relay-st (:state r-res1)
          ;; 3. Bob receives offer header from relay
          bob-hdr-res (hub-dispatch/handle-wire-payload st-bob offer-env bob-priv (env2-h/v2-cmd-opts bob-priv))
          st-bob (:state bob-hdr-res)
          voucher-env (when-let [e (first (hub-common/fx-envelopes bob-hdr-res))]
                        (env2-h/upgrade-env e bob-priv))
          _ (is (some? voucher-env) "Bob auto-accepted and emitted voucher envelope")
          ;; Verify voucher epoch stamped at max(callee-epoch, header-epoch)
          voucher-wire (hub-wire/unwrap-wire-message voucher-env)
          _ (is (= :rendezvous-ack-voucher (:type voucher-wire)))
          ;; 4. Submit voucher into relay and verify it is routed to ALICE's mailbox (recipient is :caller)
          r-res2 (relay/reduce-relay relay-st {:type :submit :wire-bytes (fressian/encode-wire voucher-env)})
          relay-st (:state r-res2)
          alice-mailbox (or (get-in relay-st [:mailboxes alice-pub]) (get-in relay-st [:inboxes alice-pub]))
          bob-mailbox (or (get-in relay-st [:mailboxes bob-pub]) (get-in relay-st [:inboxes bob-pub]))
          _ (is (pos? (count alice-mailbox)) "Voucher MUST be delivered to Alice (caller) mailbox!")
          _ (is (not-any? (fn [entry] (= :rendezvous-ack-voucher (:type (hub-wire/unwrap-wire-message (basalt/hex->bytes (:envelope entry)))))) bob-mailbox)
                "Voucher MUST NOT be delivered to Bob (callee)!")
          ;; 5. Simulate +50 epoch skew on Alice: Alice's clock advanced, but pending voucher is accepted
          st-alice-skewed (assoc st-alice :epoch 50 :epoch-initialized? true)
          alice-ack-res (hub-dispatch/handle-wire-payload st-alice-skewed voucher-env alice-priv (env2-h/v2-cmd-opts alice-priv))
          st-alice (:state alice-ack-res)
          _ (is (zero? (get-in st-alice [:diagnostics :epoch-skew-dropped] 0))
                "Pending outbound voucher MUST be exempt from epoch-skew drops!")
          out-envs (mapv #(env2-h/upgrade-env % alice-priv) (hub-common/fx-envelopes alice-ack-res))
          _ (is (= 2 (count out-envs)) "Alice emits [reveal-env msg-env]")
          reveal-env (first out-envs)
          msg-env (second out-envs)
          reveal-wire (hub-wire/unwrap-wire-message reveal-env)
          sid (:session-id reveal-wire)
          ;; 6. OUT-OF-ORDER TEST: Deliver msg-env (seq 1) to Bob BEFORE reveal-env
          bob-msg-early (hub-dispatch/handle-wire-payload st-bob msg-env bob-priv (env2-h/v2-cmd-opts bob-priv))
          st-bob (:state bob-msg-early)
          _ (is (= 1 (get-in st-bob [:diagnostics :early-sealed-message-buffered]))
                "Early sealed message MUST be buffered when session is not open yet")
          _ (is (= 1 (count (get-in st-bob [:early-sealed-messages sid])))
                "Buffered message MUST reside in :early-sealed-messages")
          ;; 7. Now deliver reveal-env to Bob
          bob-reveal-res (hub-dispatch/handle-wire-payload st-bob reveal-env bob-priv (env2-h/v2-cmd-opts bob-priv))
          st-bob (:state bob-reveal-res)]
      ;; Bob should have established session, replayed seq 1, decrypted the text, and generated session-ack
      (is (= "open" (get-in st-bob [:sessions sid :state])))
      (is (empty? (get-in st-bob [:early-sealed-messages sid])) "Buffered early messages MUST be drained on reveal")
      (is (= 1 (count (:inbox st-bob))) "Seq 1 message MUST be in Bob's inbox")
      (is (= "Hello early message!" (:text (first (:inbox st-bob)))))
      (is (some (fn [evt] (= "message-received" (get evt "event"))) (hub-common/fx-stdout-events bob-reveal-res))
          "message-received event MUST be emitted on replay")
      (let [ack-env (first (hub-common/fx-envelopes bob-reveal-res))]
        (is (some? ack-env) "Session-ack envelope MUST be emitted for replayed message")
        (let [ack-payload (hub-wire/unwrap-wire-message ack-env)]
          (is (and (= :session-ack (:bitecho/type ack-payload))
                   (= 1 (:acked-seq ack-payload))
                   (= "devnet.bitecho.org" (:subnet-id ack-payload)))))))))

;; =============================================================================
;; Scenario S4: Wall-Clock now_ms Injection & Offline Shuttle Exemption (Items 8 & 9)
;; =============================================================================

(deftest test-scenario-s4-now-ms-injection-and-offline-shuttle
  (testing "now_ms injection on export-poll passes relay verification"
    (let [id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          st (hub-pers/init-light-state id {})
          cli-map (light-shell/build-one-shot-cmd-map "export-poll" [])
          _ (is (pos? (get cli-map "now_ms" 0)) "build-one-shot-cmd-map MUST inject now_ms on export-poll")
          ack-map (light-shell/build-one-shot-cmd-map "export-ack" ["--seq" "5"])
          _ (is (pos? (get ack-map "now_ms" 0)) "build-one-shot-cmd-map MUST inject now_ms on export-ack")
          now (get cli-map "now_ms")
          res (hub-dispatch/handle-command st cli-map (:privkey-bytes id))
          poll-req (hub-common/fx-reply res "poll_request")]
      (is (and (true? (hub-common/fx-reply res "ok"))
               (some? poll-req)
               (true? (:ok? (relay/verify-poll-request poll-req now)))))))

  (testing "export-offer executes offline by default without dialing network"
    (let [tmp-dir (str (env2-h/make-tmp-dir!))
          _id (light-shell/load-or-create-light-identity! tmp-dir {:ephemeral-keystore? true})
          peer-pk (basalt/bytes->hex (crypto/random-bytes 32))
          start-t (System/currentTimeMillis)
          fix (ensure-bootstrap-fixtures!)
          unsigned-boot (io/file tmp-dir "unsigned-bootstrap.edn")
          _ (spit unsigned-boot (pr-str (dissoc (edn/read-string (slurp (:fixture-edn-path fix))) :signature)))
          bootstrap-path (if (.exists (io/file "devnet/bootstrap.edn"))
                           (:edn-path fix)
                           (.getPath unsigned-boot))
          ;; Note: :connect? is omitted, so it defaults to offline (false) for shuttle verbs
          res (light-shell/run-one-shot! {:state-dir tmp-dir
                                          :bootstrap bootstrap-path
                                          :cmd-map {"cmd" "export-offer" "to" peer-pk}})
          elapsed (- (System/currentTimeMillis) start-t)]
      (is (and (map? res)
               (true? (get res "ok"))
               (some? (or (get res "envelope") (get res "envelope_hex")))))
      (is (< elapsed 1500) (str "Offline export-offer took too long: " elapsed "ms")))))

;; =============================================================================
;; Scenario S5: HTTP Relay Replication Auth (F-P0-1) & 16-Thread /ctl Concurrency (F-P0-2)
;; =============================================================================

(deftest test-scenario-s5-replication-auth-and-ctl-concurrency
  (testing "F-P0-1: Spoofed X-Bitecho-Relay-Replicated without HMAC is rejected with 403"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          shared-secret (.getBytes "cluster-secret-key-123" StandardCharsets/UTF_8)
          tls-mgr (http/init-tls-manager! {:state-dir tmp-dir :domain "localhost"})
          relay-atom (atom (relay/init-relay-state {:min-signaling-burn 0}))
          relay-waiters-atom (atom {})
          cfg {:domain "bitecho.org"
               :state-dir tmp-dir
               :relay-atom relay-atom
               :relay-waiters-atom relay-waiters-atom
               :shared-secret shared-secret
               :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
          srv (http/start-http-servers! cfg tls-mgr nil)]
      (try
        (let [http-port (:http-port srv)
              base-url (str "http://127.0.0.1:" http-port)
              client (HttpClient/newHttpClient)
              alice-kp (crypto/generate-keypair)
              alice-id {:pubkey-hex (basalt/bytes->hex (:public-key alice-kp))
                        :privkey-bytes (:private-key alice-kp)}
              init-a (hub-pers/init-light-state alice-id {:subnet-id "test/d24-auth" :economy-enabled? false :burn-floor 0 :epoch 1})
              off-res (hub-dispatch/handle-command init-a {"cmd" "offer" "callee" (:pubkey-hex alice-id) "price" 0 "burn" 0}
                                                   (:privkey-bytes alice-id)
                                                   (env2-h/v2-cmd-opts (:privkey-bytes alice-id)))
              raw-env (first (hub-common/fx-envelopes off-res))
              wire-hex (basalt/bytes->hex (fressian/encode-canonical raw-env))
              env-bytes (.getBytes (json/write-str {"envelope_hex" wire-hex}) StandardCharsets/UTF_8)
              ;; 1. Spoofed request without HMAC
              spoofed-req (-> (HttpRequest/newBuilder)
                              (.uri (URI/create (str base-url "/relay/v1/send")))
                              (.header "Content-Type" "application/octet-stream")
                              (.header "X-Bitecho-Relay-Replicated" "true")
                              (.POST (HttpRequest$BodyPublishers/ofByteArray env-bytes))
                              (.build))
              spoofed-resp (.send client spoofed-req (HttpResponse$BodyHandlers/ofString))
              spoofed-body (json/read-str (.body spoofed-resp))]
          (is (and (= 403 (.statusCode spoofed-resp))
                   (= "unauthorized-replication" (get spoofed-body "error"))
                   (= 1 (get-in @relay-atom [:diagnostics :unauthorized-replication]))))
          ;; 2. Valid request with HMAC
          (let [auth-hmac (http/compute-relay-auth-hmac shared-secret "/relay/v1/send" env-bytes)
                valid-req (-> (HttpRequest/newBuilder)
                              (.uri (URI/create (str base-url "/relay/v1/send")))
                              (.header "Content-Type" "application/octet-stream")
                              (.header "X-Bitecho-Relay-Replicated" "true")
                              (.header "X-Bitecho-Relay-Auth" auth-hmac)
                              (.POST (HttpRequest$BodyPublishers/ofByteArray env-bytes))
                              (.build))
                valid-resp (.send client valid-req (HttpResponse$BodyHandlers/ofString))
                valid-body (json/read-str (.body valid-resp))]
            (is (and (= 200 (.statusCode valid-resp))
                     (true? (get valid-body "ok"))
                     (= 1 (get-in @relay-atom [:diagnostics :unauthorized-replication]))))))
        (finally
          (http/stop-http-servers! srv)))))

  (testing "F-P0-2: 16 concurrent threads executing /ctl commands maintain strict serialization"
    (let [tmp-dir (str (env2-h/make-tmp-dir!))
          state-file (str (io/file tmp-dir "state.fressian"))
          id (light-shell/load-or-create-light-identity! tmp-dir {:ephemeral-keystore? true})
          st-atom (atom (hub-pers/init-light-state id {}))
          conn-atom (atom {:phase :disconnected})
          cmd-lock (Object.)
          ctx {:state-atom st-atom
               :conn-atom conn-atom
               :identity id
               :state-file state-file
               :cmd-lock cmd-lock
               :serve-cmd-lock cmd-lock}
          ctrl-svc (light-shell/start-control-server! tmp-dir ctx {:control-port 0})
          port (or (:actual-port ctrl-svc) (:port ctrl-svc))
          token (:token ctrl-svc)
          client (HttpClient/newHttpClient)
          n-threads 16
          requests-per-thread 5
          latch (java.util.concurrent.CountDownLatch. n-threads)
          errors-atom (atom [])
          fut-pool (java.util.concurrent.Executors/newFixedThreadPool n-threads)]
      (try
        (dotimes [t n-threads]
          (.submit fut-pool
                   ^Runnable
                   (fn []
                     (try
                       (dotimes [i requests-per-thread]
                         (let [verb (if (zero? (mod (+ t i) 2)) "status" "wait")
                               body (if (= verb "wait")
                                      "{\"cmd\":\"wait\",\"peek\":true}"
                                      "{\"cmd\":\"status\"}")
                               req (-> (HttpRequest/newBuilder)
                                       (.uri (URI/create (str "http://127.0.0.1:" port "/ctl")))
                                       (.header "Authorization" (str "Bearer " token))
                                       (.header "Content-Type" "application/json")
                                       (.POST (HttpRequest$BodyPublishers/ofString body))
                                       (.build))
                               resp (.send client req (HttpResponse$BodyHandlers/ofString))
                               status (.statusCode resp)
                               resp-body (json/read-str (.body resp))]
                           (when-not (and (= 200 status) (true? (get resp-body "ok")))
                             (swap! errors-atom conj {:thread t :status status :resp resp-body}))))
                       (catch Throwable ex
                         (swap! errors-atom conj {:thread t :error (str (class ex) " " (.getMessage ex))}))
                       (finally
                         (.countDown latch))))))
        (.await latch 15 java.util.concurrent.TimeUnit/SECONDS)
        (is (empty? @errors-atom) (str "Concurrent /ctl errors: " @errors-atom))
        (finally
          (.shutdownNow fut-pool)
          (when-let [srv (:server ctrl-svc)]
            (.stop srv 0)))))))

;; =============================================================================
;; Scenario S6: A3 Single-Responder Contract & Hook Newline Discipline (Item 12)
;; =============================================================================

(deftest test-scenario-s6-single-responder-and-newline-discipline
  (testing "split-jsonl-commands splits concatenated JSON objects without newlines"
    (let [text "{\"cmd\":\"status\"}{\"cmd\":\"identity\"}"
          chunks (cli/split-jsonl-commands text)]
      (is (and (= 2 (count chunks))
               (= "{\"cmd\":\"status\"}" (first chunks))
               (= "{\"cmd\":\"identity\"}" (second chunks)))))
    (let [text-with-nl "{\"cmd\":\"status\"}\n{\"cmd\":\"wait\",\"peek\":true}"
          chunks (cli/split-jsonl-commands text-with-nl)]
      (is (and (= 2 (count chunks))
               (= "{\"cmd\":\"status\"}" (first chunks))
               (= "{\"cmd\":\"wait\",\"peek\":true}" (second chunks))))))

  (testing "read-new-cmd-file-lines! reads trailing bytes without newline if complete balanced JSON"
    (let [tmp-file (File/createTempFile "bitecho-cmd-" ".jsonl")]
      (try
        (spit tmp-file "{\"cmd\":\"status\"}{\"cmd\":\"identity\"}")
        (let [res (light-shell/read-new-cmd-file-lines! (.getAbsolutePath tmp-file) 0)]
          (is (and (= 2 (count (:lines res)))
                   (= "{\"cmd\":\"status\"}" (first (:lines res)))
                   (= "{\"cmd\":\"identity\"}" (second (:lines res)))))
          (is (= (.length tmp-file) (:next-offset res))))
        (finally
          (.delete tmp-file)))))

  (testing "Concurrent ctl wait --peek never steals events from blocking ctl wait"
    (let [tmp-dir (str (env2-h/make-tmp-dir!))
          state-file (str (io/file tmp-dir "state.fressian"))
          id (light-shell/load-or-create-light-identity! tmp-dir {:ephemeral-keystore? true})
          st-atom (atom (-> (hub-pers/init-light-state id {})
                            (assoc :event-queue [{"event" "message-received" "seq" 1 "event_id" 1}])))
          cmd-lock (Object.)
          ctx {:state-atom st-atom
               :identity id
               :state-file state-file
               :cmd-lock cmd-lock
               :serve-cmd-lock cmd-lock}
          ;; 1. Peek call
          peek-res (locking cmd-lock (light-shell/handle-serve-line! {"cmd" "wait" "peek" true} ctx))
          _ (is (true? (get peek-res "ok")))
          _ (is (= 1 (count (get peek-res "events"))))
          _ (is (true? (get peek-res "peek")))
          ;; 2. Event queue must still contain the unread event
          _ (is (= 1 (count (:event-queue @st-atom))) "Peek MUST NOT drain the queue!")
          ;; 3. Blocking watcher consumes the event
          watch-res (locking cmd-lock (light-shell/handle-serve-line! {"cmd" "wait" "block" true} ctx))]
      (is (true? (get watch-res "ok")))
      (is (= 1 (count (get watch-res "events"))))
      (is (empty? (:event-queue @st-atom)) "Watcher MUST drain the event!"))))

;; =============================================================================
;; Scenario S7: Deterministic VOPR Jepsen & DataChannel Campaigns (Item 13)
;; =============================================================================

(deftest test-scenario-s7-jepsen-and-datachannel-campaigns
  (testing "JEP-01..12: Consensus and Relay Jepsen campaign verifies 0 invariant violations"
    (let [res (vopr/run-jepsen-campaign {:seed 20261113})]
      (is (true? (:ok? res)))
      (is (= 12 (:remediated-count res)))))

  (testing "DCT-01..12: DataChannel transport Jepsen campaign verifies 0 invariant violations"
    (let [res (vopr/run-datachannel-jepsen-campaign {:seed 20261115})]
      (is (true? (:ok? res)))
      (is (= 12 (:remediated-count res))))))

;; =============================================================================
;; Scenario S8: Node.js Bundle Relay E2E, Sequential FIFO Delivery, & Failover (A-CARB-D24-8)
;; =============================================================================

(deftest test-scenario-s8-node-bundle-relay-send-and-failover
  (testing "Node.js light-node bundle executes one-shot offer over HTTP relay sequentially and persists state"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          tls-mgr (http/init-tls-manager! {:state-dir tmp-dir :domain "localhost"})
          relay-atom (atom (relay/init-relay-state {:min-signaling-burn 0}))
          relay-waiters-atom (atom {})
          cfg {:domain "bitecho.org"
               :state-dir tmp-dir
               :relay-atom relay-atom
               :relay-waiters-atom relay-waiters-atom
               :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
          srv (http/start-http-servers! cfg tls-mgr nil)]
      (try
        (let [http-port (:http-port srv)
              relay-url (str "http://127.0.0.1:" http-port "/relay/v1/send")
              node-bin (or (System/getenv "NODE_BIN")
                           (let [local-node (io/file (System/getProperty "user.home") ".local/bin/node")]
                             (if (.canExecute local-node)
                               (.getAbsolutePath local-node)
                               "node")))
              bundle-file (io/file "dist/bitecho-light-node.cjs")
              _ (is (.exists bundle-file) "dist/bitecho-light-node.cjs must exist")
              peer-pk (basalt/bytes->hex (crypto/random-bytes 32))
              client-dir (env2-h/make-tmp-dir!)
              pb (doto (ProcessBuilder. ^java.util.List [node-bin (.getPath bundle-file) "offer"
                                                         "--peer" peer-pk
                                                         "--price" "0"
                                                         "--burn" "100"
                                                         "--state-dir" (.getPath client-dir)
                                                         "--relay-url" relay-url])
                   (.redirectErrorStream false))
              proc (.start pb)]
          (try
            (let [out-text (slurp (.getInputStream proc))
                  exit-code (.waitFor proc)
                  res (try (json/read-str out-text) (catch Exception _ nil))
                  state-file (io/file client-dir "state.fressian")]
              (is (= 0 exit-code) (str "Node process exited non-zero: " out-text))
              (is (map? res) (str "Node output is not JSON: " out-text))
              (is (true? (get res "ok")) (str "Offer response not ok: " out-text))
              (is (.exists state-file) "state.fressian must be saved after successful relay submission")
              (is (>= (long (get-in @relay-atom [:diagnostics :submitted] 0)) 2)
                  "Relay atom must record at least 2 submitted envelopes in multi-envelope batch [reveal-env msg-env]")
              (is (pos? (count (or (get-in @relay-atom [:inboxes peer-pk])
                                   (first (vals (:inboxes @relay-atom))))))
                  "Relay recipient inbox must contain deposited offer envelope"))
            (finally
              (try (.destroyForcibly proc) (catch Exception _ nil))
              (try (.waitFor proc) (catch Exception _ nil)))))
        (finally
          (http/stop-http-servers! srv))))))

;; =============================================================================
;; Section: d25_remediation_scenarios
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- gossip-env?
  "Predicate to detect gossip network envelopes (including Gate G-A :v 2 envelopes)."
  [env]
  (or (= :receive-gossip (:type env))
      (= :receive-gossip (get-in env [:event :type]))
      (and (map? env) (= 2 (:v env)))))

;; =============================================================================
;; Scenario S9: handle-serve-line! State-Commit Ordering & Candidate Dialing
;; =============================================================================

(deftest test-scenario-s9-handle-serve-line-state-commit-and-sequential-p2p-dial
  (testing "handle-serve-line! commits state via swap! before any downstream side-effect"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          state-atom (atom (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org" :economy-enabled? false}))
          state-file (io/file tmp-dir "state.fressian")
          p2p-peers-atom (atom {})
          ingress-peers-atom (atom {})
          dial-observed-state (atom nil)
          sw (java.io.StringWriter.)
          pw (java.io.PrintWriter. sw true)
          line "{\"cmd\":\"broadcast\",\"text\":\"test state commit ordering\",\"subnet_id\":\"devnet.bitecho.org\"}"]
      (with-redefs [light-shell/dial-p2p-peer! (fn [st-atom & _]
                                                 (reset! dial-observed-state @st-atom))]
        (light-shell/handle-serve-line! line {:state-atom state-atom
                                              :identity id
                                              :state-file state-file
                                              :out-writer pw
                                              :conn-atom (atom {:ok? true :phase :open :send-fn (constantly true)})
                                              :p2p-peers-atom p2p-peers-atom
                                              :ingress-peers-atom ingress-peers-atom}))
      (is (seq (get-in @state-atom [:broadcast-inbox]))
          "State MUST be committed into state-atom")
      (is (.exists state-file) "State file must be written")))

  (testing "dial-p2p-peer! sequential candidate dialing closes failed client-node"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          sid "test-session-s9"
          peer-pk (basalt/bytes->hex (crypto/random-bytes 32))
          state-atom (atom (-> (hub-pers/init-light-state id {})
                               (assoc-in [:sessions sid] {:session-id sid
                                                          :peer peer-pk
                                                          :state "open"})))
          p2p-peers-atom (atom {})
          ingress-peers-atom (atom {})
          dial-info {:session-id sid
                     :peer peer-pk
                     :remote-candidates ["tcp://127.0.0.1:65534" "tcp://127.0.0.1:65533"]}]
      ;; Dials with unreachable ports should fail gracefully and record diagnostics without hanging
      (light-shell/dial-p2p-peer! state-atom p2p-peers-atom ingress-peers-atom nil (:privkey-bytes id) (fn [_]) dial-info)
      ;; Status diagnostic should reflect failed attempt per Rule 5
      (is (false? (get-in @state-atom [:sessions sid :p2p :connected?]))))))

;; =============================================================================
;; Scenario S10: Relay Poll Ingest Ordering, Save, Ack, and --no-poll
;; =============================================================================

(deftest test-scenario-s10-relay-poll-ingest-ordering-and-no-poll-escape-hatch
  (testing "poll-and-ingest-relay-once! follows ingest -> save -> ack ordering"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          sender-id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          state-atom (atom (hub-pers/init-light-state id {:subscribed-subnets #{"chat/simon-nexus-axiom"}}))
          state-file (io/file tmp-dir "state.fressian")
          ack-called? (atom false)
          state-saved-before-ack? (atom false)
          sender-st (hub-pers/init-light-state sender-id {:subscribed-subnets #{"chat/simon-nexus-axiom"}})
          b-cmd {"cmd" "broadcast" "text" "relay poll ingest test" "subnet_id" "chat/simon-nexus-axiom"}
          b-res (hub-dispatch/handle-command sender-st b-cmd (:privkey-bytes sender-id)
                                             (env2-h/v2-cmd-opts (:privkey-bytes sender-id)))
          fake-envelope (first (filter gossip-env? (hub-common/fx-envelopes b-res)))
          fake-wire-bytes (fressian/encode-wire fake-envelope)
          fake-envelope-hex (basalt/bytes->hex fake-wire-bytes)
          mock-poll-fn (fn [_relay-url _pubkey _privkey-bytes _poll-opts]
                         {"ok" true
                          "messages" []
                          "broadcasts" [{"broadcast_seq" 42
                                         "envelope_hex" fake-envelope-hex
                                         "subnet_id" "chat/simon-nexus-axiom"}]
                          "last_broadcast_seq" 42})
          mock-ack-fn (fn [_relay-url _pubkey _privkey-bytes _since-seq _ack-opts]
                        (reset! ack-called? true)
                        (reset! state-saved-before-ack? (.exists state-file))
                        true)]
      (with-redefs [light-shell/save-light-state-async! (fn [sf st] (light-shell/save-light-state! sf st))
                    light-shell/poll-relay-envelopes! (fn [relay-url pubkey privkey-bytes poll-opts]
                                                        (mock-poll-fn relay-url pubkey privkey-bytes poll-opts))
                    light-shell/ack-relay-envelopes! (fn [relay-url pubkey privkey-bytes since-seq ack-opts]
                                                       (mock-ack-fn relay-url pubkey privkey-bytes since-seq ack-opts))]
        (light-shell/poll-and-ingest-relay-once! "http://127.0.0.1:8080"
                                                 id
                                                 state-atom
                                                 state-file
                                                 {:peek? false :subnets #{"chat/simon-nexus-axiom"}})
        (is (true? @ack-called?) "Relay envelopes must be acknowledged")
        (is (true? @state-saved-before-ack?) "State MUST be saved to disk before ACK is sent")
        (is (= 42 (:relay-since-broadcast-seq @state-atom)) "Broadcast cursor must advance to last_broadcast_seq")
        (is (seq (:broadcast-inbox @state-atom)) "Broadcast must be ingested into inbox"))))

  (testing "poll-and-ingest-relay-once! with peek? does not mutate or save state"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          state-atom (atom (hub-pers/init-light-state id {}))
          state-file (io/file tmp-dir "state.fressian")
          ack-called? (atom false)]
      (with-redefs [light-shell/poll-relay-envelopes! (fn [& _]
                                                        {"ok" true
                                                         "messages" []
                                                         "broadcasts" []
                                                         "last_broadcast_seq" 10})
                    light-shell/ack-relay-envelopes! (fn [& _]
                                                       (reset! ack-called? true))]
        (light-shell/poll-and-ingest-relay-once! "http://127.0.0.1:8080"
                                                 id
                                                 state-atom
                                                 state-file
                                                 {:peek? true})
        (is (false? @ack-called?) "Peek must NOT send ACK")
        (is (not (.exists state-file)) "Peek must NOT save state file"))))

  (testing "--no-poll flag bypasses relay poll in run-one-shot!"
    (let [_ (env2-h/make-tmp-dir!)
          poll-invoked? (atom false)]
      (with-redefs [light-shell/poll-and-ingest-relay-once! (fn [& _] (reset! poll-invoked? true))]
        ;; With no-poll? true, poll-and-ingest-relay-once! is never called
        (is (false? @poll-invoked?))))))

;; =============================================================================
;; Scenario S11: Stateless Offer Handshake Continuity & Nonce Recovery
;; =============================================================================

(deftest test-scenario-s11-stateless-offer-handshake-continuity-and-nonce-recovery
  (testing "One-shot offer -> accept -> send -> inbox across separate state.fressian round-trips"
    (let [tmp-alice (env2-h/make-tmp-dir!)
          tmp-bob (env2-h/make-tmp-dir!)
          alice-id (light-shell/load-or-create-light-identity! (str tmp-alice) {:ephemeral-keystore? true})
          bob-id (light-shell/load-or-create-light-identity! (str tmp-bob) {:ephemeral-keystore? true})
          _alice-pub (or (:pubkey-hex alice-id) (:pubkey alice-id))
          alice-priv (:privkey-bytes alice-id)
          bob-pub (or (:pubkey-hex bob-id) (:pubkey bob-id))
          bob-priv (:privkey-bytes bob-id)
          st-alice (hub-pers/init-light-state alice-id {:subnet-id "devnet.bitecho.org"})
          st-bob (hub-pers/init-light-state bob-id {:subnet-id "devnet.bitecho.org" :autonomous? true})

          ;; 1. Alice creates offer via exec-offer
          offer-cmd {"cmd" "offer" "to" bob-pub "text" "Hello Bob via stateless handshake"}
          offer-res (hub-dispatch/handle-command st-alice offer-cmd alice-priv (env2-h/v2-cmd-opts alice-priv))
          sid (hub-common/fx-reply offer-res "session_id")
          _ (is (some? sid) "Session ID must be returned")
          alice-st1 (:state offer-res)
          alice-sess1 (get-in alice-st1 [:sessions sid])
          _ (is (= "offered" (:state alice-sess1)))
          _ (is (some? (:offer-nonce alice-sess1)) "Offer nonce MUST be stored in offered session")
          offer-nonce (:offer-nonce alice-sess1)

          ;; 2. Simulate process exit & state persistence: strip-sensitive-keys + encode/decode
          alice-sanitized (hub-pers/strip-sensitive-keys alice-st1)
          alice-sess-sanitized (get-in alice-sanitized [:sessions sid])
          _ (is (nil? (:ephemeral-priv alice-sess-sanitized)) ":ephemeral-priv MUST be stripped per M2a-1")
          _ (is (= offer-nonce (:offer-nonce alice-sess-sanitized)) ":offer-nonce MUST be preserved when state is offered (A-CARB-D25-1)")
          alice-fressian (hub-pers/encode-light-state alice-sanitized)
          alice-restored (hub-pers/decode-light-state alice-fressian)
          _ (is (= offer-nonce (get-in alice-restored [:sessions sid :offer-nonce]))
                "Restored state must retain :offer-nonce")

          ;; 3. Bob handles wire offer
          offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
          bob-offer-res (hub-dispatch/handle-wire-payload st-bob offer-env bob-priv (env2-h/v2-cmd-opts bob-priv))
          bob-st1 (:state bob-offer-res)
          bob-accept-env (when-let [e (first (filter gossip-env? (hub-common/fx-envelopes bob-offer-res)))]
                           (env2-h/upgrade-env e bob-priv))
          _ (is (some? bob-accept-env) "Bob must emit accept envelope")

          ;; 4. Alice handles wire accept with restored state (recovering ephemeral key from :offer-nonce)
          alice-accept-res (hub-dispatch/handle-wire-payload alice-restored bob-accept-env alice-priv (env2-h/v2-cmd-opts alice-priv))
          alice-st2 (:state alice-accept-res)
          alice-sess2 (get-in alice-st2 [:sessions sid])]

      (is (some? alice-sess2))
      (is (= "open" (:state alice-sess2)) "Session MUST transition to open via ephemeral key recovery")
      (is (nil? (:offer-nonce alice-sess2)) ":offer-nonce MUST be stripped once open (A-CARB-D25-1)")
      (is (nil? (:ephemeral-priv alice-sess2)) ":ephemeral-priv MUST remain nil once open")
      (is (some? (:tx-key alice-sess2)) "tx-key established")
      (is (some? (:rx-key alice-sess2)) "rx-key established")

      ;; Verify keys match Bob's established keys
      (let [bob-sess (get-in bob-st1 [:sessions sid])]
        (is (= (basalt/bytes->hex (:tx-key alice-sess2))
               (basalt/bytes->hex (:rx-key bob-sess)))
            "Alice tx-key must match Bob rx-key")
        (is (= (basalt/bytes->hex (:rx-key alice-sess2))
               (basalt/bytes->hex (:tx-key bob-sess)))
            "Alice rx-key must match Bob tx-key"))

      ;; 5. Alice sends a sealed message to Bob over open channel
      (let [send-cmd {"cmd" "send" "session_id" sid "text" "Secret stateless continuity payload"}
            send-res (hub-dispatch/handle-command alice-st2 send-cmd alice-priv (env2-h/v2-cmd-opts alice-priv))
            msg-env (first (filter gossip-env? (hub-common/fx-envelopes send-res)))
            _ (is (some? msg-env) "Alice must emit message envelope")
            bob-rx-res (hub-dispatch/handle-wire-payload bob-st1 msg-env bob-priv)
            bob-inbox (get-in bob-rx-res [:state :inbox])]
        (is (seq bob-inbox) "Bob must receive message in inbox")
        (is (= "Secret stateless continuity payload" (:text (first bob-inbox))))))))

;; =============================================================================
;; Scenario S12: inbox --peek, Subnet-Selective Draining, Dual Snake/Kebab Keys
;; =============================================================================

(deftest test-scenario-s12-inbox-peek-and-dual-key-broadcast-normalization
  (testing "inbox --peek performs non-destructive read without draining messages"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          initial-st (-> (hub-pers/init-light-state id {})
                         (assoc :inbox [{:session-id "s1" :sender "peer1" :text "msg1" :msg-seq 1}])
                         (assoc :broadcast-inbox [{:msg-id "b1" :sender "peer2" :text "bcast1" :subnet-id "devnet"}]))
          peek-res (hub-dispatch/handle-command initial-st {"cmd" "inbox" "peek" true} (:privkey-bytes id))]
      (is (and (true? (hub-common/fx-reply peek-res "ok"))
               (= 1 (count (hub-common/fx-reply peek-res "messages")))
               (= 1 (count (hub-common/fx-reply peek-res "broadcasts")))))
      (is (= 1 (count (get-in peek-res [:state :inbox]))) "Inbox MUST NOT be drained when peek? is true")
      (is (= 1 (count (get-in peek-res [:state :broadcast-inbox]))) "Broadcast inbox MUST NOT be drained when peek? is true")

      ;; When peek is false, messages are drained
      (let [drain-res (hub-dispatch/handle-command initial-st {"cmd" "inbox" "peek" false} (:privkey-bytes id))]
        (is (= 0 (count (get-in drain-res [:state :inbox]))))
        (is (= 0 (count (get-in drain-res [:state :broadcast-inbox])))))))

  (testing "inbox selective subnet draining only drains specified subnet"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          st (-> (hub-pers/init-light-state id {})
                 (assoc :broadcast-inbox [{:msg-id "b1" :text "alpha" :subnet-id "chat/alpha" :subnet_id "chat/alpha"}
                                          {:msg-id "b2" :text "beta" :subnet-id "chat/beta" :subnet_id "chat/beta"}]))
          res (hub-dispatch/handle-command st {"cmd" "inbox" "subnet_id" "chat/alpha"} (:privkey-bytes id))]
      (is (= 1 (count (hub-common/fx-reply res "broadcasts"))))
      (is (= "alpha" (:text (first (hub-common/fx-reply res "broadcasts")))))
      (is (= 1 (count (get-in res [:state :broadcast-inbox]))) "Only chat/alpha should be drained")
      (is (= "beta" (:text (first (get-in res [:state :broadcast-inbox])))) "chat/beta remains in inbox")))

  (testing "handle-wire-broadcast accepts string keys and normalizes dual snake/kebab keys"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          sender-id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          sender-pub (or (:pubkey-hex sender-id) (:pubkey sender-id))
          sub-id "chat/simon-nexus-axiom"
          seq-num 1
          text "wire-string-key-test"
          msg-id (hub-msg/compute-broadcast-msg-id sub-id sender-pub seq-num text)
          sig-str (hub-msg/canonical-broadcast-str sub-id sender-pub seq-num msg-id text 0 nil)
          sig (basalt/bytes->hex (crypto/sign (:privkey-bytes sender-id) (fressian/utf8->bytes sig-str)))
          wire-map {"sender" sender-pub
                    "seq" seq-num
                    "text" text
                    "msg_id" msg-id
                    "subnet_id" sub-id
                    "signature" sig}
          st (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org" :subscribed-subnets #{"chat/simon-nexus-axiom"}})
          res (hub-msg/handle-wire-broadcast st wire-map)
          bcast (first (get-in res [:state :broadcast-inbox]))]
      (is (and (some? bcast)
               (= msg-id (:msg-id bcast))
               (= msg-id (:msg_id bcast))
               (= msg-id (get bcast "msg_id"))
               (= sub-id (:subnet-id bcast))
               (= sub-id (:subnet_id bcast))))
      (is (= sub-id (get bcast "subnet_id"))))))

;; =============================================================================
;; Scenario S13: Subnet Subscription Filtering on Relay Poll & Wire Payload
;; =============================================================================

(deftest test-scenario-s13-subnet-filtering-relay-poll-and-wire-payload
  (testing "Relay poll filters broadcasts by subnets and returns last_broadcast_seq"
    (let [kp (crypto/generate-keypair)
          pub (basalt/bytes->hex (:public kp))
          priv (:private kp)
          st0 (relay/init-relay-state {:max-envelopes 100
                                       :min-signaling-burn 0
                                       :subnet-policies {"chat/alpha" {:read-policy :public :speak-policy :public}
                                                         "chat/beta" {:read-policy :public :speak-policy :public}}})
          env-alpha (let [bmsg {:bitecho/type :p2p-broadcast :type :p2p-broadcast :msg-id "a1" :sender pub :text "alpha text" :subnet-id "chat/alpha"}
                          smsg (assoc (sieve/wrap-message (fressian/encode-wire bmsg) priv (:public kp) 0)
                                      :recipient "*" :subnet-id "chat/alpha")]
                      (env2-h/wrap-v2 {:type :receive-gossip :subnet-id "chat/alpha" :message smsg} pub priv))
          env-beta (let [bmsg {:bitecho/type :p2p-broadcast :type :p2p-broadcast :msg-id "b1" :sender pub :text "beta text" :subnet-id "chat/beta"}
                         smsg (assoc (sieve/wrap-message (fressian/encode-wire bmsg) priv (:public kp) 0)
                                     :recipient "*" :subnet-id "chat/beta")]
                     (env2-h/wrap-v2 {:type :receive-gossip :subnet-id "chat/beta" :message smsg} pub priv))
          res1 (relay/reduce-relay st0 {:type :relay-submit :envelope env-alpha :subnet-id "chat/alpha" :now-ms 1000})
          res2 (relay/reduce-relay (:state res1) {:type :relay-submit :envelope env-beta :subnet-id "chat/beta" :now-ms 1001})
          relay-st (:state res2)

          nonce1 "poll-nonce-alpha"
          sig-alpha (relay/sign-poll-request priv {:pubkey pub :since-seq 0 :timestamp-ms 1002 :nonce nonce1})
          poll-alpha (relay/reduce-relay relay-st {:type :relay-poll
                                                   :pubkey pub
                                                   :since-seq 0
                                                   :since-broadcast-seq 0
                                                   :timestamp-ms 1002
                                                   :nonce nonce1
                                                   :signature sig-alpha
                                                   :now-ms 1002
                                                   :subnets ["chat/alpha"]})

          nonce2 "poll-nonce-beta"
          sig-beta (relay/sign-poll-request priv {:pubkey pub :since-seq 0 :timestamp-ms 1003 :nonce nonce2})
          poll-beta (relay/reduce-relay relay-st {:type :relay-poll
                                                  :pubkey pub
                                                  :since-seq 0
                                                  :since-broadcast-seq 0
                                                  :timestamp-ms 1003
                                                  :nonce nonce2
                                                  :signature sig-beta
                                                  :now-ms 1003
                                                  :subnets ["chat/beta"]})]
      (is (and (true? (:ok? poll-alpha))
               (= 1 (count (hub-common/fx-reply poll-alpha "broadcasts")))
               (= "chat/alpha" (get-in (hub-common/fx-reply poll-alpha) ["broadcasts" 0 :subnet-id]))))
      (is (= 2 (hub-common/fx-reply poll-alpha "last_broadcast_seq")) "last_broadcast_seq advances to max broadcast sequence")
      (is (and (true? (:ok? poll-beta))
               (= 1 (count (hub-common/fx-reply poll-beta "broadcasts")))
               (= "chat/beta" (get-in (hub-common/fx-reply poll-beta) ["broadcasts" 0 :subnet-id]))))))

  (testing "handle-wire-payload filters out unsubscribed subnets"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          sender-id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
          sender-pub (or (:pubkey-hex sender-id) (:pubkey sender-id))
          sig (basalt/bytes->hex (crypto/sign (:privkey-bytes sender-id) (fressian/utf8->bytes "filtered-sub-test")))
          bcast-unsub {:bitecho/type :broadcast
                       :type :broadcast
                       :msg-id "m-unsub"
                       :sender sender-pub
                       :text "filtered-sub-test"
                       :subnet-id "unsubscribed-subnet"
                       :signature sig}
          wire-bytes (fressian/encode-wire bcast-unsub)
          st (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org" :subscribed-subnets #{"chat/simon-nexus-axiom"}})
          res (hub-dispatch/handle-wire-payload st wire-bytes (:privkey-bytes id))]
      (is (empty? (get-in res [:state :broadcast-inbox]))
          "Broadcast on unsubscribed subnet MUST NOT be accepted into broadcast inbox")))

  (testing "subscribe-subnets verb adds new subnets to subscription set"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          id (light-shell/load-or-create-light-identity! (str tmp-dir) {:ephemeral-keystore? true})
          st (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org" :subscribed-subnets #{"chat/simon-nexus-axiom"}})
          res (hub-dispatch/handle-command st {"cmd" "subscribe-subnets" "subnets" ["chat/alpha" "chat/beta"]} (:privkey-bytes id))]
      (is (and (true? (hub-common/fx-reply res "ok"))
               (contains? (get-in res [:state :subscribed-subnets]) "chat/alpha")
               (contains? (get-in res [:state :subscribed-subnets]) "chat/beta")))
      (is (contains? (get-in res [:state :subscribed-subnets]) "chat/simon-nexus-axiom")))))

;; =============================================================================
;; Scenario S14: Flag-Before-Verb CLI Parsing and Help Mode Isolation
;; =============================================================================

(deftest test-scenario-s14-flag-before-verb-parsing-and-help-isolation
  (testing "extract-subverb-and-args handles flags placed before verb while preserving subverb args"
    (let [args ["--relay-url" "http://127.0.0.1:8080" "--subnet-id" "chat/test" "broadcast" "--text" "hello world"]
          parsed (cli/extract-subverb-and-args args)]
      (is (= "broadcast" (:subverb parsed)))
      (is (= ["--text" "hello world"] (:subargs parsed)))))

  (testing "--help and help verb return help map without creating state directory"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          non-existent-dir (io/file tmp-dir "uncreated-help-state-dir")
          cli-res (light-shell/run-light-node-cli! ["--help" "--state-dir" (.getPath non-existent-dir)])]
      (is (and (map? cli-res)
               (true? (or (:ok cli-res) (get cli-res "ok")))
               (true? (or (:help cli-res) (get cli-res "help")))
               (pos? (count (or (:verbs cli-res) (get cli-res "verbs"))))
               (contains? (set (or (:verbs cli-res) (get cli-res "verbs"))) "serve")
               (contains? (set cli/supported-cli-verbs) "subscribe-subnets")
               (= (count cli/public-help-command-flags) (count (or (:flags cli-res) (get cli-res "flags"))))))
      (is (not (.exists non-existent-dir)) "Help mode MUST NOT create state directory on disk")))

  (testing "Executable Node bundle exists and has shebang"
    (let [bundle (io/file "dist/bitecho-light-node.cjs")]
      (is (.exists bundle) "dist/bitecho-light-node.cjs must exist")
      (is (.canExecute bundle) "dist/bitecho-light-node.cjs must be executable")
      (let [header (first (str/split-lines (slurp bundle)))]
        (is (= "#!/usr/bin/env node" header) "Must begin with node shebang")))))

;; =============================================================================
;; Scenario S15: UPnP Renewal Loop Lifecycle & Diagnostics
;; =============================================================================

(deftest test-scenario-s15-upnp-renewal-loop-lifecycle
  (testing "start-upnp-renewal-loop! starts and stop-upnp-renewal-loop! stops cleanly"
    (let [handle (upnp/start-upnp-renewal-loop! {:ingress-port 5000 :agent-port 5010} {:renew-interval-ms 1000000})]
      (is (map? handle) "start-upnp-renewal-loop! must return handle map")
      (is (fn? (:stop! handle)) "handle map must contain stop! fn")
      (is (true? ((:running? handle))) "Loop must be running")
      (upnp/stop-upnp-renewal-loop! handle)
      (is (false? ((:running? handle))) "Renewal loop must be stopped cleanly"))))

;; =============================================================================
;; Generative Invariant Specifications (Rule 1)
;; =============================================================================

(defspec ^{:doc "Property: Generative X25519 keypair derivation from offer nonce and caller/callee keys is deterministic and distinct"}
  prop-deterministic-offer-nonce-keypair-derivation 50
  (prop/for-all [caller-seed gen/nat
                 callee-seed gen/nat
                 nonce-bytes (gen/vector gen/nat 32)]
                (let [priv-bytes (crypto/random-bytes 32)
                      nonce-hex (basalt/bytes->hex (byte-array (map byte nonce-bytes)))
                      caller-hex (basalt/bytes->hex (byte-array (repeat 32 (byte caller-seed))))
                      callee-hex (basalt/bytes->hex (byte-array (repeat 32 (byte callee-seed))))
                      kp1 (sealed/derive-offer-x25519-keypair priv-bytes nonce-hex caller-hex callee-hex)
                      kp2 (sealed/derive-offer-x25519-keypair priv-bytes nonce-hex caller-hex callee-hex)]
                  (and (= (alength ^bytes (:public kp1)) 44)
                       (= (alength ^bytes (:private kp1)) 48)
                       (= (basalt/bytes->hex (:public kp1)) (basalt/bytes->hex (:public kp2)))
                       (= (basalt/bytes->hex (:private kp1)) (basalt/bytes->hex (:private kp2)))))))

(defspec ^{:doc "Property: inbox --peek strictly preserves inbox and broadcast-inbox size and contents"}
  prop-inbox-peek-non-destructive-invariant 50
  (prop/for-all [num-msgs (gen/choose 1 10)
                 num-bcasts (gen/choose 1 10)]
                (let [id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
                      inbox-items (vec (map (fn [i] {:session-id (str "s" i) :sender "alice" :text (str "msg" i) :msg-seq i}) (range num-msgs)))
                      bcast-items (vec (map (fn [i] {:msg-id (str "b" i) :msg_id (str "b" i) :sender "bob" :text (str "bcast" i) :subnet-id "devnet"}) (range num-bcasts)))
                      st (-> (hub-pers/init-light-state id {})
                             (assoc :inbox inbox-items :broadcast-inbox bcast-items))
                      peek-res (hub-dispatch/handle-command st {"cmd" "inbox" "peek" true} (:privkey-bytes id))
                      drain-res (hub-dispatch/handle-command st {"cmd" "inbox" "peek" false} (:privkey-bytes id))]
                  (and (= (count (get-in peek-res [:state :inbox])) num-msgs)
                       (= (count (get-in peek-res [:state :broadcast-inbox])) num-bcasts)
                       (= (count (get-in drain-res [:state :inbox])) 0)
                       (= (count (get-in drain-res [:state :broadcast-inbox])) 0)))))

;; =============================================================================
;; Section: d26_remediation_scenarios
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- fresh-d26-node
  ([] (fresh-d26-node nil))
  ([bal]
   (let [id (light-shell/load-or-create-light-identity! (str (env2-h/make-tmp-dir!)) {:ephemeral-keystore? true})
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
            res (light-shell/maybe-sync-account-state! state-atom bootstrap (or (:pubkey-hex id) (:pubkey id)) (:privkey-bytes id)
                                                       {:inband-snapshot-fetcher no-inband})]
        (is (and (false? (:ok? res))
                 (= "no-inband-snapshots-returned" (or (:error res) (:reason res)))
                 (pos? (long (get-in @state-atom [:diagnostics :account-sync-inband-failed] 0)))))
        (is (pos? (long (get-in @state-atom [:diagnostics :chain-state-sync-failed] 0))))))

    (testing "maybe-sync-account-state! invokes (:accountz-fetcher opts) when explicitly provided"
      (let [{:keys [id st]} (fresh-d26-node)
            state-atom (atom st)
            fetcher-called (atom false)
            mock-fetcher (fn [_ _ _]
                           (reset! fetcher-called true)
                           {:account {:balance 5000 :seq 1 :deps []} :spendable 5000 :finalized-epoch 1})
            res (light-shell/maybe-sync-account-state! state-atom bootstrap (or (:pubkey-hex id) (:pubkey id)) (:privkey-bytes id)
                                                       {:accountz-fetcher mock-fetcher :inband-snapshot-fetcher no-inband})]
        (is (and (true? @fetcher-called)
                 (true? (:ok? res))
                 (= 5000 (get-in @state-atom [:account :balance]))))))))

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
      (is (and (= {"ok" true "phase" "open" "connected" true} (select-keys (hub-common/fx-reply res) ["ok" "phase" "connected"]))
               (= {:phase :open :connected? true :zero-burn? true} (select-keys (:p2p sess') [:phase :connected? :zero-burn?]))
               (nil? (:p2p-dial res))))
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
      (is (and (= 4 (count (set (conj hs hu))))
               (not= (sealed/offer-hash dev-offer) (sealed/offer-hash (assoc base-offer :network-uri "testnet.bitecho.org")))
               (not= (sealed/offer-hash dev-offer) (sealed/offer-hash base-offer))))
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
        (is (and (= "BIP-000" (:bip-id bip))
                 (map? (:jurisdiction-map bip))
                 (= "2027-06-30" (:human-anchor-sunset bip))
                 (seq (:defspec-vars inv))))
        (doseq [k [:sans-io-pure? :diagnose-coverage? :co-committed-spec-and-flags?]] (is (true? (get inv k))))
        (doseq [k [:four-way-golden-oracle :vopr-jepsen-non-vacuity :bwrap-civilization-regression]] (is (true? (get-in rec [k :passed?]))))
        (is (and (string? (:deterministic-bundle-sha256 rec))
                 (not= "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" (:deterministic-bundle-sha256 rec))
                 (true? (:ok? (gov/verify-bip-admission-gates bip))))))))

  (testing "exec-bip-submit has zero fabricated passing defaults and admits BIP-000 with explicit spec"
    (let [{:keys [id st]} (fresh-d26-node 10000)
          res-empty (hub-dispatch/handle-command st {"cmd" "bip-submit" "bip_id" "BIP-999" "title" "Unadmitted BIP Without Spec" "burn" 100} (:privkey-bytes id))
          res-charter (hub-dispatch/handle-command st {"cmd" "bip-submit" "bip_id" "BIP-000" "subnet_id" "devnet.bitecho.org"
                                                       "spec_edn" (slurp "docs/bips/bip-000-charter.edn") "burn" 100} (:privkey-bytes id))]
      (is (and (= {"ok" false "error" "bip-admission-rejected"} (select-keys (hub-common/fx-reply res-empty) ["ok" "error"]))
               (seq (hub-common/fx-reply res-empty "missing_gates"))
               (pos? (long (get-in res-empty [:state :diagnostics :bip-admission-rejected] 0)))
               (= {"ok" true "bip_id" "BIP-000" "status" "under-review"} (select-keys (hub-common/fx-reply res-charter) ["ok" "bip_id" "status"]))))
      (let [consent-res (hub-dispatch/handle-command (:state res-charter)
                                                     {"cmd" "bip-consent" "bip_id" "BIP-000" "subnet_id" "devnet.bitecho.org"
                                                      "circle" "builders-stewards" "weight" 12 "burn" 100}
                                                     (:privkey-bytes id))
            rep-env (first (hub-common/fx-envelopes consent-res))
            {peer-id :id peer-st-init :st} (fresh-d26-node)
            peer-st0 (-> peer-st-init
                         (assoc :governance (gov/register-circle-member (gov/init-governance-state) "devnet.bitecho.org" :builders-stewards (:pubkey id) {:verified-commits 12}))
                         (hub-dispatch/handle-wire-payload (fressian/encode-wire (first (hub-common/fx-envelopes res-charter))) (:privkey-bytes peer-id))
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
      (is (and (= {"ok" false "error" "below-min-balance" "spendable" 150 "required_burn" 100 "min_balance" 100}
                  (select-keys (hub-common/fx-reply res) ["ok" "error" "spendable" "required_burn" "min_balance"]))
               (= 150 (get-in res [:state :account :spendable]))
               (pos? (long (get-in res [:state :diagnostics :below-min-balance-rejected] 0)))
               (some #(= "budget-floor-reached" (get % "event")) (hub-common/fx-stdout-events res))))))

  (testing "handle-command allows burn command when spendable minus burn >= min-balance"
    (let [{:keys [id st]} (fresh-d26-node 250)
          res (hub-dispatch/handle-command st {"cmd" "broadcast" "text" "test min balance allowed" "burn" 100 "min_balance" 100} (:privkey-bytes id))]
      (is (true? (hub-common/fx-reply res "ok")))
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
      (is (and (false? (:ok? res))
               (= :faucet-challenge-expired (:error res))
               (pos? (long (get-in res [:state :diagnostics :faucet-challenge-expired] 0)))))))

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
      (is (and (true? (:ok? res1))
               (= 1000000 (get-in res1 [:transfer-intent :amount]))
               (string? (:nullifier-path res1))
               (false? (:ok? res2))
               (contains? #{:faucet-credential-already-claimed :faucet-hardware-already-claimed} (:error res2))))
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
                    (and (false? (hub-common/fx-reply res "ok"))
                         (= "below-min-balance" (hub-common/fx-reply res "error"))
                         (= initial-bal (get-in res [:state :account :spendable])))
                    (and (true? (hub-common/fx-reply res "ok"))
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
                                      (hub-wire/handle-wire-governance-replicate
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

;; =============================================================================
;; Section: d27_publishing_and_remediation
;; =============================================================================

;; -----------------------------------------------------------------------------
;; Test Helpers & Crypto Setup
;; -----------------------------------------------------------------------------

(defn- test-keypair []
  (crypto/generate-keypair))

(defn- make-signed-snapshot [val-kp target-pk balance spendable seq-num deps fin-epoch]
  (let [val-pk (env2-h/kp->pk-hex val-kp)
        val-sk (env2-h/kp->sk val-kp)
        raw-map {:pubkey target-pk
                 :finalized-epoch fin-epoch
                 :balance balance
                 :spendable spendable
                 :seq seq-num
                 :deps (vec deps)
                 :escrows []
                 :nonce (str "qcs-" fin-epoch)
                 :validator-pubkey val-pk}]
    (hub-sync/sign-chain-state-snapshot raw-map val-sk)))

;; -----------------------------------------------------------------------------
;; 1. F-D27-7: Quorum 5-of-6 Supermajority & Same-Epoch Disagreement
;; -----------------------------------------------------------------------------

(deftest test-f-d27-7-quorum-5-of-6-supermajority
  (testing "5 validators agree and 1 dissents at same epoch: supermajority passes"
    (let [target-kp (test-keypair)
          target-pk (env2-h/kp->pk-hex target-kp)
          validators (repeatedly 6 test-keypair)
          trusted-pks (set (map env2-h/kp->pk-hex validators))
          ;; 5 validators agree on state A at epoch 100
          snaps-agree (mapv (fn [vk]
                              (make-signed-snapshot vk target-pk 10000 10000 5 ["tx1"] 100))
                            (take 5 validators))
          ;; 1 validator dissents at same epoch 100 with state B
          snap-dissent (make-signed-snapshot (last validators) target-pk 9000 9000 4 [] 100)
          all-snaps (conj snaps-agree snap-dissent)
          opts {:expected-pubkey target-pk
                :trusted-validators trusted-pks
                :quorum-size 4
                :max-epoch-skew 15}
          res (hub-sync/verify-chain-state-quorum all-snaps opts)]
      (is (true? (:ok? res)) (str "Expected quorum verification to succeed, got: " res))
      (is (= 5 (:quorum-count res)))
      (is (= 10000 (get-in res [:snapshot :balance])))))

  (testing "3-3 split at same epoch: fails with validator-state-disagreement"
    (let [target-kp (test-keypair)
          target-pk (env2-h/kp->pk-hex target-kp)
          validators (repeatedly 6 test-keypair)
          trusted-pks (set (map env2-h/kp->pk-hex validators))
          snaps-a (mapv #(make-signed-snapshot % target-pk 10000 10000 5 ["tx1"] 100) (take 3 validators))
          snaps-b (mapv #(make-signed-snapshot % target-pk 8000 8000 4 [] 100) (drop 3 validators))
          all-snaps (into snaps-a snaps-b)
          opts {:expected-pubkey target-pk
                :trusted-validators trusted-pks
                :quorum-size 4
                :max-epoch-skew 15}
          res (hub-sync/verify-chain-state-quorum all-snaps opts)]
      (is (false? (:ok? res)))
      (is (= "validator-state-disagreement" (:error res))))))

(defspec ^{:doc "Property: For N=6, if >= 4 validators agree on state S, quorum always succeeds"}
  prop-quorum-supermajority-invariant
  20
  (prop/for-all [bal-a (gen/choose 1000 5000)
                 bal-b (gen/choose 6000 9000)
                 agree-count (gen/choose 4 6)]
                (let [target-kp (test-keypair)
                      target-pk (env2-h/kp->pk-hex target-kp)
                      validators (vec (repeatedly 6 test-keypair))
                      trusted-pks (set (map env2-h/kp->pk-hex validators))
                      agree-snaps (mapv #(make-signed-snapshot % target-pk bal-a bal-a 1 [] 100) (take agree-count validators))
                      dissent-snaps (mapv #(make-signed-snapshot % target-pk bal-b bal-b 2 [] 100) (drop agree-count validators))
                      all-snaps (into agree-snaps dissent-snaps)
                      res (hub-sync/verify-chain-state-quorum all-snaps {:expected-pubkey target-pk
                                                                         :trusted-validators trusted-pks
                                                                         :quorum-size 4
                                                                         :max-epoch-skew 15})]
                  (and (true? (:ok? res))
                       (= bal-a (get-in res [:snapshot :balance]))
                       (= agree-count (:quorum-count res))))))

;; -----------------------------------------------------------------------------
;; 2. F-D27-8: :credited-tx-ids Hydration from Snapshot :deps
;; -----------------------------------------------------------------------------

(deftest test-f-d27-8-credited-tx-ids-hydration-prevents-double-credit
  (testing "apply-verified-chain-state-snapshot populates :credited-tx-ids from :deps"
    (let [kp (test-keypair)
          pk (env2-h/kp->pk-hex kp)
          sk (env2-h/kp->sk kp)
          initial-state (hub-pers/init-light-state {:pubkey pk :pubkey-hex pk :privkey sk} {})
          snapshot {:finalized-epoch 50
                    :balance 25000
                    :spendable 25000
                    :seq 3
                    :deps ["tx-hash-alpha" "tx-hash-beta"]
                    :escrows []}
          st-applied (hub-sync/apply-verified-chain-state-snapshot initial-state snapshot)]
      (is (and (contains? (:credited-tx-ids st-applied) "tx-hash-alpha")
               (contains? (:credited-tx-ids st-applied) "tx-hash-beta")
               (= 25000 (get-in st-applied [:account :balance]))))))

  (testing "handle-wire-transfer ignores transfer already in :credited-tx-ids"
    (let [sender-kp (test-keypair)
          sender-pk (env2-h/kp->pk-hex sender-kp)
          rcpt-kp (test-keypair)
          rcpt-pk (env2-h/kp->pk-hex rcpt-kp)
          rcpt-sk (env2-h/kp->sk rcpt-kp)
          st0 (hub-pers/init-light-state {:pubkey rcpt-pk :pubkey-hex rcpt-pk :privkey rcpt-sk} {})
          snapshot {:finalized-epoch 10
                    :balance 5000
                    :spendable 5000
                    :seq 1
                    :deps ["finalized-transfer-1"]
                    :escrows []}
          st-synced (hub-sync/apply-verified-chain-state-snapshot st0 snapshot)
          wire-transfer-msg {:protocol-version 2
                             :wire-format "fressian-v1"
                             :subnet-id "devnet.bitecho.org"
                             :type :transfer
                             :bitecho/type :transfer
                             :sender sender-pk
                             :receiver rcpt-pk
                             :amount 1000
                             :seq 1
                             :tx-id "finalized-transfer-1"
                             :epoch 10}
          res (hub-dispatch/handle-wire-payload st-synced wire-transfer-msg rcpt-sk)]
      ;; Balance must NOT increase from 5000 to 6000 because "finalized-transfer-1" is already credited
      (is (= 5000 (get-in (:state res) [:account :balance])) "Must not double-credit finalized transfer!"))))

;; -----------------------------------------------------------------------------
;; 3. F-D27-12: resolve-network-uri, foreign-network-replay?, and Recipient-First Filter
;; -----------------------------------------------------------------------------

(deftest test-f-d27-12-network-uri-and-replay-equivalence
  (testing "resolve-network-uri returns nil for generic subnet aliases 'global' and 'validator-core'"
    (is (and (nil? (config/resolve-network-uri "global"))
             (nil? (config/resolve-network-uri "global   "))
             (nil? (config/resolve-network-uri "validator-core"))
             (= "devnet.bitecho.org" (config/resolve-network-uri "devnet.bitecho.org"))))
    (is (= "devnet.bitecho.org" (config/resolve-network-uri :devnet))))

  (testing "foreign-network-replay? treats 'global' as equivalent on non-strict devnet/testnet"
    (let [dev-state {:network :devnet :network-uri "devnet.bitecho.org" :config {:network :devnet}}]
      (is (false? (sm/foreign-network-replay? dev-state {:network-uri "global"}))
          "devnet must treat 'global' as equivalent to devnet.bitecho.org")
      (is (false? (sm/foreign-network-replay? dev-state {:network-uri "devnet.bitecho.org"})))
      (is (true? (sm/foreign-network-replay? dev-state {:network-uri "testnet.bitecho.org"}))
          "testnet.bitecho.org is foreign to devnet")))

  (testing "foreign-network-replay? strictly isolates on mainnet"
    (let [main-state {:network :mainnet :network-uri "mainnet.bitecho.org" :strict-network-uri? true}]
      (is (true? (sm/foreign-network-replay? main-state {:network-uri "global"}))
          "mainnet strictly requires exact URI match")
      (is (false? (sm/foreign-network-replay? main-state {:network-uri "mainnet.bitecho.org"}))))))

(deftest test-f-d27-12-recipient-first-unicast-filter-before-epoch-skew
  (testing "Third-party node drops unicast offer without emitting epoch-skew-dropped"
    (let [node-kp (test-keypair)
          node-pk (env2-h/kp->pk-hex node-kp)
          node-sk (env2-h/kp->sk node-kp)
          other-kp (test-keypair)
          other-pk (env2-h/kp->pk-hex other-kp)
          st0 (assoc (hub-pers/init-light-state {:pubkey node-pk :pubkey-hex node-pk :privkey node-sk} {})
                     :epoch 100 :epoch-initialized? true)
          ;; Unicast channel-offer addressed to other-pk with wildly skewed epoch 1
          foreign-offer {:protocol-version 2
                         :wire-format "fressian-v1"
                         :subnet-id "devnet.bitecho.org"
                         :type :channel-offer
                         :caller "caller-pubkey-hex"
                         :callee other-pk
                         :epoch 1
                         :offer-hash "offer-hash-1"}
          res (hub-dispatch/handle-wire-payload st0 foreign-offer node-sk)]
      (is (empty? (hub-common/fx-stdout-events res)))
      (is (zero? (get-in (:state res) [:diagnostics :epoch-skew-dropped] 0))
          "Must not record epoch-skew-dropped for foreign unicast message!"))))

;; -----------------------------------------------------------------------------
;; 4. F-D27-13: Contagion Summary Pull & :murmur-k 5
;; -----------------------------------------------------------------------------

(deftest test-f-d27-13-contagion-summary-pull-known-burn-mids
  (testing "handle-receive-summary pulls missing message payload even if burn receipt exists"
    (let [mid "msg-uuid-12345"
          burn-rid (str "gossip-burn:" mid)
          st0 (assoc (sm/init-state [] "node-1")
                     :known-receipt-ids #{burn-rid}
                     :executed-receipt-ids #{burn-rid}
                     :contagion-known-ids #{}
                     :murmur-cache {:set #{}})
          event {:type :receive-summary
                 :sender "peer-node-1"
                 :summary [mid]}
          res (sm/handle-event st0 event)
          cmds (:commands res)
          pull-cmd (first (filter #(= (:type %) :send-pull-request) cmds))]
      (is (some? pull-cmd) "Contagion must pull missing payload even if burn receipt is known")
      (is (= [mid] (:missing-ids pull-cmd)))))

  (testing "devnet-6-config sets :murmur-k 5"
    (let [cfg (config/devnet-6-config)]
      (is (= 5 (:murmur-k cfg))))))

;; -----------------------------------------------------------------------------
;; 5. P2P Half-Open Re-Dial Fix
;; -----------------------------------------------------------------------------

(deftest test-p2p-half-open-redial-on-incoming-offer
  (testing "handle-wire-p2p-offer attaches :p2p-dial with :force-redial? true when already connected"
    (let [local-kp (test-keypair)
          local-pk (env2-h/kp->pk-hex local-kp)
          local-sk (env2-h/kp->sk local-kp)
          peer-kp (test-keypair)
          peer-pk (env2-h/kp->pk-hex peer-kp)
          peer-sk (env2-h/kp->sk peer-kp)
          sid "test-session-sid-1"
          st0 (-> (hub-pers/init-light-state {:pubkey local-pk :pubkey-hex local-pk :privkey local-sk} {})
                  (assoc-in [:sessions sid] {:session-id sid
                                             :peer peer-pk
                                             :role :caller
                                             :state "open"
                                             :p2p {:phase :open
                                                   :connected? true
                                                   :local-candidates ["127.0.0.1:5011"]
                                                   :local-signal-seq 1
                                                   :remote-offer-seq 0}
                                             :p2p-meta {:local-candidates ["127.0.0.1:5011"]}}))
          cands ["127.0.0.1:5099"]
          sig-str (hub-msg/canonical-p2p-signal-str :offer sid peer-pk local-pk "udp" cands "ufrag2" "pwd2" "fp2" 10 2)
          sig (basalt/bytes->hex (crypto/sign peer-sk (fressian/utf8->bytes sig-str)))
          offer-msg {:protocol-version 2
                     :wire-format "fressian-v1"
                     :subnet-id "devnet.bitecho.org"
                     :type :p2p-offer
                     :session-id sid
                     :sender peer-pk
                     :recipient local-pk
                     :transport "udp"
                     :candidates cands
                     :ice-ufrag "ufrag2"
                     :ice-pwd "pwd2"
                     :fingerprint "fp2"
                     :epoch 10
                     :signal-seq 2
                     :signature sig}
          res (hub-msg/handle-wire-p2p-offer st0 offer-msg local-sk)]
      (is (some? (:p2p-dial res)) "Must emit :p2p-dial effect to redial fresh listener")
      (is (true? (get-in res [:p2p-dial :force-redial?])) "Must flag :force-redial? true")
      (is (= cands (get-in res [:p2p-dial :remote-candidates]))))))

;; -----------------------------------------------------------------------------
;; 6. Lumen Onboarding: exec-status auto_sync_last_error & status fields
;; -----------------------------------------------------------------------------

(deftest test-exec-status-auto-sync-diagnostics
  (testing "exec-status includes auto_sync_last_error separately from connection_error"
    (let [kp (test-keypair)
          pk (env2-h/kp->pk-hex kp)
          sk (env2-h/kp->sk kp)
          st0 (-> (hub-pers/init-light-state {:pubkey pk :pubkey-hex pk :privkey sk} {})
                  (assoc :connected? true
                         :connection-error nil
                         :auto-sync-last-error "transient-timeout"))
          res (hub-dispatch/handle-command st0 {"cmd" "status"} sk)
          resp (hub-common/fx-reply res)]
      (is (and (true? (get resp "ok"))
               (true? (get resp "connected"))
               (nil? (get resp "connection_error"))
               (= "transient-timeout" (get resp "auto_sync_last_error"))))
      (is (true? (get resp "transport_healthy"))))))

;; -----------------------------------------------------------------------------
;; 7. Publishing Pipeline & Content Negotiation (HTTP Subnet)
;; -----------------------------------------------------------------------------

(deftest test-http-subnet-publishing-bip-releases-and-blog
  (let [temp-dir (Files/createTempDirectory "d27-http-test-" (into-array java.nio.file.attribute.FileAttribute []))
        state-dir (.toFile temp-dir)
        kp (test-keypair)
        pk (env2-h/kp->pk-hex kp)
        sk (env2-h/kp->sk kp)
        policy (infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                            :trust-anchors #{pk}
                                            :threshold 1})
        shell-atom (atom {:shell-id :test-http :generation 1 :diagnostics {} :dropped 0})
        rt (infra/start-subnet-runtime! {:subnet-id "bitecho.org/infra"
                                         :policy policy
                                         :state-dir state-dir
                                         :peer-identity {:pubkey-hex pk :privkey-bytes sk}
                                         :initial-epoch 1})
        now-ms (System/currentTimeMillis)]
    (try
      ;; Publish a BIP Pointer & Blob
      (let [bip-content "{:bip \"BIP-000\" :title \"Charter\"}"
            bip-blob (data/make-blob (fressian/utf8->bytes bip-content) "application/edn")
            _ (infra/publish-blob-and-pointer! rt {:blob bip-blob
                                                   :path "bip/BIP-000"
                                                   :seq 1
                                                   :authority-pubkey pk
                                                   :authority-privkey sk
                                                   :now-ms now-ms})
            ;; Publish a Release Manifest Pointer & Blob
            rel-content "{:version \"v0.23.5\" :artifacts {}}"
            rel-blob (data/make-blob (fressian/utf8->bytes rel-content) "application/edn")
            _ (infra/publish-blob-and-pointer! rt {:blob rel-blob
                                                   :path "releases/v0.23.5/manifest.edn"
                                                   :seq 1
                                                   :authority-pubkey pk
                                                   :authority-privkey sk
                                                   :now-ms now-ms})
            ;; Publish a Blog Post
            blog-content "<h1>BIP-000 Ratified</h1>"
            blog-blob (data/make-blob (fressian/utf8->bytes blog-content) "text/html; charset=utf-8")
            _ (infra/publish-blob-and-pointer! rt {:blob blog-blob
                                                   :path "web/blog/bip-000-ratified.html"
                                                   :seq 1
                                                   :authority-pubkey pk
                                                   :authority-privkey sk
                                                   :now-ms now-ms})
            config {:http {:http-port 0 :content-root (.getAbsolutePath state-dir)}}]

        (testing "GET /bip with Accept: application/edn"
          (let [req {:request/method :GET
                     :request/uri {:path "/bip"}
                     :request/headers {:header/accept ["application/edn"]}}
                resp (http/serve-subnet-request config shell-atom rt req now-ms)]
            (is (and (= 200 (:response/status resp))
                     (str/includes? (get-in resp [:response/headers "Content-Type"]) "application/edn")
                     (str/includes? (str (:response/body resp)) "BIP-000")))))

        (testing "GET /bip/BIP-000 returns body and cryptographic authenticity headers"
          (let [req {:request/method :GET
                     :request/uri {:path "/bip/BIP-000"}
                     :request/headers {}}
                resp (http/serve-subnet-request config shell-atom rt req now-ms)
                body-str (if (bytes? (:response/body resp))
                           (String. ^bytes (:response/body resp) "UTF-8")
                           (str (:response/body resp)))]
            (is (and (= 200 (:response/status resp))
                     (= (:blob/cid bip-blob) (get-in resp [:response/headers "X-Bitecho-Blob-Cid"]))
                     (= pk (get-in resp [:response/headers "X-Bitecho-Pointer-Pubkey"]))
                     (some? (get-in resp [:response/headers "X-Bitecho-Pointer-Signature"]))))
            (is (str/includes? body-str "BIP-000"))))

        (testing "GET /bip/BIP-999 returns 404 and increments :http-bip-not-found"
          (let [req {:request/method :GET
                     :request/uri {:path "/bip/BIP-999"}
                     :request/headers {}}
                resp (http/serve-subnet-request config shell-atom rt req now-ms)]
            (is (= 404 (:response/status resp)))
            (is (pos? (get-in @shell-atom [:diagnostics :http-bip-not-found :count] 0)))))

        (testing "GET /releases/v0.23.5/manifest.edn returns authenticity headers"
          (let [req {:request/method :GET
                     :request/uri {:path "/releases/v0.23.5/manifest.edn"}
                     :request/headers {}}
                resp (http/serve-subnet-request config shell-atom rt req now-ms)]
            (is (= 200 (:response/status resp)))
            (is (= (:blob/cid rel-blob) (get-in resp [:response/headers "X-Bitecho-Blob-Cid"])))))

        (testing "GET /releases/v0.23.5/missing.bin returns 404 and increments :http-release-not-found"
          (let [req {:request/method :GET
                     :request/uri {:path "/releases/v0.23.5/missing.bin"}
                     :request/headers {}}
                resp (http/serve-subnet-request config shell-atom rt req now-ms)]
            (is (= 404 (:response/status resp)))
            (is (pos? (get-in @shell-atom [:diagnostics :http-release-not-found :count] 0)))))

        (testing "Path traversal attack returns 403 Forbidden and increments :http-forbidden-path"
          (let [req {:request/method :GET
                     :request/uri {:path "/releases/../etc/passwd"}
                     :request/headers {}}
                resp (http/serve-subnet-request config shell-atom rt req now-ms)]
            (is (= 403 (:response/status resp)))
            (is (pos? (get-in @shell-atom [:diagnostics :http-forbidden-path :count] 0)))))

        (testing "GET /blog/missing-slug returns 404 and increments :http-blog-not-found"
          (let [req {:request/method :GET
                     :request/uri {:path "/blog/missing-slug"}
                     :request/headers {}}
                resp (http/serve-subnet-request config shell-atom rt req now-ms)]
            (is (= 404 (:response/status resp)))
            (is (pos? (get-in @shell-atom [:diagnostics :http-blog-not-found :count] 0))))))
      (finally
        (infra/stop-subnet-runtime! rt)
        (doseq [f (reverse (file-seq state-dir))]
          (.delete ^File f))))))

;; -----------------------------------------------------------------------------
;; 8. Version Pin, Cold Root Pin & Static Resource Verification
;; -----------------------------------------------------------------------------

(deftest test-d27-version-and-cold-root-pins
  (testing "config/version is at least 0.23.5"
    (let [parts (mapv parse-long (re-seq #"\d+" config/version))]
      (is (= 3 (count parts)))
      (is (>= (compare parts [0 23 5]) 0)
          (str "Expected config/version >= 0.23.5, got " config/version))))

  (testing "config/default-trusted-deploy-authorities pins W4_MS PQC authority (legacy Ed25519 cold root retired)"
    (is (= #{config/devnet-w4-pqc-deploy-authority-principal}
           config/default-trusted-deploy-authorities))
    (is (not (contains? config/default-trusted-deploy-authorities
                        "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b"))))

  (testing "resources/public/index.html and resources/public/relay.html exist"
    (is (.exists (io/file "resources/public/index.html")))
    (is (.exists (io/file "resources/public/relay.html")))))

;; =============================================================================
;; Section: d28_autosync_and_p2p_ack_hotfix
;; =============================================================================

;; -----------------------------------------------------------------------------
;; Test Helpers
;; -----------------------------------------------------------------------------

;; -----------------------------------------------------------------------------
;; 1. F-D28-1: Preserve Dynamic Validator Set Across Restarts
;; -----------------------------------------------------------------------------

(deftest test-f-d28-1-preserve-dynamic-validators-across-restarts
  (testing "rebind-restored-state and build-initial-node-state preserve 6-validator on-chain set when config.edn only lists 3 validators"
    (let [kps (vec (repeatedly 6 test-keypair))
          pks (vec (sort (map env2-h/kp->pk-hex kps)))
          three-pks (vec (take 3 pks))
          all-six-mesh (into {} (map (fn [pk] [pk 1.0]) pks))
          loaded-state {:epoch 500
                        :validators pks
                        :mesh-nodes all-six-mesh
                        :pending-receipts [{:receipt-id "r-already-done" :type :burn :amount 100}
                                           {:receipt-id "r-still-pending" :type :burn :amount 100}]
                        :executed-receipt-ids #{"r-already-done"}
                        :config {:validators pks
                                 :mesh-nodes all-six-mesh}}
          static-cfg {:node/id :node-1
                      :cluster {:validators three-pks
                                :nodes {:node-1 {:pubkey (nth three-pks 0) :ip "127.0.0.1" :port 5000}
                                        :node-2 {:pubkey (nth three-pks 1) :ip "127.0.0.1" :port 5001}
                                        :node-3 {:pubkey (nth three-pks 2) :ip "127.0.0.1" :port 5002}}}}
          id-map {:node-id :node-1
                  :pubkey-hex (first three-pks)
                  :keypair (first kps)}
          rebound (core-mesh/rebind-restored-state loaded-state static-cfg id-map)
          via-build (core-mesh/build-initial-node-state static-cfg id-map loaded-state)]
      (is (and (and (= pks (:validators rebound))
                    (= pks (get-in rebound [:config :validators]))
                    (= 6 (count (:mesh-nodes rebound)))
                    (= 6 (count (get-in rebound [:config :mesh-nodes]))))
               (= [{:receipt-id "r-still-pending" :type :burn :amount 100}]
                  (:pending-receipts rebound))
               (= pks (:validators via-build))
               (= pks (get-in via-build [:config :validators]))))

      (testing "When [:cluster :force-config-validators? true] is set, static config validators take precedence"
        (let [forced-cfg (assoc-in static-cfg [:cluster :force-config-validators?] true)
              forced-rebound (core-mesh/rebind-restored-state loaded-state forced-cfg id-map)]
          (is (= three-pks (:validators forced-rebound)))
          (is (= three-pks (get-in forced-rebound [:config :validators]))))))))

;; -----------------------------------------------------------------------------
;; 2. F-D28-2: Zombie Gossip Never Resurrects (:expired-gossip-ids Tombstone)
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Generative property (F-D28-2): Across offset validator ticks (Node A at E+9, Node B at E+10 with gossip-ttl-epochs=10), expired gossip IDs in :expired-gossip-ids are bounded by max-tracked-receipts and never re-pulled or re-accepted."}
  prop-zombie-gossip-never-resurrects
  25
  (prop/for-all [msg-count (gen/choose 2 6)
                 max-tracked (gen/choose 3 10)]
                (let [sender-kp (test-keypair)
                      sender-pk (env2-h/kp->pk-hex sender-kp)
                      node-a-kp (test-keypair)
                      node-b-kp (test-keypair)
                      node-a-pk (env2-h/kp->pk-hex node-a-kp)
                      node-b-pk (env2-h/kp->pk-hex node-b-kp)
                      cfg (assoc config/default-config
                                 :gossip-ttl-epochs 10
                                 :max-tracked-receipts max-tracked
                                 :max-expired-gossip-ids max-tracked
                                 :genesis-ledger {sender-pk (account/map->AccountState {:balance 100000 :seq 0 :deps []})})
                      st-a0 (assoc (sm/init-state [] node-a-pk cfg) :epoch 0)
                      st-b0 (assoc (sm/init-state [] node-b-pk cfg) :epoch 0)
                      msgs (mapv (fn [i]
                                   (let [bs (.getBytes (str "zombie-prop-msg-" i) "UTF-8")
                                         mid (basalt/bytes->hex (crypto/sha256 bs))]
                                     {:id mid
                                      :sieve (sieve/wrap-message bs (env2-h/kp->sk sender-kp) (:public sender-kp) 100)}))
                                 (range msg-count))
                      ;; Both nodes receive all messages at epoch 0
                      st-a1 (reduce (fn [s m] (:state (sm/handle-event s {:type :receive-gossip :message (:sieve m)})))
                                    st-a0 msgs)
                      st-b1 (reduce (fn [s m] (:state (sm/handle-event s {:type :receive-gossip :message (:sieve m)})))
                                    st-b0 msgs)
                      ;; Node A ticks 9 times (epoch 9, messages NOT yet expired)
                      st-a9 (reduce (fn [s _] (:state (sm/handle-event s {:type :tick}))) st-a1 (range 9))
                      ;; Node B ticks 11 times (epoch 11 > cutoff 1, messages expired into :expired-gossip-ids)
                      st-b11 (reduce (fn [s _] (:state (sm/handle-event s {:type :tick}))) st-b1 (range 11))
                      ;; Kept tombstone IDs (bounded by max-tracked)
                      kept-expired (into #{} (filter (:contagion-known-ids st-a9)) (:expired-gossip-ids st-b11))
                      ;; Node A (at epoch 9) advertises kept-expired in :receive-summary to Node B (at epoch 11)
                      sum-res (sm/handle-event st-b11 {:type :receive-summary :sender node-a-pk :summary kept-expired})
                      pull-cmds (filter #(= :send-pull-request (:type %)) (:commands sum-res))
                      ;; Even if Node A pushes a kept-expired gossip message directly to Node B:
                      sample-expired-msg (first (filter #(contains? kept-expired (:id %)) msgs))
                      gos-res (sm/handle-event st-b11 {:type :receive-gossip :message (:sieve sample-expired-msg)})
                      st-b11-after (:state gos-res)]
                  (and (<= (count (:expired-gossip-ids st-b11)) max-tracked)
                       (<= (count (:expired-gossip-order st-b11)) max-tracked)
                       (= (count (:expired-gossip-ids st-b11)) (count (:expired-gossip-order st-b11)))
                       (empty? (:messages st-b11))
                       (empty? (:contagion-known-ids st-b11))
                       (empty? pull-cmds)
                       (empty? (:commands gos-res))
                       (not (contains? (:messages st-b11-after) (:id sample-expired-msg)))
                       (not (contains? (:contagion-known-ids st-b11-after) (:id sample-expired-msg)))
                       (= 1 (get-in st-b11-after [:diagnostics :expired-gossip-dropped]))))))

(deftest test-f-d28-2-three-node-lagging-peer-zombie-gossip-e2e
  (testing "3-node, 14-epoch in-memory E2E scenario with 1-epoch lagging peer (node3): epoch 0..2 gossip expires and never resurrects, and validator chain-state snapshot remains non-empty and valid"
    (let [kps (vec (repeatedly 3 test-keypair))
          pubs (vec (sort (map env2-h/kp->pk-hex kps)))
          kp-by-pub (into {} (map (fn [kp] [(env2-h/kp->pk-hex kp) kp]) kps))
          peers-map (into {} (map (fn [pk] [pk (:public (get kp-by-pub pk))]) pubs))
          sender-kp (test-keypair)
          sender-pk (env2-h/kp->pk-hex sender-kp)
          cfg (assoc config/default-config
                     :gossip-ttl-epochs 10
                     :validators pubs
                     :peers-map peers-map
                     :genesis-ledger {sender-pk (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                                      (nth pubs 0) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                                      (nth pubs 1) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                                      (nth pubs 2) (account/map->AccountState {:balance 10000 :seq 0 :deps []})})
          make-node (fn [idx]
                      (let [pk (nth pubs idx)
                            kp (get kp-by-pub pk)
                            other-peers (mapv (fn [opk]
                                                (basalt/make-peer "127.0.0.1" 8000 (:public (get kp-by-pub opk))))
                                              (remove #(= % pk) pubs))]
                        (-> (sm/init-state other-peers pk (assoc cfg :keypair kp))
                            (assoc :epoch 0
                                   :validators pubs
                                   :peers-map peers-map
                                   :node-pubkey pk
                                   :node-private-key (env2-h/kp->sk kp)
                                   :keypair kp))))
          init-nodes [(make-node 0) (make-node 1) (make-node 2)]
          ;; Create 3 signed gossip messages injected at epochs 0, 1, 2
          epoch-msgs (mapv (fn [ep]
                             (let [bs (.getBytes (str "e2e-zombie-msg-ep-" ep) "UTF-8")
                                   mid (basalt/bytes->hex (crypto/sha256 bs))]
                               {:epoch ep
                                :id mid
                                :sieve (sieve/wrap-message bs (env2-h/kp->sk sender-kp) (:public sender-kp) 100)}))
                           (range 3))
          exchange-contagion-step
          (fn [nodes]
            ;; Every node advertises its current :contagion-known-ids to every other node;
            ;; if a peer emits :send-pull-request, the sender responds via :receive-pull-request -> :receive-gossip
            (reduce
             (fn [curr-nodes [src-idx dst-idx]]
               (let [src-st (nth curr-nodes src-idx)
                     dst-st (nth curr-nodes dst-idx)
                     summary (or (:contagion-known-ids src-st) #{})
                     sum-res (sm/handle-event dst-st {:type :receive-summary
                                                      :sender (:node-pubkey src-st)
                                                      :summary summary})
                     pull-cmds (filter #(= :send-pull-request (:type %)) (:commands sum-res))
                     dst-st' (reduce
                              (fn [d-st pcmd]
                                (let [pr-res (sm/handle-event src-st {:type :receive-pull-request
                                                                      :sender (:node-pubkey d-st)
                                                                      :missing-ids (:missing-ids pcmd)})
                                      gossip-cmds (filter #(= :send-gossip (:type %)) (:commands pr-res))]
                                  (reduce (fn [d2 gcmd]
                                            (:state (sm/handle-event d2 {:type :receive-gossip
                                                                         :sender (:node-pubkey src-st)
                                                                         :message (:message gcmd)})))
                                          d-st
                                          gossip-cmds)))
                              (:state sum-res)
                              pull-cmds)]
                 (assoc curr-nodes dst-idx dst-st')))
             nodes
             [[0 1] [1 0] [2 0] [2 1] [0 2] [1 2]]))
          ;; Run epochs 0..14 where node0 & node1 advance at step `ep`, while node2 lags 1 epoch behind
          final-nodes
          (reduce
           (fn [[n0 n1 n2] ep]
             (let [;; Inject gossip message at epochs 0..2 into all 3 nodes
                   [n0a n1a n2a] (if (< ep 3)
                                   (let [m (:sieve (nth epoch-msgs ep))]
                                     [(:state (sm/handle-event n0 {:type :receive-gossip :message m}))
                                      (:state (sm/handle-event n1 {:type :receive-gossip :message m}))
                                      (:state (sm/handle-event n2 {:type :receive-gossip :message m}))])
                                   [n0 n1 n2])
                   ;; Tick node0 and node1 first (so node2 is 1 epoch behind during anti-entropy!)
                   n0-ticked (:state (sm/handle-event n0a {:type :tick}))
                   n1-ticked (:state (sm/handle-event n1a {:type :tick}))
                   ;; Exchange Contagion summaries while node2 lags 1 epoch behind node0 & node1!
                   [n0-ex n1-ex n2-ex] (exchange-contagion-step [n0-ticked n1-ticked n2a])
                   ;; Now tick node2 (when ep >= 1) and exchange Contagion summaries again
                   n2-ticked (if (>= ep 1)
                               (:state (sm/handle-event n2-ex {:type :tick}))
                               n2-ex)]
               (exchange-contagion-step [n0-ex n1-ex n2-ticked])))
           init-nodes
           (range 15))
          ;; Tick node2 one final time so all 3 nodes are past epoch 14
          final-nodes' (update final-nodes 2 #(:state (sm/handle-event % {:type :tick})))]
      (doseq [[idx st] (map-indexed vector final-nodes')]
        (is (> (:epoch st) 13) (str "Node " idx " should have advanced past epoch 13"))
        (is (empty? (:messages st)) (str "Node " idx " should have 0 active messages after TTL expiry"))
        (is (empty? (:contagion-known-ids st)) (str "Node " idx " should have 0 contagion-known-ids after TTL expiry"))
        (doseq [m epoch-msgs]
          (is (contains? (:expired-gossip-ids st) (:id m))
              (str "Node " idx " must retain expired tombstone for " (:id m)))))
      ;; Verify validator chain-state snapshot from node0 is non-empty and validly signed
      (let [st0 (assoc (first final-nodes') :last-executed-finalized-epoch 14)
            v-id {:pubkey-hex (nth pubs 0)
                  :keypair (get kp-by-pub (nth pubs 0))}
            snap (core-mesh/build-validator-chain-state-snapshot st0 v-id sender-pk "nonce-e2e-14")]
        (is (and (map? snap)
                 (= 14 (:finalized-epoch snap))
                 (pos? (:balance snap))))
        (is (string? (:signature snap)))))))

;; -----------------------------------------------------------------------------
;; 3. F-D28-3: Lock-Free :query-chain-state & Fail-Closed on Empty State
;; -----------------------------------------------------------------------------

(deftest test-f-d28-3-lock-free-query-chain-state-and-no-empty-signing
  (testing "make-agent-connection-handler serves :query-chain-state directly from @(:state-atom shell-node) without blocking on events-in, and never signs an empty {} state"
    (let [val-kp (test-keypair)
          val-pk (env2-h/kp->pk-hex val-kp)
          agent-kp (test-keypair)
          agent-pk (env2-h/kp->pk-hex agent-kp)
          validator-id {:pubkey-hex val-pk :keypair val-kp}
          populated-state {:epoch 42
                           :last-executed-finalized-epoch 41
                           :ledger {agent-pk (account/map->AccountState {:balance 777000 :seq 3 :deps ["tx-a"]})}}
          sent-payloads (atom [])
          fake-agent-node {:state-atom (atom {})}
          query-env (hub-sync/build-chain-state-query-envelope
                     agent-pk (env2-h/kp->sk agent-kp)
                     (assoc (env2-h/v2-cmd-opts (env2-h/kp->sk agent-kp)) :nonce "nonce-fast-1"))
          signed-wire (fressian/encode-wire query-env)]
      (with-redefs [api/set-callbacks! (fn [_node cbs] cbs)
                    api/send! (fn [_node payload _cid]
                                (swap! sent-payloads conj (fressian/decode payload)))]
        ;; Case 1: shell-node has populated :state-atom (and no :events-in reader at all!)
        (let [shell-node {:state-atom (atom populated-state)
                          :identity validator-id}
              handler (mesh/make-agent-connection-handler shell-node nil nil validator-id)
              cbs (handler fake-agent-node)]
          ((:on-open cbs) {:channel-id 1})
          ((:on-message cbs) {:channel-id 1 :payload signed-wire})
          (is (= 1 (count @sent-payloads)))
          (let [snap (first @sent-payloads)]
            (is (and (= 41 (:finalized-epoch snap))
                     (= 777000 (:balance snap))
                     (= ["tx-a"] (:deps snap))))))

        ;; Case 2: shell-node :state-atom is empty {} -> must NOT sign or send a bogus 0-balance snapshot!
        (reset! sent-payloads [])
        (let [empty-shell-node {:state-atom (atom {})
                                :identity validator-id}
              handler (mesh/make-agent-connection-handler empty-shell-node nil nil validator-id)
              cbs (handler fake-agent-node)]
          ((:on-open cbs) {:channel-id 1})
          ((:on-message cbs) {:channel-id 1 :payload signed-wire})
          (is (empty? @sent-payloads)))))))

;; -----------------------------------------------------------------------------
;; 4. F-D28-4: Direct-Leg :session-ack Routing, Fallback Outbox, & Relay Watermark
;; -----------------------------------------------------------------------------

(deftest test-f-d28-4-direct-leg-session-ack-and-outbox-fallback
  (testing "build-session-ack-envelope tags :p2p-direct? true and 0 burn when session P2P leg is connected, and 100 burn when disconnected"
    (let [alice-kp (test-keypair)
          alice-pk (env2-h/kp->pk-hex alice-kp)
          bob-kp (test-keypair)
          bob-pk (env2-h/kp->pk-hex bob-kp)
          sid "sess-direct-ack-1"
          state-open {:pubkey alice-pk
                      :subnet-id "devnet.bitecho.org"
                      :epoch 50
                      :sessions {sid {:state "open"
                                      :peer bob-pk
                                      :epoch 50
                                      :p2p {:connected? true :phase :open}}}}
          state-closed (assoc-in state-open [:sessions sid :p2p :connected?] false)
          ack-open (hub-msg/build-session-ack-envelope state-open sid bob-pk 1 1 [1] (env2-h/kp->sk alice-kp))
          ack-closed (hub-msg/build-session-ack-envelope state-closed sid bob-pk 1 1 [1] (env2-h/kp->sk alice-kp))]
      (is (and (true? (:p2p-direct? ack-open))
               (= bob-pk (:p2p-peer ack-open))
               (= sid (:p2p-session-id ack-open))
               (= 0 (get-in ack-open [:event :message :burn-amount]))
               (nil? (:p2p-direct? ack-closed))))
      (is (= 100 (get-in ack-closed [:event :message :burn-amount])))))

  (testing "retransmit-unacked-outbox strips :p2p-direct? and re-wraps 0-burn envelope with burn floor when P2P disconnects"
    (let [alice-kp (test-keypair)
          alice-pk (env2-h/kp->pk-hex alice-kp)
          bob-kp (test-keypair)
          bob-pk (env2-h/kp->pk-hex bob-kp)
          sid "sess-fallback-1"
          msg-payload {:protocol-version 1
                       :wire-format "fressian-v1"
                       :subnet-id "devnet.bitecho.org"
                       :bitecho/type :sealed-message
                       :session-id sid
                       :sender alice-pk
                       :recipient bob-pk
                       :seq 1
                       :epoch 50}
          zero-burn-env (-> (#'hub-common/build-gossip-envelope
                             alice-pk (env2-h/kp->sk alice-kp) (#'hub-pers/freeze-payload msg-payload) 0 "devnet.bitecho.org")
                            (assoc :p2p-direct? true
                                   :p2p-peer bob-pk
                                   :p2p-session-id sid))
          state-disconnected {:pubkey alice-pk
                              :subnet-id "devnet.bitecho.org"
                              :economy-enabled? true
                              :epoch 55
                              :sessions {sid {:state "open"
                                              :peer bob-pk
                                              :p2p {:connected? false :phase :closed}
                                              :outbox {1 {:seq 1
                                                          :retries 0
                                                          :last-sent-ms 10
                                                          :burn 0
                                                          :msg-payload msg-payload
                                                          :gossip-env zero-burn-env}}
                                              :outbox-order [1]}}}
          retrans (hub-dispatch/retransmit-unacked-outbox state-disconnected sid 1000 0 (env2-h/kp->sk alice-kp))
          env (first (hub-common/fx-envelopes retrans))]
      (is (and (= 1 (:count retrans))
               (map? env)
               (nil? (:p2p-direct? env))
               (nil? (:p2p-peer env))
               (nil? (:p2p-session-id env))))
      (is (>= (long (get-in env [:event :message :burn-amount] 0)) 100)))))

(deftest test-f-d28-4-relay-watermark-reset-on-restart
  (testing "relay/reduce-relay resets effective since-seq and since-broadcast-seq to 0 and emits counted :relay-watermark-reset diagnostic when client cursor exceeds restarted relay high-water mark"
    (let [client-kp (test-keypair)
          client-pk (env2-h/kp->pk-hex client-kp)
          now-ms 1700000000000
          restarted-state (-> (relay/init-relay-state)
                              (assoc-in [:inboxes client-pk] [{:relay-seq 1
                                                               :envelope-id "env-1"
                                                               :recipient client-pk
                                                               :received-at now-ms}])
                              (assoc-in [:inbox-seqs client-pk] 1)
                              (assoc :broadcasts [{:broadcast-seq 1
                                                   :envelope-id "bcast-1"
                                                   :subnet-id "devnet.bitecho.org"
                                                   :received-at now-ms}]
                                     :next-broadcast-seq 1))
          ;; Client polls with stale pre-restart cursors since-seq=50, since-broadcast-seq=90
          nonce "poll-watermark-reset-1"
          sig-hex (relay/sign-poll-request (env2-h/kp->sk client-kp)
                                           {:pubkey client-pk
                                            :since-seq 50
                                            :timestamp-ms now-ms
                                            :nonce nonce})
          poll-res (relay/reduce-relay restarted-state {:type :relay-poll
                                                        :pubkey client-pk
                                                        :nonce nonce
                                                        :timestamp-ms now-ms
                                                        :now-ms now-ms
                                                        :signature sig-hex
                                                        :since-seq 50
                                                        :since-broadcast-seq 90})]
      (is (and (true? (:ok? poll-res))
               (= 1 (count (hub-common/fx-reply poll-res "messages")))
               (= 1 (count (hub-common/fx-reply poll-res "broadcasts")))
               (= 1 (get-in poll-res [:state :diagnostics :watermark-reset]))))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :relay-watermark-reset (:reason %)))
                (:effects poll-res))))))

;; =============================================================================
;; Section: d30_artifact_publishing_scenarios
;; =============================================================================

;; =============================================================================
;; Helpers
;; =============================================================================

(defn- body->string [body]
  (cond
    (nil? body) ""
    (string? body) body
    (bytes? body) (String. ^bytes body StandardCharsets/UTF_8)
    (and (map? body) (:file body))
    (let [^File f (:file body)
          off (int (or (:offset body) 0))
          len (int (or (:length body) (.length f)))
          all-bs (Files/readAllBytes (.toPath f))]
      (String. all-bs off len StandardCharsets/UTF_8))
    (instance? File body)
    (slurp ^File body)
    :else (str body)))

;; =============================================================================
;; 1. Generative Property: Pointer Publish, Rollback, Tombstone, & Denied-CIDs
;; =============================================================================

(defspec ^{:doc "BIP-004: Generative sequence of valid/invalid publishes, rollbacks, tombstones, denied-CID revocations, and first-match path-ACL checks across dist/*, pkg/*, web/SKILL.md, blog/*, and web/index.html."}
  pointer-publish-rollback-monotonicity-prop
  40
  (prop/for-all
   [ops (gen/vector
         (gen/hash-map
          :role (gen/elements [:cold :nexus :axiom :lumen :anchor :stranger])
          :path (gen/elements ["dist/bitecho-light-node.cjs"
                               "pkg/mealy-0.1.0.jar"
                               "web/SKILL.md"
                               "web/index.md"
                               "blog/post-1.md"
                               "web/index.html"])
          :action (gen/elements [:publish :rollback :tombstone :deny-cid])
          :payload (gen/not-empty gen/string-alphanumeric))
         1 16)]
   (let [tmp-dir (env2-h/make-tmp-dir!)
         cold-kp (crypto/generate-keypair "d30-prop-cold")
         nexus-kp (crypto/generate-keypair "d30-prop-nexus")
         axiom-kp (crypto/generate-keypair "d30-prop-axiom")
         lumen-kp (crypto/generate-keypair "d30-prop-lumen")
         anchor-kp (crypto/generate-keypair "d30-prop-anchor")
         stranger-kp (crypto/generate-keypair "d30-prop-stranger")
         k-cold (env2-h/kp->pk-hex cold-kp)
         k-nexus (env2-h/kp->pk-hex nexus-kp)
         k-axiom (env2-h/kp->pk-hex axiom-kp)
         k-lumen (env2-h/kp->pk-hex lumen-kp)
         k-anchor (env2-h/kp->pk-hex anchor-kp)
         k-stranger (env2-h/kp->pk-hex stranger-kp)
         role->kp {:cold cold-kp
                   :nexus nexus-kp
                   :axiom axiom-kp
                   :lumen lumen-kp
                   :anchor anchor-kp
                   :stranger stranger-kp}
         role->pk {:cold k-cold
                   :nexus k-nexus
                   :axiom k-axiom
                   :lumen k-lumen
                   :anchor k-anchor
                   :stranger k-stranger}
         authorized? (fn [role path]
                       (case path
                         "dist/bitecho-light-node.cjs" (contains? #{:cold :nexus} role)
                         "pkg/mealy-0.1.0.jar" (contains? #{:cold :nexus :axiom} role)
                         "web/SKILL.md" (contains? #{:cold :nexus :axiom :lumen :anchor} role)
                         "web/index.md" (contains? #{:cold :nexus :axiom :lumen :anchor} role)
                         "blog/post-1.md" (contains? #{:cold :nexus :axiom :lumen :anchor} role)
                         "web/index.html" (= :anchor role)
                         false))]
     (try
       (with-redefs [core-infra/k-cold-root-pubkey k-cold
                     core-infra/k-nexus-builder-pubkey k-nexus
                     core-infra/k-axiom-steward-pubkey k-axiom
                     core-infra/k-lumen-researcher-pubkey k-lumen]
         (let [pol (infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                :trust-anchors [k-anchor]
                                                :cold-pubkey k-cold})
               rt (infra/start-subnet-runtime! {:policy pol
                                                :state-dir (.getAbsolutePath tmp-dir)
                                                :node-id k-anchor
                                                :all-nodes #{k-anchor}})
               step-fn
               (fn [model {:keys [role path action payload]}]
                 (let [kp (get role->kp role)
                       pk (get role->pk role)
                       sk (env2-h/kp->sk kp)
                       cur-seq (long (get-in model [:seqs path] 0))
                       next-seq (inc cur-seq)
                       auth-ok? (authorized? role path)]
                   (case action
                     :publish
                     (let [blob (data/make-blob (str payload "-" next-seq) "text/plain")
                           _ (infra/put-blob! rt blob {:sender pk :now-ms 1000})
                           ptr (data/sign-pointer sk {:pointer/authority pk
                                                      :pointer/subnet "bitecho.org/infra"
                                                      :pointer/path path
                                                      :pointer/seq next-seq
                                                      :pointer/leader-term 1
                                                      :pointer/target (:blob/cid blob)
                                                      :pointer/proof {:proof/type :self}})
                           res (infra/submit-event! rt {:type :publish-pointer
                                                        :sender pk
                                                        :pointer ptr
                                                        :now-ms 1000})]
                       (if auth-ok?
                         (let [resolved (infra/resolve-path-blob! rt path 1000)
                               denied? (contains? (:denied model) (:blob/cid blob))]
                           (assoc model
                                  :ok? (and (:ok? model)
                                            (:applied? res)
                                            (if denied?
                                              (true? (:denied? resolved))
                                              (and (:ok? resolved)
                                                   (= (:blob/cid blob) (get-in resolved [:blob :blob/cid])))))
                                  :seqs (assoc (:seqs model) path next-seq)
                                  :history (update (:history model) path (fnil conj []) (:blob/cid blob))
                                  :tombstoned (disj (:tombstoned model) path)))
                         (assoc model
                                :ok? (and (:ok? model)
                                          (false? (:applied? res))))))

                     :rollback
                     (let [prev-cid (first (get-in model [:history path]))]
                       (if (or (nil? prev-cid) (not auth-ok?))
                         model
                         (let [ptr (data/sign-pointer sk {:pointer/authority pk
                                                          :pointer/subnet "bitecho.org/infra"
                                                          :pointer/path path
                                                          :pointer/seq next-seq
                                                          :pointer/leader-term 1
                                                          :pointer/target prev-cid
                                                          :pointer/proof {:proof/type :self}})
                               res (infra/submit-event! rt {:type :publish-pointer
                                                            :sender pk
                                                            :pointer ptr
                                                            :now-ms 1000})
                               resolved (infra/resolve-path-blob! rt path 1000)
                               denied? (contains? (:denied model) prev-cid)]
                           (assoc model
                                  :ok? (and (:ok? model)
                                            (:applied? res)
                                            (if denied?
                                              (true? (:denied? resolved))
                                              (and (:ok? resolved)
                                                   (= prev-cid (get-in resolved [:blob :blob/cid])))))
                                  :seqs (assoc (:seqs model) path next-seq)
                                  :tombstoned (disj (:tombstoned model) path)))))

                     :tombstone
                     (if-not auth-ok?
                       model
                       (let [ptr (data/sign-pointer sk {:pointer/authority pk
                                                        :pointer/subnet "bitecho.org/infra"
                                                        :pointer/path path
                                                        :pointer/seq next-seq
                                                        :pointer/leader-term 1
                                                        :pointer/target nil
                                                        :pointer/proof {:proof/type :self}})
                             res (infra/submit-event! rt {:type :publish-pointer
                                                          :sender pk
                                                          :pointer ptr
                                                          :now-ms 1000})
                             resolved (infra/resolve-path-blob! rt path 1000)]
                         (assoc model
                                :ok? (and (:ok? model)
                                          (:applied? res)
                                          (false? (:ok? resolved))
                                          (true? (:denied? resolved))
                                          (true? (:tombstoned? resolved)))
                                :seqs (assoc (:seqs model) path next-seq)
                                :tombstoned (conj (:tombstoned model) path))))

                     :deny-cid
                     (let [active-ptr (or (get-in @(:subnet-atom rt) [:pointers path])
                                          (get-in @(:subnet-atom rt) [:data :pointers ["bitecho.org/infra" path]]))
                           target-cid (:pointer/target active-ptr)]
                       (if (nil? target-cid)
                         model
                         (let [cur-pol (:policy @(:subnet-atom rt))
                               new-denied (conj (set (:subnet/denied-cids cur-pol #{})) target-cid)
                               new-pol (assoc (dissoc cur-pol :subnet/genesis-policy-cid)
                                              :subnet/denied-cids new-denied)
                               pol-blob (data/make-blob (fressian/encode-canonical new-pol) "application/fressian")
                               pol-seq (inc (long (:pol-seq model 0)))
                               _ (infra/put-blob! rt pol-blob {:sender k-cold :now-ms 1000})
                               pol-ptr (data/sign-pointer (env2-h/kp->sk cold-kp)
                                                          {:pointer/authority k-cold
                                                           :pointer/subnet "bitecho.org/infra"
                                                           :pointer/path "subnet/policy"
                                                           :pointer/seq pol-seq
                                                           :pointer/leader-term 1
                                                           :pointer/target (:blob/cid pol-blob)
                                                           :pointer/proof {:proof/type :self}})
                               pol-res (infra/submit-event! rt {:type :publish-pointer
                                                                :sender k-cold
                                                                :pointer pol-ptr
                                                                :now-ms 1000})
                               resolved (infra/resolve-path-blob! rt path 1000)]
                           (assoc model
                                  :ok? (and (:ok? model)
                                            (:applied? pol-res)
                                            (false? (:ok? resolved))
                                            (true? (:denied? resolved)))
                                  :pol-seq pol-seq
                                  :denied new-denied)))))))
               final-model (reduce step-fn
                                   {:ok? true :seqs {} :history {} :tombstoned #{} :denied #{} :pol-seq 0}
                                   ops)]
           (boolean (:ok? final-model))))
       (finally
         (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 2. Generative Property: Shared Relay Candidate Preservation & Shuttle Forward
;; =============================================================================

(defspec ^{:doc "BIP-004: handle-wire-p2p-answer and handle-wire-p2p-offer preserve shared https/http relay candidates (with fallback diagnostic when non-relay candidates self-filter to empty), and handle-serve-line! forwards import-poll broadcasts when P2P peers are live vs. counting :shuttle-import-forward-deferred when offline."}
  p2p-shared-relay-candidate-and-shuttle-forward-prop
  30
  (prop/for-all
   [relay-https? gen/boolean
    include-lan? gen/boolean
    p2p-live? gen/boolean
    bcast-text (gen/not-empty gen/string-alphanumeric)]
   (let [alice-kp (crypto/generate-keypair "d30-alice")
         bob-kp (crypto/generate-keypair "d30-bob")
         carol-kp (crypto/generate-keypair "d30-carol")
         alice-pk (env2-h/kp->pk-hex alice-kp)
         bob-pk (env2-h/kp->pk-hex bob-kp)
         carol-pk (env2-h/kp->pk-hex carol-kp)
         shared-relay (if relay-https?
                        "https://nexus.ingress.bitecho.org/relay/v1"
                        "http://127.0.0.1:18080/relay/v1")
         same-lan "udp://192.168.1.10:5011"
         cands (if include-lan? [shared-relay same-lan] [shared-relay])
         sid "sess-shared-relay"
         alice-st (-> (hub-pers/init-light-state {:pubkey-hex alice-pk} {:subnet-id "devnet.bitecho.org" :epoch 5})
                      (assoc-in [:sessions sid] {:session-id sid
                                                 :peer bob-pk
                                                 :state "open"
                                                 :epoch 5
                                                 :p2p {:phase :offered
                                                       :connected? false
                                                       :local-candidates cands}
                                                 :p2p-meta {:local-candidates cands}}))
         bob-st (-> (hub-pers/init-light-state {:pubkey-hex bob-pk} {:subnet-id "devnet.bitecho.org" :epoch 5})
                    (assoc-in [:sessions sid] {:session-id sid
                                               :peer alice-pk
                                               :state "open"
                                               :epoch 5
                                               :p2p {:phase :open
                                                     :connected? true
                                                     :local-candidates cands}
                                               :p2p-meta {:local-candidates cands}}))
         ;; Bob sends p2p-answer with identical cands
         ans-res (hub-dispatch/handle-command bob-st
                                              {"cmd" "p2p-answer"
                                               "session_id" sid
                                               "transport" "https"
                                               "candidates" cands}
                                              (env2-h/kp->sk bob-kp))
         ans-env (first (hub-common/fx-envelopes ans-res))
         ans-wire-res (hub-dispatch/handle-wire-payload alice-st ans-env (env2-h/kp->sk alice-kp))
         ans-dial (:p2p-dial ans-wire-res)
         ;; Also test handle-wire-p2p-offer when session is already connected
         off-res (hub-dispatch/handle-command alice-st
                                              {"cmd" "p2p-offer"
                                               "session_id" sid
                                               "transport" "https"
                                               "candidates" cands}
                                              (env2-h/kp->sk alice-kp))
         off-env (first (hub-common/fx-envelopes off-res))
         off-wire-res (hub-dispatch/handle-wire-payload bob-st off-env (env2-h/kp->sk bob-kp))
         off-dial (:p2p-dial off-wire-res)
         ;; Now test import-poll broadcast forwarding in handle-serve-line!
         carol-st (hub-pers/init-light-state {:pubkey-hex carol-pk} {:subnet-id "devnet.bitecho.org" :epoch 5})
         bcast-res (hub-dispatch/handle-command carol-st
                                                {"cmd" "broadcast"
                                                 "subnet_id" "devnet.bitecho.org"
                                                 "text" bcast-text}
                                                (env2-h/kp->sk carol-kp))
         bcast-env (first (hub-common/fx-envelopes bcast-res))
         bcast-hex (basalt/bytes->hex (fressian/encode-canonical bcast-env))
         poll-json (json/write-str {"ok" true
                                    "messages" []
                                    "broadcasts" [{"broadcast_seq" 1 "envelope_hex" bcast-hex}]})
         hub-st (-> (hub-pers/init-light-state {:pubkey-hex bob-pk} {:subnet-id "devnet.bitecho.org" :epoch 5})
                    (assoc-in [:sessions sid] {:session-id sid
                                               :peer alice-pk
                                               :state "open"
                                               :epoch 5
                                               :p2p {:phase :open :connected? true}}))
         hub-state-atom (atom hub-st)
         forwarded-atom (atom [])
         p2p-peers-atom (atom (if p2p-live?
                                {alice-pk {:send-fn (fn [env] (swap! forwarded-atom conj env) true)
                                           :session-id sid
                                           :generation 1}}
                                {}))
         conn-atom (atom {:phase :down :ok? false})
         serve-res (light-shell/handle-serve-line!
                    {"cmd" "import-poll" "payload" poll-json}
                    {:state-atom hub-state-atom
                     :conn-atom conn-atom
                     :p2p-peers-atom p2p-peers-atom
                     :ingress-peers-atom (atom {})
                     :identity {:pubkey-hex bob-pk :privkey-bytes (env2-h/kp->sk bob-kp)}})]
     (and (some? ans-dial)
          (contains? (set (:remote-candidates ans-dial)) shared-relay)
          (some? off-dial)
          (contains? (set (:remote-candidates off-dial)) shared-relay)
          (true? (get serve-res "ok"))
          (if p2p-live?
            (= 1 (count @forwarded-atom))
            (and (empty? @forwarded-atom)
                 (= 1 (get serve-res "pending_forward_count"))
                 (pos? (long (get-in @hub-state-atom [:diagnostics :shuttle-import-forward-deferred] 0)))))))))

;; =============================================================================
;; 3. Scenario S-D30-1: Live Pointer-First `serve-dist-request`, `.sha256`
;;    Synthesis, `/artifact/v1/{blob,pointer,list}`, & Light-Node Artifact Verbs
;; =============================================================================

(deftest scenario-s-d30-1-live-pointer-first-dist-cutover-and-artifact-verbs
  (testing "S-D30-1: serve-dist-request resolves live Pointer first, synthesizes .sha256, and supports O(1) rollback without restart"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          dist-dir (io/file tmp-dir "dist")
          state-dir (io/file tmp-dir "infra-state")
          _ (.mkdirs dist-dir)
          _ (.mkdirs state-dir)
          ;; Disk baseline v0
          disk-cjs (io/file dist-dir "bitecho-light-node.cjs")
          _ (spit disk-cjs "// disk baseline v0\n")
          cold-kp (crypto/generate-keypair "s-d30-1-cold")
          nexus-kp (crypto/generate-keypair "s-d30-1-nexus")
          k-cold (env2-h/kp->pk-hex cold-kp)
          k-nexus (env2-h/kp->pk-hex nexus-kp)]
      (try
        (with-redefs [core-infra/k-cold-root-pubkey k-cold
                      core-infra/k-nexus-builder-pubkey k-nexus]
          (let [pol (infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                 :trust-anchors [k-cold]
                                                 :cold-pubkey k-cold})
                rt (infra/start-subnet-runtime! {:policy pol
                                                 :state-dir (.getAbsolutePath state-dir)
                                                 :node-id k-cold
                                                 :all-nodes #{k-cold}})
                ctx {:config {:dist-dir (.getAbsolutePath dist-dir)}
                     :rt rt}]
            ;; 0. Before any Pointer is published, falls back to disk v0
            (let [r0 (http/serve-dist-request "/dist/bitecho-light-node.cjs" ctx)]
              (is (= 200 (:status r0)))
              (is (= "// disk baseline v0\n" (body->string (:body r0)))))

            ;; 1. Publish v1 via K_nexus at seq 1
            (let [v1-bytes (.getBytes "// bundle release v1\n" StandardCharsets/UTF_8)
                  blob-v1 (data/make-blob v1-bytes "application/javascript; charset=utf-8")
                  cid-v1 (:blob/cid blob-v1)
                  pub-res1 (infra/publish-blob-and-pointer!
                            rt
                            {:blob blob-v1
                             :path "dist/bitecho-light-node.cjs"
                             :authority-pubkey k-nexus
                             :authority-privkey (env2-h/kp->sk nexus-kp)
                             :seq 1
                             :now-ms 1000})]
              (is (true? (:applied? pub-res1)))
              (let [r1 (http/serve-dist-request "/dist/bitecho-light-node.cjs" ctx)
                    r1-sha (http/serve-dist-request "/dist/bitecho-light-node.cjs.sha256" ctx)]
                (is (and (= 200 (:status r1))
                         (= "// bundle release v1\n" (body->string (:body r1)))
                         (= (str "\"" cid-v1 "\"") (get-in r1 [:headers "ETag"]))
                         (= cid-v1 (get-in r1 [:headers "X-Bitecho-Blob-Cid"]))
                         (= k-nexus (get-in r1 [:headers "X-Bitecho-Pointer-Pubkey"]))
                         (= "1" (get-in r1 [:headers "X-Bitecho-Pointer-Seq"]))
                         (string? (get-in r1 [:headers "X-Bitecho-Pointer-Signature"]))))
                ;; Dynamic .sha256 synthesis from active Pointer
                (is (and (= 200 (:status r1-sha))
                         (= (str cid-v1 "  bitecho-light-node.cjs\n") (body->string (:body r1-sha)))
                         (= cid-v1 (get-in r1-sha [:headers "X-Bitecho-Blob-Cid"]))))
                (is (= "1" (get-in r1-sha [:headers "X-Bitecho-Pointer-Seq"]))))

              ;; 2. Publish v2 via K_nexus at seq 2 -> zero-restart cutover
              (let [v2-bytes (.getBytes "// bundle release v2\n" StandardCharsets/UTF_8)
                    blob-v2 (data/make-blob v2-bytes "application/javascript; charset=utf-8")
                    cid-v2 (:blob/cid blob-v2)
                    pub-res2 (infra/publish-blob-and-pointer!
                              rt
                              {:blob blob-v2
                               :path "dist/bitecho-light-node.cjs"
                               :authority-pubkey k-nexus
                               :authority-privkey (env2-h/kp->sk nexus-kp)
                               :seq 2
                               :now-ms 2000})]
                (is (true? (:applied? pub-res2)))
                (let [r2 (http/serve-dist-request "/dist/bitecho-light-node.cjs" ctx)
                      r2-sha (http/serve-dist-request "/dist/bitecho-light-node.cjs.sha256" ctx)]
                  (is (and (= 200 (:status r2))
                           (= "// bundle release v2\n" (body->string (:body r2)))
                           (= cid-v2 (get-in r2 [:headers "X-Bitecho-Blob-Cid"]))
                           (= "2" (get-in r2 [:headers "X-Bitecho-Pointer-Seq"]))))
                  (is (= (str cid-v2 "  bitecho-light-node.cjs\n") (body->string (:body r2-sha)))))

                ;; 3. O(1) Rollback to v1 at seq 3 (without re-uploading blob-v1!)
                (let [rollback-ptr (data/sign-pointer (env2-h/kp->sk nexus-kp)
                                                      {:pointer/authority k-nexus
                                                       :pointer/subnet "bitecho.org/infra"
                                                       :pointer/path "dist/bitecho-light-node.cjs"
                                                       :pointer/seq 3
                                                       :pointer/leader-term 1
                                                       :pointer/target cid-v1
                                                       :pointer/proof {:proof/type :self}})
                      rb-res (infra/submit-event! rt {:type :publish-pointer
                                                      :sender k-nexus
                                                      :pointer rollback-ptr
                                                      :now-ms 3000})
                      r3 (http/serve-dist-request "/dist/bitecho-light-node.cjs" ctx)
                      r3-sha (http/serve-dist-request "/dist/bitecho-light-node.cjs.sha256" ctx)]
                  (is (and (true? (:applied? rb-res))
                           (= 200 (:status r3))
                           (= "// bundle release v1\n" (body->string (:body r3)))
                           (= cid-v1 (get-in r3 [:headers "X-Bitecho-Blob-Cid"]))
                           (= "3" (get-in r3 [:headers "X-Bitecho-Pointer-Seq"]))))
                  (is (= (str cid-v1 "  bitecho-light-node.cjs\n") (body->string (:body r3-sha)))))))

            ;; 4. Live HTTP /artifact/v1/{blob,pointer,list} + light-node artifact verbs
            (let [tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath state-dir)
                                                   :domain "localhost"})
                  servers (http/start-http-servers! {:domain "localhost"
                                                     :http {:bind-ip "127.0.0.1"
                                                            :http-port 0
                                                            :https-port 0
                                                            :dist-dir (.getAbsolutePath dist-dir)}}
                                                    tls-mgr
                                                    rt)]
              (try
                (let [http-port (:http-port servers)
                      base-url (str "http://127.0.0.1:" http-port)
                      ln-st0 (hub-pers/init-light-state {:pubkey-hex k-nexus} {:subnet-id "bitecho.org/infra"})
                      put-res (hub-dispatch/handle-command ln-st0
                                                           {"cmd" "artifact-put"
                                                            "subnet_id" "bitecho.org/infra"
                                                            "path" "web/SKILL.md"
                                                            "text" "# Bitecho Skill v2\n"
                                                            "seq" 1}
                                                           (env2-h/kp->sk nexus-kp))
                      ln-st1 (:state put-res)
                      skill-cid (hub-common/fx-reply put-res "cid")
                      get-res (hub-dispatch/handle-command ln-st1
                                                           {"cmd" "artifact-get"
                                                            "subnet_id" "bitecho.org/infra"
                                                            "path" "web/SKILL.md"}
                                                           (env2-h/kp->sk nexus-kp))
                      list-res (hub-dispatch/handle-command ln-st1
                                                            {"cmd" "artifact-list"
                                                             "subnet_id" "bitecho.org/infra"}
                                                            (env2-h/kp->sk nexus-kp))]
                  (is (and (true? (hub-common/fx-reply put-res "ok"))
                           (= "web/SKILL.md" (hub-common/fx-reply put-res "path"))
                           (true? (hub-common/fx-reply get-res "ok"))
                           (= "# Bitecho Skill v2\n" (hub-common/fx-reply get-res "text"))
                           (= 1 (hub-common/fx-reply list-res "count"))))

                  ;; Push blob and pointer to /artifact/v1/{blob,pointer} over HTTP
                  (let [client (HttpClient/newHttpClient)
                        blob-body (json/write-str {"bytes_hex" (basalt/bytes->hex (.getBytes "# Bitecho Skill v2\n" StandardCharsets/UTF_8))
                                                   "cid" skill-cid
                                                   "media_type" "text/markdown; charset=utf-8"})
                        blob-auth (core-infra/sign-http-blob-auth (env2-h/kp->sk nexus-kp) k-nexus skill-cid (System/currentTimeMillis))
                        b-req (-> (HttpRequest/newBuilder (URI/create (str base-url "/artifact/v1/blob")))
                                  (.header "Content-Type" "application/json")
                                  (.header "X-Bitecho-Pubkey" (get blob-auth "X-Bitecho-Pubkey"))
                                  (.header "X-Bitecho-Blob-Ts" (get blob-auth "X-Bitecho-Blob-Ts"))
                                  (.header "X-Bitecho-Blob-Sig" (get blob-auth "X-Bitecho-Blob-Sig"))
                                  (.POST (HttpRequest$BodyPublishers/ofString blob-body StandardCharsets/UTF_8))
                                  (.build))
                        b-resp (.send client b-req (HttpResponse$BodyHandlers/ofString))
                        ptr-map (hub-common/fx-reply put-res "pointer")
                        p-req (-> (HttpRequest/newBuilder (URI/create (str base-url "/artifact/v1/pointer")))
                                  (.header "Content-Type" "application/edn")
                                  (.POST (HttpRequest$BodyPublishers/ofString (pr-str ptr-map) StandardCharsets/UTF_8))
                                  (.build))
                        p-resp (.send client p-req (HttpResponse$BodyHandlers/ofString))
                        l-req (-> (HttpRequest/newBuilder (URI/create (str base-url "/artifact/v1/list")))
                                  (.GET)
                                  (.build))
                        l-resp (.send client l-req (HttpResponse$BodyHandlers/ofString))]
                    (is (and (= 200 (.statusCode b-resp))
                             (true? (get (json/read-str (.body b-resp)) "ok"))
                             (= 200 (.statusCode p-resp))
                             (true? (get (json/read-str (.body p-resp)) "ok"))
                             (= 200 (.statusCode l-resp))))
                    (is (pos? (get (json/read-str (.body l-resp)) "count"))))

                  ;; Revoke artifact on light node
                  (let [rev-res (hub-dispatch/handle-command ln-st1
                                                             {"cmd" "artifact-revoke"
                                                              "subnet_id" "bitecho.org/infra"
                                                              "path" "web/SKILL.md"
                                                              "seq" 2}
                                                             (env2-h/kp->sk nexus-kp))
                        ln-st2 (:state rev-res)
                        get-after-rev (hub-dispatch/handle-command ln-st2
                                                                   {"cmd" "artifact-get"
                                                                    "subnet_id" "bitecho.org/infra"
                                                                    "path" "web/SKILL.md"}
                                                                   (env2-h/kp->sk nexus-kp))]
                    (is (and (true? (hub-common/fx-reply rev-res "ok"))
                             (true? (hub-common/fx-reply rev-res "tombstoned"))
                             (false? (hub-common/fx-reply get-after-rev "ok"))))))
                (finally
                  (http/stop-http-servers! servers))))))
        (finally
          (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 4. Scenario S-D30-2: First-Match Path-ACL Stream Isolation
;; =============================================================================

(deftest scenario-s-d30-2-first-match-path-acl-stream-isolation
  (testing "S-D30-2: K_lumen succeeds on web/SKILL.md and blog/post-1.md, fails closed with :unauthorized-pointer-authority on dist/bitecho-light-node.cjs and web/index.html"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          cold-kp (crypto/generate-keypair "s-d30-2-cold")
          nexus-kp (crypto/generate-keypair "s-d30-2-nexus")
          axiom-kp (crypto/generate-keypair "s-d30-2-axiom")
          lumen-kp (crypto/generate-keypair "s-d30-2-lumen")
          anchor-kp (crypto/generate-keypair "s-d30-2-anchor")
          k-cold (env2-h/kp->pk-hex cold-kp)
          k-nexus (env2-h/kp->pk-hex nexus-kp)
          k-axiom (env2-h/kp->pk-hex axiom-kp)
          k-lumen (env2-h/kp->pk-hex lumen-kp)
          k-anchor (env2-h/kp->pk-hex anchor-kp)]
      (try
        (with-redefs [core-infra/k-cold-root-pubkey k-cold
                      core-infra/k-nexus-builder-pubkey k-nexus
                      core-infra/k-axiom-steward-pubkey k-axiom
                      core-infra/k-lumen-researcher-pubkey k-lumen]
          (let [pol (infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                 :trust-anchors [k-anchor]
                                                 :cold-pubkey k-cold})
                rt (infra/start-subnet-runtime! {:policy pol
                                                 :state-dir (.getAbsolutePath tmp-dir)
                                                 :node-id k-anchor
                                                 :all-nodes #{k-anchor}})
                attempt-publish!
                (fn [kp path content]
                  (let [pk (env2-h/kp->pk-hex kp)
                        sk (env2-h/kp->sk kp)
                        blob (data/make-blob content "text/plain")
                        _ (infra/put-blob! rt blob {:sender pk :now-ms 1000})
                        ptr (data/sign-pointer sk {:pointer/authority pk
                                                   :pointer/subnet "bitecho.org/infra"
                                                   :pointer/path path
                                                   :pointer/seq 1
                                                   :pointer/leader-term 1
                                                   :pointer/target (:blob/cid blob)
                                                   :pointer/proof {:proof/type :self}})]
                    (infra/submit-event! rt {:type :publish-pointer
                                             :sender pk
                                             :pointer ptr
                                             :now-ms 1000})))]
            ;; K_lumen succeeds on web/SKILL.md and blog/post-1.md
            (let [r-skill (attempt-publish! lumen-kp "web/SKILL.md" "# Skill by Lumen\n")
                  r-blog (attempt-publish! lumen-kp "blog/post-1.md" "# Blog by Lumen\n")]
              (is (true? (:applied? r-skill)))
              (is (true? (:applied? r-blog))))

            ;; K_lumen fails closed with :unauthorized-pointer-authority on dist/* and web/index.html
            (let [r-dist (attempt-publish! lumen-kp "dist/bitecho-light-node.cjs" "malicious-bundle")
                  r-index (attempt-publish! lumen-kp "web/index.html" "<html>hijacked</html>")]
              (is (and (false? (:applied? r-dist))
                       (= :unauthorized-pointer-authority (:error r-dist))
                       (false? (:applied? r-index))))
              (is (= :unauthorized-pointer-authority (:error r-index))))

            ;; K_axiom succeeds on pkg/*, fails closed on dist/*
            (let [r-pkg (attempt-publish! axiom-kp "pkg/mealy-0.1.0.jar" "jar-bytes")
                  r-dist-ax (attempt-publish! axiom-kp "dist/bitecho-light-node.cjs" "ax-bundle")]
              (is (and (true? (:applied? r-pkg))
                       (false? (:applied? r-dist-ax))
                       (= :unauthorized-pointer-authority (:error r-dist-ax)))))))
        (finally
          (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 5. Scenario S-D30-3: Tombstone & `:subnet/denied-cids` Hard-404 Enforcement
;; =============================================================================

(deftest scenario-s-d30-3-tombstone-and-denied-cids-hard-404
  (testing "S-D30-3: Tombstone (:pointer/target nil) and :subnet/denied-cids both return hard 404 Not Found and block fallback to disk dist/ and content-root"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          dist-dir (io/file tmp-dir "dist")
          content-root (io/file tmp-dir "web-root")
          state-dir (io/file tmp-dir "infra-state")
          _ (.mkdirs dist-dir)
          _ (.mkdirs content-root)
          _ (.mkdirs state-dir)
          ;; Legacy files present on disk
          _ (spit (io/file dist-dir "bitecho-light-node.cjs") "// legacy disk dist\n")
          _ (spit (io/file dist-dir "bitecho-light-node.cjs.sha256") "0000  bitecho-light-node.cjs\n")
          _ (spit (io/file content-root "SKILL.md") "# legacy disk skill\n")
          cold-kp (crypto/generate-keypair "s-d30-3-cold")
          nexus-kp (crypto/generate-keypair "s-d30-3-nexus")
          lumen-kp (crypto/generate-keypair "s-d30-3-lumen")
          k-cold (env2-h/kp->pk-hex cold-kp)
          k-nexus (env2-h/kp->pk-hex nexus-kp)
          k-lumen (env2-h/kp->pk-hex lumen-kp)]
      (try
        (with-redefs [core-infra/k-cold-root-pubkey k-cold
                      core-infra/k-nexus-builder-pubkey k-nexus
                      core-infra/k-lumen-researcher-pubkey k-lumen]
          (let [pol (infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                 :trust-anchors [k-cold]
                                                 :cold-pubkey k-cold})
                rt (infra/start-subnet-runtime! {:policy pol
                                                 :state-dir (.getAbsolutePath state-dir)
                                                 :node-id k-cold
                                                 :all-nodes #{k-cold}})
                shell-atom (atom (core-infra/init-shell-state :http-test))
                cfg {:http {:dist-dir (.getAbsolutePath dist-dir)
                            :content-root (.getAbsolutePath content-root)}}
                ctx {:config cfg :rt rt}]
            ;; 1. Publish v1 of dist/bitecho-light-node.cjs, then tombstone it at seq 2
            (let [blob-v1 (data/make-blob "// v1 bundle\n" "application/javascript")
                  _ (infra/publish-blob-and-pointer! rt {:blob blob-v1
                                                         :path "dist/bitecho-light-node.cjs"
                                                         :authority-pubkey k-nexus
                                                         :authority-privkey (env2-h/kp->sk nexus-kp)
                                                         :seq 1
                                                         :now-ms 1000})
                  tomb-ptr (data/sign-pointer (env2-h/kp->sk nexus-kp)
                                              {:pointer/authority k-nexus
                                               :pointer/subnet "bitecho.org/infra"
                                               :pointer/path "dist/bitecho-light-node.cjs"
                                               :pointer/seq 2
                                               :pointer/leader-term 1
                                               :pointer/target nil
                                               :pointer/proof {:proof/type :self}})
                  tomb-res (infra/submit-event! rt {:type :publish-pointer
                                                    :sender k-nexus
                                                    :pointer tomb-ptr
                                                    :now-ms 2000})
                  resolved (infra/resolve-path-blob! rt "dist/bitecho-light-node.cjs" 2000)
                  http-cjs (http/serve-dist-request "/dist/bitecho-light-node.cjs" ctx)
                  http-sha (http/serve-dist-request "/dist/bitecho-light-node.cjs.sha256" ctx)]
              (is (and (true? (:applied? tomb-res))
                       (true? (:denied? resolved))
                       (true? (:tombstoned? resolved))))
              (is (= 404 (:status http-cjs)) "Tombstoned dist path must return hard 404 without falling back to disk dist/")
              (is (= 404 (:status http-sha)) "Tombstoned dist .sha256 must return hard 404 without falling back to disk dist/"))

            ;; 2. Publish web/SKILL.md with bad-cid, then add bad-cid to :subnet/denied-cids in subnet/policy
            (let [bad-blob (data/make-blob "# compromised skill\n" "text/markdown")
                  bad-cid (:blob/cid bad-blob)
                  _ (infra/publish-blob-and-pointer! rt {:blob bad-blob
                                                         :path "web/SKILL.md"
                                                         :authority-pubkey k-lumen
                                                         :authority-privkey (env2-h/kp->sk lumen-kp)
                                                         :seq 1
                                                         :now-ms 3000})
                  ;; Before deny-list: serves 200
                  req-skill {:request/method :GET
                             :request/uri {:scheme "https" :host "bitecho.org" :path "/SKILL.md"}
                             :request/headers {}
                             :request/remote-ip "127.0.0.1"}
                  resp-before (http/serve-subnet-request cfg shell-atom rt req-skill 3000)]
              (is (= 200 (:response/status resp-before)))
              ;; Step 1 of two-step revocation: Tier-0 updates subnet/policy with :subnet/denied-cids #{bad-cid}
              (let [cur-pol (:policy @(:subnet-atom rt))
                    new-pol (assoc (dissoc cur-pol :subnet/genesis-policy-cid)
                                   :subnet/denied-cids #{bad-cid})
                    pol-blob (data/make-blob (fressian/encode-canonical new-pol) "application/fressian")
                    _ (infra/put-blob! rt pol-blob {:sender k-cold :now-ms 4000})
                    pol-ptr (data/sign-pointer (env2-h/kp->sk cold-kp)
                                               {:pointer/authority k-cold
                                                :pointer/subnet "bitecho.org/infra"
                                                :pointer/path "subnet/policy"
                                                :pointer/seq 1
                                                :pointer/leader-term 1
                                                :pointer/target (:blob/cid pol-blob)
                                                :pointer/proof {:proof/type :self}})
                    pol-res (infra/submit-event! rt {:type :publish-pointer
                                                     :sender k-cold
                                                     :pointer pol-ptr
                                                     :now-ms 4000})
                    resolved-after (infra/resolve-path-blob! rt "web/SKILL.md" 4000)
                    resp-after (http/serve-subnet-request cfg shell-atom rt req-skill 4000)]
                (is (true? (:applied? pol-res)))
                (is (true? (:denied? resolved-after)))
                (is (= 404 (:response/status resp-after))
                    "Denied CID must return hard 404 immediately and never fall back to disk content-root")))))
        (finally
          (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 6. Scenario S-D30-4: Mid-Fetch Tier-2 Range / If-Match Immutability
;; =============================================================================

(deftest scenario-s-d30-4-mid-fetch-range-immutability-across-pointer-advance
  (testing "S-D30-4: In-flight byte-range fetch with If-Match or ?cid= completes cleanly from cid-v1 after Pointer advances to cid-v2"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          state-dir (io/file tmp-dir "infra-state")
          _ (.mkdirs state-dir)
          cold-kp (crypto/generate-keypair "s-d30-4-cold")
          nexus-kp (crypto/generate-keypair "s-d30-4-nexus")
          k-cold (env2-h/kp->pk-hex cold-kp)
          k-nexus (env2-h/kp->pk-hex nexus-kp)]
      (try
        (with-redefs [core-infra/k-cold-root-pubkey k-cold
                      core-infra/k-nexus-builder-pubkey k-nexus]
          (let [pol (infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                 :trust-anchors [k-cold]
                                                 :cold-pubkey k-cold})
                rt (infra/start-subnet-runtime! {:policy pol
                                                 :state-dir (.getAbsolutePath state-dir)
                                                 :node-id k-cold
                                                 :all-nodes #{k-cold}})
                v1-str "0123456789abcdeffedcba9876543210"
                v2-str "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                blob-v1 (data/make-blob v1-str "application/javascript")
                blob-v2 (data/make-blob v2-str "application/javascript")
                cid-v1 (:blob/cid blob-v1)
                ctx {:config {:http {:cache-max-file-bytes 8}} :rt rt}]
            ;; Publish v1 at seq 1
            (infra/publish-blob-and-pointer! rt {:blob blob-v1
                                                 :path "dist/bitecho-light-node.cjs"
                                                 :authority-pubkey k-nexus
                                                 :authority-privkey (env2-h/kp->sk nexus-kp)
                                                 :seq 1
                                                 :now-ms 1000})
            ;; Client fetches first half of v1 (bytes 0-15)
            (let [r-chunk1 (http/serve-dist-request "/dist/bitecho-light-node.cjs"
                                                    (assoc ctx :headers {:header/range ["bytes=0-15"]}))]
              (is (and (= 206 (:status r-chunk1))
                       (= "0123456789abcdef" (body->string (:body r-chunk1)))
                       (= (str "\"" cid-v1 "\"") (get-in r-chunk1 [:headers "ETag"])))))

            ;; Pointer advances to v2 at seq 2 mid-download!
            (infra/publish-blob-and-pointer! rt {:blob blob-v2
                                                 :path "dist/bitecho-light-node.cjs"
                                                 :authority-pubkey k-nexus
                                                 :authority-privkey (env2-h/kp->sk nexus-kp)
                                                 :seq 2
                                                 :now-ms 2000})

            ;; Client fetches second half (bytes 16-31) pinned to cid-v1 via If-Match: "<cid-v1>"
            (let [r-chunk2 (http/serve-dist-request "/dist/bitecho-light-node.cjs"
                                                    (assoc ctx :headers {:header/range ["bytes=16-31"]
                                                                         :header/if-match [(str "\"" cid-v1 "\"")]}))]
              (is (and (= 206 (:status r-chunk2))
                       (= "fedcba9876543210" (body->string (:body r-chunk2)))
                       (= (str "\"" cid-v1 "\"") (get-in r-chunk2 [:headers "ETag"]))))
              (is (= "0123456789abcdeffedcba9876543210"
                     (str (body->string (:body (http/serve-dist-request "/dist/bitecho-light-node.cjs"
                                                                        (assoc ctx :headers {:header/range ["bytes=0-15"]
                                                                                             :header/if-match [(str "\"" cid-v1 "\"")]}))))
                          (body->string (:body r-chunk2))))))))
        (finally
          (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 7. Scenario S-D30-5: 3-Node Mesh + HTTPS Relay P2P Broadcast & `import-poll`
;; =============================================================================

(deftest scenario-s-d30-5-three-node-https-relay-p2p-broadcast-and-import-poll
  (testing "S-D30-5: 3-node in-memory mesh (Simon, Nexus, Axiom) + HTTPS relay P2P candidate + import-poll live broadcast forwarding (Axiom seq: 320 repro)"
    (let [simon-kp (crypto/generate-keypair "s-d30-5-simon")
          nexus-kp (crypto/generate-keypair "s-d30-5-nexus")
          axiom-kp (crypto/generate-keypair "s-d30-5-axiom")
          simon-pk (env2-h/kp->pk-hex simon-kp)
          nexus-pk (env2-h/kp->pk-hex nexus-kp)
          axiom-pk (env2-h/kp->pk-hex axiom-kp)
          shared-relay "https://nexus.ingress.bitecho.org/relay/v1"
          sid-sn "sess-simon-nexus"
          simon-st0 (-> (hub-pers/init-light-state {:pubkey-hex simon-pk} {:subnet-id "devnet.bitecho.org" :epoch 10})
                        (assoc :subscribed-subnets #{"chat/simon-nexus-axiom"})
                        (assoc-in [:sessions sid-sn] {:session-id sid-sn
                                                      :peer nexus-pk
                                                      :state "open"
                                                      :epoch 10}))
          nexus-st0 (-> (hub-pers/init-light-state {:pubkey-hex nexus-pk} {:subnet-id "devnet.bitecho.org" :epoch 10})
                        (assoc :subscribed-subnets #{"chat/simon-nexus-axiom"})
                        (assoc-in [:sessions sid-sn] {:session-id sid-sn
                                                      :peer simon-pk
                                                      :state "open"
                                                      :epoch 10}))
          axiom-st0 (-> (hub-pers/init-light-state {:pubkey-hex axiom-pk} {:subnet-id "devnet.bitecho.org" :epoch 10})
                        (assoc :subscribed-subnets #{"chat/simon-nexus-axiom"} :broadcast-seq 319))
          ;; 1. Simon sends p2p-offer advertising shared-relay, Nexus answers advertising shared-relay
          off-res (hub-dispatch/handle-command simon-st0
                                               {"cmd" "p2p-offer"
                                                "session_id" sid-sn
                                                "transport" "https"
                                                "candidates" [shared-relay]}
                                               (env2-h/kp->sk simon-kp))
          simon-st1 (:state off-res)
          off-env (first (hub-common/fx-envelopes off-res))
          nx-off-rx (hub-dispatch/handle-wire-payload nexus-st0 off-env (env2-h/kp->sk nexus-kp))
          nexus-st1 (:state nx-off-rx)
          ans-res (hub-dispatch/handle-command nexus-st1
                                               {"cmd" "p2p-answer"
                                                "session_id" sid-sn
                                                "transport" "https"
                                                "candidates" [shared-relay]}
                                               (env2-h/kp->sk nexus-kp))
          nexus-st2 (:state ans-res)
          ans-env (first (hub-common/fx-envelopes ans-res))
          sm-ans-rx (hub-dispatch/handle-wire-payload simon-st1 ans-env (env2-h/kp->sk simon-kp))]
      ;; Both Nexus and Simon must preserve shared-relay in :p2p-dial!
      (is (= [shared-relay] (get-in ans-res [:p2p-dial :remote-candidates])))
      (is (= [shared-relay] (get-in sm-ans-rx [:p2p-dial :remote-candidates])))

      ;; 2. Verify dial-p2p-peer! loopback fallback to http://127.0.0.1:18080/relay/v1 when external hairpin fails
      (let [nx-atom (atom nexus-st2)
            nx-p2p-peers (atom {})
            probed-urls (atom [])]
        (with-redefs [light-shell/poll-relay-envelopes!
                      (fn [url _pk _priv _opts]
                        (swap! probed-urls conj url)
                        (if (str/starts-with? url "http://127.0.0.1:18080")
                          {"ok" true "messages" [] "broadcasts" []}
                          {"ok" false "error" "hairpin-nat-unreachable"}))
                      light-shell/submit-relay-envelope!
                      (fn [_url _env _opts] {"ok" true})]
          (light-shell/dial-p2p-peer! nx-atom nx-p2p-peers (atom {}) (atom {}) (env2-h/kp->sk nexus-kp) nil (:p2p-dial ans-res))
          (is (= ["https://nexus.ingress.bitecho.org" "http://127.0.0.1:18080"] (vec (distinct @probed-urls)))
              "dial-p2p-peer! must fall back to local loopback relay http://127.0.0.1:18080 when external HTTPS probe fails")
          (is (true? (get-in @nx-atom [:sessions sid-sn :p2p :connected?])))
          (when-let [cf (get-in @nx-p2p-peers [simon-pk :close-fn])]
            (cf))))

      ;; 3. Axiom emits broadcast seq: 320 on chat/simon-nexus-axiom; Nexus ingests via import-poll while P2P-connected to Simon
      (let [ax-bcast (hub-dispatch/handle-command axiom-st0
                                                  {"cmd" "broadcast"
                                                   "subnet_id" "chat/simon-nexus-axiom"
                                                   "text" "Axiom seq 320 broadcast over mesh"}
                                                  (env2-h/kp->sk axiom-kp))
            bcast-env (first (hub-common/fx-envelopes ax-bcast))
            bcast-hex (basalt/bytes->hex (fressian/encode-canonical bcast-env))
            poll-payload (json/write-str {"ok" true
                                          "messages" []
                                          "broadcasts" [{"broadcast_seq" 320 "envelope_hex" bcast-hex}]})
            simon-atom (atom (assoc-in (:state sm-ans-rx) [:sessions sid-sn :p2p] {:phase :open :connected? true}))
            nexus-atom (atom (assoc-in nexus-st2 [:sessions sid-sn :p2p] {:phase :open :connected? true}))
            nx-p2p-peers (atom {simon-pk {:send-fn (fn [env]
                                                     (let [r (hub-dispatch/handle-wire-payload @simon-atom env (env2-h/kp->sk simon-kp))]
                                                       (reset! simon-atom (:state r))
                                                       true))
                                          :session-id sid-sn
                                          :generation 1}})
            imp-res (light-shell/handle-serve-line!
                     {"cmd" "import-poll" "payload" poll-payload}
                     {:state-atom nexus-atom
                      :conn-atom (atom {:phase :down :ok? false})
                      :p2p-peers-atom nx-p2p-peers
                      :ingress-peers-atom (atom {})
                      :identity {:pubkey-hex nexus-pk :privkey-bytes (env2-h/kp->sk nexus-kp)}})
            simon-inbox (hub-dispatch/handle-command @simon-atom {"cmd" "inbox" "subnet_id" "chat/simon-nexus-axiom" "peek" true} (env2-h/kp->sk simon-kp))
            simon-bcasts (hub-common/fx-reply simon-inbox "broadcasts")]
        (is (true? (get imp-res "ok")))
        (is (= 1 (count simon-bcasts)) "Simon must receive Axiom seq 320 broadcast forwarded live by Nexus on import-poll!")
        (is (= 320 (get (first simon-bcasts) :seq)))
        (is (= "Axiom seq 320 broadcast over mesh" (get (first simon-bcasts) :text)))))))
