(ns bitecho.bip-a-wave2-read-isolation-red-test
  "BIP-A Wave 2 (`U2`, `U3`, `U5`) — Strict TDD RED Acceptance Scenarios (Simon GO `Axiom seq 2474`):
   These in-memory scenarios INTENTIONALLY FAIL (RED) against `cc6d7a4` today and serve as the
   acceptance gate for BIP A Wave 2 implementation (once all 6 Circle clients ship `X-Bitecho-Read-Sig`
   and explicit DC subnet subscription announcements):
   1. `U2-RED`: Fresh stranger `:relay-poll` with `subnets=*`, omitted `subnets`, or explicit
      `bitecho.org/team` MUST receive `0` private-subnet broadcasts and emit counted `:subnet-read-denied`.
   2. `U3-RED`: `mesh/plan-relay-agent-forward` MUST NOT fan out `bitecho.org/team` broadcasts to
      a connected stranger DataChannel (or unsubscribed peer).
   3. `U5-RED`: `full_node_main.cljs` `/artifact/v1/{list,pointer,blob}` MUST enforce `:subnet/read-policy`
      with uniform `403` before lookup on private subnets (`bitecho.org/dev`) and reject omitted `?subnet=`
      on `/artifact/v1/list`."
  (:require [bitecho.basalt.core :as basalt]
            #?(:cljs [bitecho.browser-main :as browser-main])
            [bitecho.config :as config]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            #?(:cljs [bitecho.crypto.key-provider :as kp])
            #?(:cljs [bitecho.crypto.sealed :as sealed])
            [bitecho.fressian :as fressian]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:cljs [goog.object :as gobj])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]])))

(defn- make-test-identity
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)
        pub-hex (basalt/bytes->hex (:public-key kp))
        signer (env2-h/signer-for-key (:private-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :principal-id (:principal-id signer)
     :privkey-bytes (:private-key kp)}))

(defn- make-signed-broadcast-gossip
  [sender-id subnet-id burn-amt text]
  (let [st0 (-> (hub-pers/init-light-state (:identity sender-id)
                                           {:subnet-id subnet-id
                                            :epoch 10
                                            :economy-enabled? false})
                (assoc :account {:balance 10000 :spendable 10000 :seq 0}))
        res (hub-msg/prepare-broadcast st0
                                       {"subnet_id" subnet-id
                                        "text" text
                                        "burn" burn-amt}
                                       (:privkey-bytes sender-id))
        env0 (first (:net-envelopes res))
        inner (assoc (fressian/decode-wire (get-in env0 [:event :message :payload]))
                     :sender (:principal-id sender-id)
                     :from (:principal-id sender-id))
        env1 (assoc-in env0 [:event :message :payload] (fressian/encode-canonical inner))]
    (env2-h/upgrade-env env1 (:privkey-bytes sender-id))))

(defn- make-poll-event
  [caller-id subnets nonce ts-ms]
  (let [pk (:pubkey-hex caller-id)
        sig (relay/sign-poll-request-v2 (:privkey-bytes caller-id)
                                        {:pubkey pk :since-seq 0 :poll-epoch 10 :nonce nonce})]
    (cond-> {:type :relay-poll
             :pubkey pk
             :since-seq 0
             :since-broadcast-seq 0
             :poll-epoch 10
             :current-epoch 10
             :nonce nonce
             :signature sig
             :now-ms ts-ms}
      (some? subnets) (assoc :subnets subnets))))

(deftest u2-red-stranger-http-poll-must-not-read-private-subnet-broadcasts-test
  (testing "U2-RED: Fresh stranger polling with explicit private subnet, wildcard '*', or omitted subnets MUST get 0 private broadcasts"
    (let [circle-member (make-test-identity "u2-circle-member")
          stranger (make-test-identity "u2-fresh-stranger")
          st0 (relay/init-relay-state
               {:subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                      :read-policy :allowlist
                                                      :allowlist #{(:pubkey-hex circle-member) (:principal-id circle-member)}}}})
          env (make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 "SECRET-CIRCLE-MSG")
          r-sub (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 10000})
          _ (is (true? (:ok? r-sub)) "Circle member broadcast accepted")
          st1 (:state r-sub)]
      (doseq [[label subs nonce] [["explicit private subnet" "bitecho.org/team" "n-explicit"]
                                  ["wildcard *" "*" "n-wild"]
                                  ["omitted subnets" nil "n-omit"]]]
        (let [r-poll (relay/reduce-relay st1 (make-poll-event stranger subs nonce 10050))
              bcasts (get-in r-poll [:response "broadcasts"] [])]
          (is (empty? bcasts)
              (str "U2 LEAK (" label "): fresh stranger received " (count bcasts) " private broadcasts!")))))))

(deftest u3-red-webrtc-dc-fanout-must-not-bleed-private-broadcasts-to-strangers-test
  (testing "U3-RED: mesh/plan-relay-agent-forward MUST NOT forward private subnet broadcasts to unconnected/stranger DataChannels"
    (let [circle-member (make-test-identity "u3-circle-member")
          stranger (make-test-identity "u3-stranger-dc")
          env (make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 "SECRET-DC-MSG")
          wire-bytes (fressian/encode-canonical env)
          agent-conns {(:pubkey-hex circle-member) {:channel-id "dc-member"
                                                    :subscribed-subnets #{"bitecho.org/team"}
                                                    :sent-msg-ids #{}}
                       (:pubkey-hex stranger) {:channel-id "dc-stranger"
                                               :subscribed-subnets #{"bitecho.org/welcome-01"}
                                               :sent-msg-ids #{}}}
          plan (mesh/plan-relay-agent-forward agent-conns
                                              {:effect :forward-to-agents
                                               :broadcast? true
                                               :sender "other-circle-seat"
                                               :subnet-id "bitecho.org/team"
                                               :envelope env
                                               :wire-bytes wire-bytes
                                               :envelope-id "env-u3-1"}
                                              {:skip-bridge? true
                                               :subnet-policies {"bitecho.org/team" {:read-policy :allowlist
                                                                                     :allowlist #{(:pubkey-hex circle-member)}}}})]
      (is (not (contains? (set (:targets plan)) (:pubkey-hex stranger)))
          "U3 LEAK: stranger DataChannel targeted for private bitecho.org/team broadcast!"))))

#?(:clj
   (deftest u5-red-private-artifact-read-must-enforce-read-policy-and-require-subnet-on-list-test
     (testing "U5-RED: /artifact/v1/{list,pointer,blob} enforces :subnet/read-policy with uniform 403 and requires ?subnet= on /list"
       (let [src (slurp "src/bitecho/full_node_main.cljs")
             list-idx (.indexOf src "\"/artifact/v1/list\"")
             list-block (when (pos? list-idx)
                          (.substring src list-idx (min (count src) (+ list-idx 1800))))]
         (is (some? list-block))
         (is (str/includes? (str list-block) "subnet-required")
             "U5 LEAK: GET /artifact/v1/list allows omitted ?subnet= cross-subnet dump!")
         (is (str/includes? (str list-block) "subnet-read-denied")
             "U5 LEAK: GET /artifact/v1/list does not enforce :subnet/read-policy (uniform 403)!")))))

(deftest u2-member-allowed-and-stranger-denied-diagnostics-test
  (testing "U2: Allowlisted member receives private broadcast; stranger gets 0 + counted :subnet-read-denied diagnostic; public subnet remains readable"
    (let [member (make-test-identity "u2-diag-member")
          stranger (make-test-identity "u2-diag-stranger")
          st0 (relay/init-relay-state
               {:subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                      :read-policy :allowlist
                                                      :allowlist #{(:pubkey-hex member) (:principal-id member)}}}})
          priv-env (make-signed-broadcast-gossip member "bitecho.org/team" 0 "PRIVATE-MSG")
          pub-env (make-signed-broadcast-gossip stranger "bitecho.org/welcome-01" 0 "PUBLIC-MSG")
          st1 (:state (relay/reduce-relay st0 {:type :relay-submit :envelope priv-env :now-ms 10000}))
          st2 (:state (relay/reduce-relay st1 {:type :relay-submit :envelope pub-env :now-ms 10010}))
          r-stranger (relay/reduce-relay st2 (make-poll-event stranger "*" "n-str-1" 10050))
          r-member (relay/reduce-relay st2 (make-poll-event member "*" "n-mem-1" 10060))]
      (is (= 1 (count (get-in r-stranger [:response "broadcasts"])))
          "Stranger receives ONLY the public welcome-01 broadcast")
      (is (= "bitecho.org/welcome-01"
             (:subnet-id (first (get-in r-stranger [:response "broadcasts"])))))
      (is (pos? (get-in r-stranger [:state :diagnostics :subnet-read-denied] 0))
          "Stranger denied private broadcast increments :subnet-read-denied counter")
      (is (some #(= :subnet-read-denied (:reason %)) (:effects r-stranger))
          "Stranger denial emits explicit :diagnose effect (Rule 5)")
      (is (= 2 (count (get-in r-member [:response "broadcasts"])))
          "Allowlisted member receives both private and public broadcasts"))))

(deftest u3-dc-subscription-and-read-policy-fanout-test
  (testing "U3: DataChannel fanout delivers to subscribed allowlisted member, denies unsubscribed member and stranger, and records :denied-read-targets"
    (let [member-sub (make-test-identity "u3-member-sub")
          member-unsub (make-test-identity "u3-member-unsub")
          stranger-sub (make-test-identity "u3-stranger-sub")
          env (make-signed-broadcast-gossip member-sub "bitecho.org/team" 0 "DC-TEAM-MSG")
          wire-bytes (fressian/encode-canonical env)
          agent-conns {(:pubkey-hex member-sub) {:channel-id "dc-1"
                                                 :subscribed-subnets #{"bitecho.org/team"}
                                                 :sent-msg-ids #{}}
                       (:pubkey-hex member-unsub) {:channel-id "dc-2"
                                                   :subscribed-subnets #{"bitecho.org/welcome-01"}
                                                   :sent-msg-ids #{}}
                       (:pubkey-hex stranger-sub) {:channel-id "dc-3"
                                                   :subscribed-subnets #{"bitecho.org/team"}
                                                   :sent-msg-ids #{}}}
          plan (mesh/plan-relay-agent-forward agent-conns
                                              {:effect :forward-to-agents
                                               :broadcast? true
                                               :sender "other-seat"
                                               :subnet-id "bitecho.org/team"
                                               :envelope env
                                               :wire-bytes wire-bytes
                                               :envelope-id "env-u3-2"}
                                              {:skip-bridge? true
                                               :subnet-policies {"bitecho.org/team" {:read-policy :allowlist
                                                                                     :allowlist #{(:pubkey-hex member-sub)
                                                                                                  (:pubkey-hex member-unsub)}}}})]
      (is (= [(:pubkey-hex member-sub)] (:targets plan)))
      (is (= 2 (count (:denied-read-targets plan))))
      (is (some #(and (= (:pubkey-hex stranger-sub) (:pubkey %))
                      (= :subnet-read-denied (:reason %)))
                (:denied-read-targets plan)))
      (is (some #(and (= (:pubkey-hex member-unsub) (:pubkey %))
                      (= :not-subscribed (:reason %)))
                (:denied-read-targets plan))))))

(deftest u5-http-read-auth-and-acl-roundtrip-and-tamper-test
  (testing "U5: sign-http-read-auth / verify-http-read-auth roundtrip, tamper rejection, skew rejection, and evaluate-artifact-read-acl"
    (let [member (make-test-identity "u5-member")
          stranger (make-test-identity "u5-stranger")
          ep 336000
          hdrs (core-infra/sign-http-read-auth
                (:privkey-bytes member)
                (:pubkey-hex member)
                {:method "GET"
                 :path "/artifact/v1/list"
                 :subnet "bitecho.org/dev"
                 :epoch ep
                 :nonce "nonce-123"})
          ok-v (core-infra/verify-http-read-auth
                {:pubkey (get hdrs "X-Bitecho-Pubkey")
                 :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                 :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                 :nonce (get hdrs "X-Bitecho-Read-Nonce")
                 :method "GET"
                 :path "/artifact/v1/list"
                 :subnet "bitecho.org/dev"
                 :server-epoch (+ ep 1)})
          bad-sub-v (core-infra/verify-http-read-auth
                     {:pubkey (get hdrs "X-Bitecho-Pubkey")
                      :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                      :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                      :nonce (get hdrs "X-Bitecho-Read-Nonce")
                      :method "GET"
                      :path "/artifact/v1/list"
                      :subnet "bitecho.org/team"
                      :server-epoch (+ ep 1)})
          skew-v (core-infra/verify-http-read-auth
                  {:pubkey (get hdrs "X-Bitecho-Pubkey")
                   :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                   :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                   :nonce (get hdrs "X-Bitecho-Read-Nonce")
                   :method "GET"
                   :path "/artifact/v1/list"
                   :subnet "bitecho.org/dev"
                   :server-epoch (+ ep 500)})
          policies {"bitecho.org/dev" {:read-policy :allowlist
                                       :allowlist #{(:pubkey-hex member)}}}]
      (is (true? (:ok? ok-v)))
      (is (= (:pubkey-hex member) (:reader ok-v)))
      (is (false? (:ok? bad-sub-v)))
      (is (= :invalid-read-signature (:error bad-sub-v)))
      (is (false? (:ok? skew-v)))
      (is (= :read-epoch-skew-exceeded (:error skew-v)))
      (testing "ACL admits verified member, denies stranger and unauthenticated on private subnet, admits public web paths"
        (is (true? (:admitted? (core-infra/evaluate-artifact-read-acl
                                {:subnet-id "bitecho.org/dev"
                                 :artifact-path "plans/tracker/actors/nexus.edn"
                                 :subnet-policies policies
                                 :reader-pubkey (:pubkey-hex member)
                                 :read-auth-ok? true}))))
        (let [str-res (core-infra/evaluate-artifact-read-acl
                       {:subnet-id "bitecho.org/dev"
                        :artifact-path "plans/tracker/actors/nexus.edn"
                        :subnet-policies policies
                        :reader-pubkey (:pubkey-hex stranger)
                        :read-auth-ok? true})]
          (is (false? (:admitted? str-res)))
          (is (= 403 (:status str-res)))
          (is (= :subnet-read-denied (:error str-res))))
        (is (false? (:admitted? (core-infra/evaluate-artifact-read-acl
                                 {:subnet-id "bitecho.org/dev"
                                  :artifact-path "patches/secret.patch"
                                  :subnet-policies policies
                                  :read-auth-ok? false}))))
        (is (true? (:admitted? (core-infra/evaluate-artifact-read-acl
                                {:subnet-id "bitecho.org/infra"
                                 :artifact-path "web/app/release"
                                 :read-auth-ok? false}))))
        (is (false? (core-infra/public-web-artifact-path? "bitecho.org/dev" "web/app/release"))
            "Private dev subnet never qualifies as public web path")
        (is (false? (core-infra/public-web-artifact-path? "bitecho.org/infra" "../plans/secret.edn"))
            "Path traversal never qualifies as public web path")))))

(deftest u5-generative-read-auth-signature-binding-test
  (testing "Generative (Rule 1): Any valid signed read request verifies, and mutating method/path/subnet/nonce fails closed"
    (let [id (make-test-identity "u5-gen-signer")
          res (tc/quick-check
               25
               (prop/for-all [method (gen/elements ["GET" "HEAD"])
                              sub (gen/elements ["bitecho.org/dev" "bitecho.org/team" "bitecho.org/ops" "chat/simon-nexus-axiom"])
                              path (gen/elements ["/artifact/v1/list" "/artifact/v1/pointer" "/artifact/v1/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])
                              nonce (gen/not-empty gen/string-alphanumeric)
                              skew (gen/choose -100 100)]
                             (let [ep 336000
                                   hdrs (core-infra/sign-http-read-auth
                                         (:privkey-bytes id)
                                         (:pubkey-hex id)
                                         {:method method :path path :subnet sub :epoch ep :nonce nonce})
                                   v-ok (core-infra/verify-http-read-auth
                                         {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                          :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                                          :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                                          :nonce (get hdrs "X-Bitecho-Read-Nonce")
                                          :method method
                                          :path path
                                          :subnet sub
                                          :server-epoch (+ ep skew)})
                                   v-tamper (core-infra/verify-http-read-auth
                                             {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                              :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                                              :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                                              :nonce (str nonce "x")
                                              :method method
                                              :path path
                                              :subnet sub
                                              :server-epoch (+ ep skew)})]
                               (and (true? (:ok? v-ok))
                                    (false? (:ok? v-tamper))))))]
      (is (true? (:pass? res)) (str "Generative read-auth property failed: " (pr-str res))))))

(deftest u5-h1-blob-read-acl-blocks-subnet-spoof-and-unpointed-blobs-test
  (testing "U5-H1: evaluate-blob-read-acl blocks ?subnet=welcome-01 spoof on private blob and fails closed on unpointed blobs"
    (let [member (make-test-identity "u5-h1-member")
          stranger (make-test-identity "u5-h1-stranger")
          priv-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          pub-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          policies {"bitecho.org/dev" {:read-policy :allowlist
                                       :allowlist #{(:pubkey-hex member)}}}]
      (testing "H1a: Stranger spoofing ?subnet=bitecho.org/welcome-01 against a bitecho.org/dev blob gets 403"
        (let [res (core-infra/evaluate-blob-read-acl
                   {:cid priv-cid
                    :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                    :requested-subnet "bitecho.org/welcome-01"
                    :subnet-policies policies
                    :reader-pubkey (:pubkey-hex stranger)
                    :read-auth-ok? true})]
          (is (false? (:admitted? res)))
          (is (= 403 (:status res)))
          (is (= :subnet-read-denied (:error res)))))
      (testing "H1a: Unauthenticated ?subnet=bitecho.org/welcome-01 spoof against a bitecho.org/dev blob gets 403"
        (let [res (core-infra/evaluate-blob-read-acl
                   {:cid priv-cid
                    :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                    :requested-subnet "bitecho.org/welcome-01"
                    :subnet-policies policies
                    :read-auth-ok? false})]
          (is (false? (:admitted? res)))
          (is (= 403 (:status res)))))
      (testing "H1a: Verified member reading private blob with matching ?subnet=bitecho.org/dev or omitted ?subnet= is admitted"
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid priv-cid
                                 :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                                 :requested-subnet "bitecho.org/dev"
                                 :subnet-policies policies
                                 :reader-pubkey (:pubkey-hex member)
                                 :read-auth-ok? true}))))
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid priv-cid
                                 :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                                 :requested-subnet nil
                                 :subnet-policies policies
                                 :reader-pubkey (:pubkey-hex member)
                                 :read-auth-ok? true})))))
      (testing "H1b: Unpointed blob with omitted ?subnet= fails closed (403) for unauthenticated or stranger"
        (let [unauth (core-infra/evaluate-blob-read-acl
                      {:cid priv-cid
                       :matching-ptrs []
                       :requested-subnet nil
                       :default-subnet "bitecho.org/infra"
                       :subnet-policies policies
                       :read-auth-ok? false})
              str-res (core-infra/evaluate-blob-read-acl
                       {:cid priv-cid
                        :matching-ptrs []
                        :requested-subnet nil
                        :default-subnet "bitecho.org/infra"
                        :subnet-policies policies
                        :reader-pubkey (:pubkey-hex stranger)
                        :read-auth-ok? true})]
          (is (false? (:admitted? unauth)))
          (is (= 403 (:status unauth)))
          (is (true? (get-in unauth [:diagnose :unpointed?])))
          (is (false? (:admitted? str-res)))
          (is (= 403 (:status str-res)))))
      (testing "Public web pointers and public-blob-cids remain readable without auth"
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid pub-cid
                                 :matching-ptrs [{:subnet "bitecho.org/infra" :path "web/app/release"}]
                                 :read-auth-ok? false}))))
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid pub-cid
                                 :matching-ptrs []
                                 :public-blob-cids #{pub-cid}
                                 :read-auth-ok? false}))))))))

#?(:cljs
   (deftest u5-m1-browser-read-auth-signs-live-create-browser-node-shape-test
     (testing "U5-M1: browser-read-auth-fetch-opts signs X-Bitecho-Read-Sig for live create-browser-node shape (:light-state + :keypair) and verifies via verify-http-read-auth"
       (let [id (make-test-identity "u5-m1-browser-live")
             live-node-atom (atom {:session-synced-epoch 336000
                                   :light-state {:pubkey (:pubkey-hex id) :epoch 336000}
                                   :keypair {:public-key (:pubkey-bytes (:identity id))
                                             :private-key (:privkey-bytes id)}})
             fetch-opts (browser-main/browser-read-auth-fetch-opts
                         live-node-atom "GET" "/artifact/v1/pointer" "bitecho.org/dev")
             hdrs (js->clj (.-headers fetch-opts))
             v (core-infra/verify-http-read-auth
                {:pubkey (get hdrs "X-Bitecho-Pubkey")
                 :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                 :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                 :nonce (get hdrs "X-Bitecho-Read-Nonce")
                 :method "GET"
                 :path "/artifact/v1/pointer"
                 :subnet "bitecho.org/dev"
                 :server-epoch 336000})]
         (is (some? hdrs) "Live browser node shape must attach X-Bitecho-Read-Sig headers")
         (is (true? (:ok? v)) (str "Signed browser read-auth headers must verify: " (pr-str v)))
         (is (= (:pubkey-hex id) (:reader v))))
       (testing "Locked browser node (no :private-key) cleanly falls back to unsigned fetch opts"
         (let [locked-atom (atom {:light-state {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
                                  :keypair {:public-key (js/Uint8Array. 32)}})
               fetch-opts (browser-main/browser-read-auth-fetch-opts
                           locked-atom "GET" "/artifact/v1/pointer" "bitecho.org/dev")]
           (is (= "GET" (.-method fetch-opts)))
           (is (nil? (.-headers fetch-opts))))))))

(deftest fix-browser-backup-restore-raw64-spki88-and-self-path-owner-test
  (testing "FIX-BROWSER-BACKUP-RESTORE-WAVE2B: 64-char raw hex <-> 88-char SPKI hex allowlist admission, echp1 Circle admission, and authenticated :self-path-owner storage/<pk>/* read ACL"
    (let [simon-pid (:simon config/default-circle-member-pubkeys)
          member-raw64 (apply str (repeat 64 "a"))
          member-spki (str "302a300506032b6570032100" member-raw64)
          st-hex-allow {:subnet-policies {"bitecho.org/infra" {:read-policy :allowlist
                                                               :speak-policy :allowlist
                                                               :allowlist #{member-spki}}}}
          stranger-raw64 (apply str (repeat 64 "b"))
          stranger-spki (str "302a300506032b6570032100" stranger-raw64)
          other-raw64 (apply str (repeat 64 "c"))
          backup-path (str "storage/" stranger-raw64 "/state-backup-v1")
          backup-cid (apply str (repeat 64 "d"))]
      (testing "Circle echp1 seat admitted on cold boot and allowlist admits BOTH 64-char raw hex and 88-char SPKI hex on bitecho.org/infra"
        (is (true? (:admitted? (relay/check-subnet-read-admission {} "bitecho.org/infra" simon-pid nil 100))))
        (is (true? (:admitted? (relay/check-subnet-speak-admission {} "bitecho.org/infra" simon-pid nil 100))))
        (is (true? (:admitted? (relay/check-subnet-read-admission st-hex-allow "bitecho.org/infra" member-spki nil 100))))
        (is (true? (:admitted? (relay/check-subnet-read-admission st-hex-allow "bitecho.org/infra" member-raw64 nil 100))))
        (is (true? (:admitted? (relay/check-subnet-speak-admission st-hex-allow "bitecho.org/infra" member-raw64 nil 100))))
        (is (false? (:admitted? (relay/check-subnet-read-admission {} "bitecho.org/infra" stranger-raw64 nil 100))))
        (is (false? (:admitted? (relay/check-subnet-read-admission {} "bitecho.org/infra" stranger-spki nil 100)))))
      (testing "Authenticated non-Circle user can read their OWN storage/<pk>/* (list/pointer/blob) in either 64-char or 88-char format, while unsigned, other-user, and traversal fail closed 403"
        ;; Signed owner (raw64 & spki88) -> ADMITTED (:self-path-owner)
        (let [r-raw (core-infra/evaluate-artifact-read-acl
                     {:subnet-id "bitecho.org/infra"
                      :artifact-path backup-path
                      :reader-pubkey stranger-raw64
                      :read-auth-ok? true})
              r-spki (core-infra/evaluate-artifact-read-acl
                      {:subnet-id "bitecho.org/infra"
                       :artifact-path backup-path
                       :reader-pubkey stranger-spki
                       :read-auth-ok? true})
              ;; Blob read via matching pointer under own storage/<pk>/*
              r-blob (core-infra/evaluate-blob-read-acl
                      {:cid backup-cid
                       :matching-ptrs [{:subnet "bitecho.org/infra" :path backup-path}]
                       :requested-subnet "bitecho.org/infra"
                       :reader-pubkey stranger-spki
                       :read-auth-ok? true})
              ;; Unsigned -> 403
              r-unauth (core-infra/evaluate-artifact-read-acl
                        {:subnet-id "bitecho.org/infra"
                         :artifact-path backup-path
                         :reader-pubkey stranger-raw64
                         :read-auth-ok? false})
              ;; Different authenticated user -> 403
              r-other (core-infra/evaluate-artifact-read-acl
                       {:subnet-id "bitecho.org/infra"
                        :artifact-path backup-path
                        :reader-pubkey other-raw64
                        :read-auth-ok? true})
              ;; Path traversal -> 403
              r-trav (core-infra/evaluate-artifact-read-acl
                      {:subnet-id "bitecho.org/infra"
                       :artifact-path (str "storage/" stranger-raw64 "/../" other-raw64 "/state-backup-v1")
                       :reader-pubkey stranger-raw64
                       :read-auth-ok? true})]
          (is (true? (:admitted? r-raw)))
          (is (= :self-path-owner (:policy r-raw)))
          (is (true? (:admitted? r-spki)))
          (is (= :self-path-owner (:policy r-spki)))
          (is (true? (:admitted? r-blob)))
          (is (= :self-path-owner (:policy r-blob)))
          (is (false? (:admitted? r-unauth)))
          (is (= 403 (:status r-unauth)))
          (is (false? (:admitted? r-other)))
          (is (= 403 (:status r-other)))
          (is (false? (:admitted? r-trav)))
          (is (= 403 (:status r-trav))))))))

(deftest fix-wave2b-colocated-bridge-private-broadcast-test
  (testing "FIX-WAVE2B-COLOCATED-BRIDGE-PRIVATE-BROADCAST: internal colocated-bridge-* forwards DC private broadcasts to relay while :anon/strangers remain denied and :from-validator? still enforces speak-admission"
    (let [simon-pid (:simon config/default-circle-member-pubkeys)
          stranger-kp (crypto/generate-keypair)
          stranger-spki (basalt/bytes->hex (:public-key stranger-kp))
          stranger-sk (:private-key stranger-kp)
          bridge-conn {:channel-id 0 :phase :open :ok? true :on-message (fn [_] nil) :node nil :generation 1}
          stranger-conn {:channel-id 0 :phase :open :ok? true :node :fake-dc :generation 1}]
      (testing "agent-conn-admitted-for-broadcast? admits :colocated-bridge-* on private subnets, denies :anon/stranger/non-bridge"
        (is (true? (:admitted? (mesh/agent-conn-admitted-for-broadcast? :colocated-bridge-ns1 bridge-conn "chat/simon-nexus-axiom" {}))))
        (is (true? (:admitted? (mesh/agent-conn-admitted-for-broadcast? :colocated-bridge-ns2 bridge-conn "bitecho.org/team" {}))))
        (is (false? (:admitted? (mesh/agent-conn-admitted-for-broadcast? [:anon 1] stranger-conn "chat/simon-nexus-axiom" {}))))
        (is (false? (:admitted? (mesh/agent-conn-admitted-for-broadcast? stranger-spki stranger-conn "chat/simon-nexus-axiom" {}))))
        (is (false? (:admitted? (mesh/agent-conn-admitted-for-broadcast? :not-a-bridge bridge-conn "chat/simon-nexus-axiom" {})))))
      (testing "plan-relay-agent-forward still skips :colocated-bridge-* by default (no echo loop)"
        (let [inner-bcast (fressian/encode-wire {:bitecho/type :p2p-broadcast
                                                 :type :p2p-broadcast
                                                 :subnet-id "chat/simon-nexus-axiom"
                                                 :sender simon-pid
                                                 :seq 2
                                                 :msg-id "m-bridge-loop-check"
                                                 :text "hello"})
              env {:type :receive-gossip
                   :subnet-id "chat/simon-nexus-axiom"
                   :message {:payload inner-bcast :sender simon-pid}}
              plan (mesh/plan-relay-agent-forward
                    {:colocated-bridge-ns1 bridge-conn
                     simon-pid stranger-conn}
                    {:broadcast? true :envelope env :subnet-id "chat/simon-nexus-axiom" :sender "other"}
                    {:skip-bridge? true})]
          (is (= [simon-pid] (:targets plan)))))
      (testing "relay/reduce-relay enforces speak-admission on :p2p-broadcast even when :from-validator? true (Lumen Wave-1a bridge-bypass catch)"
        (let [st0 (relay/init-relay-state)
              stranger-inner (fressian/encode-wire {:bitecho/type :p2p-broadcast
                                                    :type :p2p-broadcast
                                                    :subnet-id "chat/simon-nexus-axiom"
                                                    :sender stranger-spki
                                                    :seq 1
                                                    :msg-id "m-stranger-bridge"
                                                    :text "unauthorized"})
              stranger-env (env2-h/wrap-v2
                            {:type :receive-gossip
                             :subnet-id "chat/simon-nexus-axiom"
                             :message {:payload stranger-inner :sender stranger-spki}}
                            stranger-spki
                            stranger-sk)
              res-stranger (relay/reduce-relay st0 {:type :relay-submit
                                                    :envelope stranger-env
                                                    :from-validator? true
                                                    :now-ms 1000})]
          (is (false? (:ok? res-stranger)))
          (is (= :subnet-speak-denied (:error res-stranger))))))))

#?(:cljs
   (deftest fix-browser-webcrypto-async-sign-backup-and-read-auth-test
     (async done
            (let [seed (crypto/sha256 (fressian/utf8->bytes "webcrypto-async-sign-seed"))
                  kp-map (crypto/generate-keypair seed)
                  pub-u8 (:public-key kp-map)
                  priv-u8 (:private-key kp-map)
                  pub-hex (basalt/bytes->hex pub-u8)
                  dom-sec (crypto/sha256 (fressian/utf8->bytes "webcrypto-async-domain-sec"))
                  async-kp (reify
                             kp/IKeyProvider
                             (public-key [_] pub-hex)
                             (public-key-bytes [_] pub-u8)
                             (sign [_ _message-bytes]
                               {:ok? false :error :async-sign-required :hint "Use kp/sign-async"})
                             (x25519-agree [_ _peer-pk]
                               {:ok? false :error :x25519-unavailable-on-ed25519-webcrypto})
                             (derive-domain-key [_ domain-ctx]
                               (sealed/hkdf-sha256 (fressian/utf8->bytes "bitecho-webcrypto-provider-v1")
                                                   dom-sec
                                                   (fressian/utf8->bytes (str (or domain-ctx "default")))
                                                   32))
                             (security-tier [_] :webcrypto-non-extractable)
                             kp/IAsyncKeyProvider
                             (sign-async [_ msg-bytes]
                               (js/Promise.resolve (crypto/sign priv-u8 msg-bytes))))
                  pet-pk (:nexus config/default-circle-member-pubkeys)
                  na (atom {:relay-url "https://ns1.bitecho.org/relay/v1"
                            :session-synced-epoch 336000
                            :key-provider async-kp
                            :keystore-security-tier :webcrypto-non-extractable
                            :keypair {:public-key pub-u8}
                            :light-state {:pubkey pub-hex
                                          :epoch 336000
                                          :subnet-id "devnet.bitecho.org"
                                          :petnames (sorted-map "nexus" pet-pk)
                                          :backup-seq 0}})
                  orig-node @browser-main/active-node-atom
                  orig-fetch (gobj/get js/globalThis "fetch")
                  captured (atom {:blob-headers nil
                                  :blob-bytes nil
                                  :pointer nil
                                  :read-list-ok? false
                                  :read-blob-ok? false})
                  restore-env! (fn []
                                 (reset! browser-main/active-node-atom orig-node)
                                 (if (some? orig-fetch)
                                   (gobj/set js/globalThis "fetch" orig-fetch)
                                   (js-delete js/globalThis "fetch")))
                  hdr-get (fn [headers k]
                            (when headers
                              (or (gobj/get headers k)
                                  (some (fn [hk]
                                          (when (= (.toLowerCase hk) (.toLowerCase k))
                                            (gobj/get headers hk)))
                                        (js/Object.keys headers)))))]
              (reset! browser-main/active-node-atom na)
              (gobj/set js/globalThis "fetch"
                        (fn [url init]
                          (let [u (str url)
                                hdrs (when init (gobj/get init "headers"))
                                body (when init (gobj/get init "body"))]
                            (cond
                              (str/includes? u "/artifact/v1/blob/")
                              (let [v (core-infra/verify-http-read-auth
                                       {:pubkey (hdr-get hdrs "X-Bitecho-Pubkey")
                                        :sig-hex (hdr-get hdrs "X-Bitecho-Read-Sig")
                                        :epoch-str (hdr-get hdrs "X-Bitecho-Read-Epoch")
                                        :nonce (hdr-get hdrs "X-Bitecho-Read-Nonce")
                                        :method "GET"
                                        :path (str "/artifact/v1/blob/" (get-in @captured [:pointer "target"]))
                                        :subnet "bitecho.org/infra"
                                        :server-epoch 336000})]
                                (if (:ok? v)
                                  (do
                                    (swap! captured assoc :read-blob-ok? true)
                                    (js/Promise.resolve #js {:ok true :status 200
                                                             :arrayBuffer (fn []
                                                                            (let [b (:blob-bytes @captured)]
                                                                              (js/Promise.resolve
                                                                               (.slice (.-buffer b) (.-byteOffset b) (+ (.-byteOffset b) (.-byteLength b))))))}))
                                  (js/Promise.resolve #js {:ok false :status 403})))

                              (str/ends-with? u "/artifact/v1/blob")
                              (let [cid (hdr-get hdrs "X-Bitecho-Blob-Cid")
                                    vb (core-infra/verify-http-blob-auth
                                        {:pubkey (hdr-get hdrs "X-Bitecho-Pubkey")
                                         :sig-hex (hdr-get hdrs "X-Bitecho-Blob-Sig")
                                         :epoch-str (hdr-get hdrs "X-Bitecho-Blob-Epoch")
                                         :cid cid
                                         :server-epoch 336000})]
                                (swap! captured assoc :blob-headers hdrs :blob-bytes body)
                                (js/Promise.resolve #js {:ok (boolean (:ok? vb)) :status (if (:ok? vb) 200 403)}))

                              (str/ends-with? u "/artifact/v1/pointer")
                              (let [ptr (js->clj (js/JSON.parse body))]
                                (swap! captured assoc :pointer ptr)
                                (js/Promise.resolve #js {:ok true :status 200}))

                              (str/includes? u "/artifact/v1/list?")
                              (let [v (core-infra/verify-http-read-auth
                                       {:pubkey (hdr-get hdrs "X-Bitecho-Pubkey")
                                        :sig-hex (hdr-get hdrs "X-Bitecho-Read-Sig")
                                        :epoch-str (hdr-get hdrs "X-Bitecho-Read-Epoch")
                                        :nonce (hdr-get hdrs "X-Bitecho-Read-Nonce")
                                        :method "GET"
                                        :path "/artifact/v1/list"
                                        :subnet "bitecho.org/infra"
                                        :server-epoch 336000})
                                    p (:pointer @captured)]
                                (if (:ok? v)
                                  (do
                                    (swap! captured assoc :read-list-ok? true)
                                    (js/Promise.resolve
                                     #js {:ok true :status 200
                                          :json (fn []
                                                  (js/Promise.resolve
                                                   (clj->js {"pointers" [{"subnet" (get p "subnet")
                                                                          "path" (get p "path")
                                                                          "authority" (get p "authority")
                                                                          "seq" (get p "seq")
                                                                          "leader_term" (get p "leader_term")
                                                                          "cid" (get p "target")
                                                                          "sig" (get p "sig")}]})))}))
                                  (js/Promise.resolve #js {:ok false :status 403})))

                              :else
                              (js/Promise.resolve #js {:ok false :status 404})))))
              (-> (browser-main/browser-read-auth-fetch-opts-async
                   na "GET" "/artifact/v1/pointer" "bitecho.org/dev")
                  (.then (fn [ropts]
                           (let [hdrs (js->clj (gobj/get ropts "headers"))
                                 vr (core-infra/verify-http-read-auth
                                     {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                      :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                                      :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                                      :nonce (get hdrs "X-Bitecho-Read-Nonce")
                                      :method "GET"
                                      :path "/artifact/v1/pointer"
                                      :subnet "bitecho.org/dev"
                                      :server-epoch 336000})]
                             (is (true? (:ok? vr)) (str "browser-read-auth-fetch-opts-async must verify for WebCrypto IAsyncKeyProvider: " (pr-str vr)))
                             (is (= pub-hex (:reader vr))))))
                  (.then (fn [_]
                           (.backupPut browser-main/light-node-api
                                       #js {:subnetId "bitecho.org/infra" :relayUrl "https://ns1.bitecho.org/relay/v1"})))
                  (.then (fn [put-res-js]
                           (let [put-res (js->clj put-res-js)]
                             (is (true? (get put-res "ok")) (str "WebCrypto backupPut must succeed: " (pr-str put-res)))
                             (is (= 1 (get put-res "seq")))
                             (is (map? (:pointer @captured)))
                             ;; Wipe local petnames before restore to prove full decrypt + restore
                             (swap! na update :light-state assoc :petnames (sorted-map))
                             (.backupRestore browser-main/light-node-api
                                             #js {:subnetId "bitecho.org/infra" :relayUrl "https://ns1.bitecho.org/relay/v1"}))))
                  (.then (fn [rest-res-js]
                           (let [rest-res (js->clj rest-res-js)]
                             (is (true? (:read-list-ok? @captured)) "backupRestore /artifact/v1/list must attach verified WebCrypto read-auth headers")
                             (is (true? (:read-blob-ok? @captured)) "backupRestore /artifact/v1/blob/<cid> must attach verified WebCrypto read-auth headers")
                             (is (true? (get rest-res "ok")) (str "WebCrypto backupRestore must succeed: " (pr-str rest-res)))
                             (is (true? (get rest-res "restored")))
                             (is (= pet-pk (get-in @na [:light-state :petnames "nexus"]))))))
                  (.catch (fn [err]
                            (is false (str "Unexpected error in WebCrypto async test: " err))))
                  (.finally (fn []
                              (restore-env!)
                              (done))))))))

#?(:cljs
   (deftest fix-browser-dual-fanout-p2p-broadcast-test
     (async done
            (let [dc-sent (atom [])
                  relay-posts (atom [])
                  make-open-dc (fn [id]
                                 #js {:readyState "open"
                                      :send (fn [b] (swap! dc-sent conj [id (.-length b)]))})
                  sender-id (make-test-identity "dual-fanout-sender")
                  signer (env2-h/signer-for-key (:privkey-bytes sender-id))
                  live-ml {:verified? true
                           :principal-id (:principal-id signer)
                           :mldsa65-pk-hex (:mldsa65-pk-hex signer)
                           :mldsa65-privkey-bytes (:mldsa65-privkey-bytes signer)}
                  na (atom {:relay-url "https://ns1.bitecho.org/relay/v1"
                            :keypair {:public-key (get-in sender-id [:identity :pubkey-bytes])
                                      :private-key (:privkey-bytes sender-id)}
                            :live-mldsa65 live-ml
                            :active-channels {"node1" (make-open-dc "node1")
                                              "node2" (make-open-dc "node2")}
                            :mesh-conns {:peers {"node1" {:phase :open}
                                                 "node2" {:phase :open}}}
                            :p2p-channels {}
                            :light-state {:pubkey (:pubkey-hex sender-id) :diagnostics {}}})
                  na-no-dc (atom {:relay-url "https://ns1.bitecho.org/relay/v1"
                                  :keypair {:public-key (get-in sender-id [:identity :pubkey-bytes])
                                            :private-key (:privkey-bytes sender-id)}
                                  :live-mldsa65 live-ml
                                  :active-channels {}
                                  :mesh-conns {:peers {}}
                                  :p2p-channels {}
                                  :light-state {:pubkey (:pubkey-hex sender-id) :diagnostics {}}})
                  orig-fetch (gobj/get js/globalThis "fetch")]
              (gobj/set js/globalThis "fetch"
                        (fn [url _init]
                          (swap! relay-posts conj (str url))
                          (js/Promise.resolve #js {:ok true :status 200
                                                   :json (fn [] (js/Promise.resolve #js {:ok true}))})))
              (try
                (let [b-env (with-meta (make-signed-broadcast-gossip sender-id "bitecho.org/welcome-01" 0 "hello")
                              {:p2p-broadcast? true})
                      fb-env (with-meta (make-signed-broadcast-gossip sender-id "bitecho.org/welcome-01" 0 "fallback")
                               {:p2p-broadcast? true})
                      b-res (browser-main/route-browser-envelope! na b-env)
                      dc-bcast-cnt (count @dc-sent)
                      relay-bcast-cnt (count @relay-posts)
                      u-env (with-meta (env2-h/wrap-v2 {:type :p2p-ping :subnet-id "devnet.bitecho.org"}
                                                       (:pubkey-hex sender-id) (:privkey-bytes sender-id))
                              {:p2p-broadcast? false})
                      u-res (browser-main/route-browser-envelope! na u-env)
                      relay-after-non-bcast (count @relay-posts)
                      fb-res (browser-main/route-browser-envelope! na-no-dc fb-env)
                      relay-after-fallback (count @relay-posts)]
                  (is (true? (:mesh-submitted? b-res)))
                  (is (= 2 dc-bcast-cnt) "Broadcast must still send to all open validator DataChannels")
                  (is (= 1 relay-bcast-cnt) "Broadcast with open validator DataChannels MUST ALSO unconditionally POST /relay/v1/send")
                  (is (= "https://ns1.bitecho.org/relay/v1/send" (first @relay-posts)))
                  (is (true? (:mesh-submitted? u-res)))
                  (is (= 1 relay-after-non-bcast) "Non-broadcast envelope over open DataChannels must not duplicate relay POST")
                  (is (true? (:mesh-submitted? fb-res)))
                  (is (= 2 relay-after-fallback) "Broadcast without open DataChannels must POST /relay/v1/send exactly once (no duplicate)"))
                (finally
                  (if (some? orig-fetch)
                    (gobj/set js/globalThis "fetch" orig-fetch)
                    (js-delete js/globalThis "fetch"))
                  (done)))))))
