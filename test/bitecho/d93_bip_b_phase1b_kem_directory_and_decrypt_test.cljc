(ns bitecho.d93-bip-b-phase1b-kem-directory-and-decrypt-test
  "BIP B Phase 1b (Simon GO `Axiom seq 2498`, Strict TDD Rules 1, 2, 4, 5, 6):
   1. Keystore static hybrid X25519 + ML-KEM-768 provisioning, deterministic recovery,
      monotonic `:kem/seq` rotation, and zero secret leak in `sanitize-state-for-persistence`.
   2. Directory PoP, server `/directory/v1/*` validation, countersigning, and descriptor
      verification with bound optional `:kem-keys` (strict N+1 parity & fail-closed validation).
   3. Non-breaking shell `:p2p-encrypted-broadcast` decryption via `:keybox-keyring`,
      Encrypt-Then-Sign (`T-ENC-2`) fail-closed ordering, bounded keybox fetch-guard,
      and preserved cleartext compatibility (`reject-cleartext?` stays false in Phase 1b)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]])
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.shell.bootstrap-codec :as boot-codec])
            #?(:clj [bitecho.shell.identity :as identity])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            #?(:clj [clojure.java.io :as io])
            #?(:cljs [goog.object :as gobj])
            [bitecho.basalt.core :as basalt]
            [bitecho.browser-cli :as browser-cli]
            #?(:cljs [bitecho.core.data :as data])
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.mesh-shared :as mesh-shared]
            [bitecho.status.core :as status-core]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

(defn- make-ed-id [seed-str]
  (let [kp (crypto/generate-keypair seed-str)
        pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))]
    {:pubkey pk-hex
     :pubkey-hex pk-hex
     :privkey-bytes (:private kp)
     :public-key (:public kp)}))

(defn- make-mldsa65-id [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        dkp (pqc/mldsa65-keygen-deterministic seed)
        pid-res (principal/derive-principal-id :mldsa65 (:public-key dkp))
        pk-hex (str/lower-case (basalt/bytes->hex (:public-key dkp)))]
    {:principal-id (:principal-id pid-res)
     :signer-alg :mldsa65
     :signer-pk pk-hex
     :signer-sk (:private-key dkp)
     :pk-hex pk-hex
     :sk-bytes (:private-key dkp)}))

;; =============================================================================
;; 1. Keystore Static Hybrid `:kem-keys` Provisioning, Rotation & Persistence Hygiene
;; =============================================================================

(deftest prop-phase1b-keystore-kem-provision-and-rotate-test
  (testing "Generative (Rule 1, 50 trials): static hybrid :kem-keys provision, idempotency, monotonic :kem/seq rotation, keybox decapsulation, and fail-closed corruption checks"
    (let [res (tc/quick-check
               50
               (prop/for-all
                [ed-idx (gen/choose 1 1000)
                 kem-idx1 (gen/choose 1 1000)
                 kem-idx2 (gen/choose 1001 2000)]
                (let [ed-seed (crypto/sha256 (fressian/utf8->bytes (str "ks-ed-" ed-idx)))
                      ed-kp (crypto/pure-ed25519-keypair ed-seed)
                      ed-pub (basalt/bytes->hex (:public ed-kp))
                      pass "passphrase-bip-b-phase1b!"
                      ks0 (kp/seal-keystore-edn {:pubkey ed-pub
                                                 :seed-bytes ed-seed
                                                 :passphrase pass
                                                 :iterations 100
                                                 :created-ms 1000
                                                 :metadata {:fingerprint "fp-1"}})
                      open0 (kp/open-keystore-edn ks0 pass)
                      absent-res (kp/open-keystore-kem-keys open0)
                      x1 (crypto/sha256 (fressian/utf8->bytes (str "x-1-" kem-idx1)))
                      m1 (fressian/concat-bytes
                          (crypto/sha256 (fressian/utf8->bytes (str "m-1a-" kem-idx1)))
                          (crypto/sha256 (fressian/utf8->bytes (str "m-1b-" kem-idx1))))
                      prov1 (kp/provision-keystore-kem-keys
                             {:keystore-map ks0
                              :passphrase pass
                              :iterations 100
                              :x25519-seed-bytes x1
                              :mlkem768-seed-bytes m1})
                      ;; Idempotent repeat without :rotate? leaves seq=1 & key identical
                      prov-idem (kp/provision-keystore-kem-keys
                                 {:keystore-map (:keystore-map prov1)
                                  :passphrase pass})
                      open1 (kp/open-keystore-edn (:keystore-map prov1) pass)
                      kem1 (kp/open-keystore-kem-keys open1)
                      ;; Negative: wrong passphrase, partial seeds, bad digest fail closed
                      bad-pass (kp/provision-keystore-kem-keys {:keystore-map (:keystore-map prov1) :passphrase "wrong"})
                      partial-meta-open (assoc-in open1 [:metadata] (dissoc (:metadata open1) :mlkem768-seed-hex))
                      partial-res (kp/open-keystore-kem-keys partial-meta-open)
                      bad-digest-open (assoc-in open1 [:metadata :kem-keys-pub-sha256] (apply str (repeat 64 "0")))
                      bad-digest-res (kp/open-keystore-kem-keys bad-digest-open)
                      ;; Positive: seal epoch keybox to provisioned :kem-keys & decapsulate with :member-keys
                      steward (make-mldsa65-id (str "stew-" ed-idx))
                      mk (crypto/sha256 (fressian/utf8->bytes (str "epoch-mk-" kem-idx1)))
                      bundle-res (sb/seal-epoch-keybox-bundle
                                  {:subnet-id "bitecho.org/dev"
                                   :key-epoch 1
                                   :min-key-epoch 1
                                   :reason :scheduled
                                   :epoch-master-key mk
                                   :stewards [steward]
                                   :members [(assoc (:kem-keys kem1) :member-id ed-pub)]})
                      open-box (sb/open-epoch-keybox-bundle
                                (:bundle bundle-res)
                                (assoc (:member-keys kem1) :member-id ed-pub)
                                {:subnet-id "bitecho.org/dev"
                                 :trusted-stewards [(:principal-id steward)]
                                 :threshold 1
                                 :require-pqc? true})
                      ;; Rotate with explicit second seed -> monotonic :kem/seq = 2 & preserves ed-pub + fingerprint
                      x2 (crypto/sha256 (fressian/utf8->bytes (str "x-2-" kem-idx2)))
                      m2 (fressian/concat-bytes
                          (crypto/sha256 (fressian/utf8->bytes (str "m-2a-" kem-idx2)))
                          (crypto/sha256 (fressian/utf8->bytes (str "m-2b-" kem-idx2))))
                      rot2 (kp/provision-keystore-kem-keys
                            {:keystore-map (:keystore-map prov1)
                             :passphrase pass
                             :rotate? true
                             :x25519-seed-bytes x2
                             :mlkem768-seed-bytes m2})
                      open2 (kp/open-keystore-edn (:keystore-map rot2) pass)
                      kem2 (kp/open-keystore-kem-keys open2)]
                  (and (true? (:ok? absent-res))
                       (false? (:present? absent-res))
                       (true? (:ok? prov1))
                       (true? (:modified? prov1))
                       (= 1 (get-in prov1 [:kem-keys :kem/seq]))
                       (true? (:ok? (sb/validate-kem-keys (:kem-keys prov1))))
                       (true? (:ok? prov-idem))
                       (false? (:modified? prov-idem))
                       (= (:kem-keys prov1) (:kem-keys prov-idem))
                       (true? (:ok? kem1))
                       (true? (:present? kem1))
                       (= (:kem-keys prov1) (:kem-keys kem1))
                       (false? (:ok? bad-pass))
                       (false? (:ok? partial-res))
                       (false? (:ok? bad-digest-res))
                       (true? (:ok? bundle-res))
                       (true? (:ok? open-box))
                       (= (basalt/bytes->hex mk) (basalt/bytes->hex (:epoch-master-key open-box)))
                       (true? (:ok? rot2))
                       (true? (:modified? rot2))
                       (= 2 (get-in kem2 [:kem-keys :kem/seq]))
                       (not= (get-in kem1 [:kem-keys :mlkem768-ek])
                             (get-in kem2 [:kem-keys :mlkem768-ek]))
                       (= "fp-1" (get-in open2 [:metadata :fingerprint]))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest test-phase1b-sanitize-state-strips-kem-secrets-and-master-keys
  (testing "sanitize-state-for-persistence preserves public :kem-keys in :directory-cache while stripping :kem-member-keys, seeds, :keybox-keyring, and :epoch-master-key"
    (let [fresh (kp/generate-fresh-kem-keys-metadata)
          _ (is (true? (:ok? fresh)))
          dirty {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 :kem-keys (:kem-keys fresh)
                 :kem-member-keys (:member-keys fresh)
                 :x25519-priv (get-in fresh [:member-keys :x25519-priv])
                 :mlkem768-dk (get-in fresh [:member-keys :mlkem768-dk])
                 :x25519-seed-hex (get-in fresh [:metadata-patch :x25519-seed-hex])
                 :mlkem768-seed-hex (get-in fresh [:metadata-patch :mlkem768-seed-hex])
                 :keybox-keyring {:subnets {"bitecho.org/dev" {:min-key-epoch 1
                                                               :keys {1 {:epoch-master-key (crypto/sha256 (fressian/utf8->bytes "secret-mk"))}}}}}
                 :epoch-master-key (crypto/sha256 (fressian/utf8->bytes "secret-mk"))
                 :directory-cache {"alice" {:pubkey "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                            :kem-keys (:kem-keys fresh)
                                            :kem-member-keys (:member-keys fresh)
                                            :mlkem768-dk (get-in fresh [:member-keys :mlkem768-dk])}}
                 :broadcast-inbox [{:subnet-id "bitecho.org/dev"
                                    :seq 1
                                    :text "hello"
                                    :encrypted? true
                                    :key-epoch 2
                                    :suite-id sb/mti-cipher-suite}]}
          clean (browser/sanitize-state-for-persistence dirty)]
      (is (true? (browser/allowed-persistence-key? :kem-keys)))
      (is (true? (browser/allowed-persistence-key? :x25519-pub)))
      (is (true? (browser/allowed-persistence-key? :mlkem768-ek)))
      (is (false? (browser/allowed-persistence-key? :kem-member-keys)))
      (is (false? (browser/allowed-persistence-key? :x25519-priv)))
      (is (false? (browser/allowed-persistence-key? :mlkem768-dk)))
      (is (false? (browser/allowed-persistence-key? :x25519-seed-hex)))
      (is (false? (browser/allowed-persistence-key? :mlkem768-seed-hex)))
      (is (false? (browser/allowed-persistence-key? :keybox-keyring)))
      (is (false? (browser/allowed-persistence-key? :epoch-master-key)))
      (is (= (:kem-keys fresh) (get-in clean [:directory-cache "alice" :kem-keys])))
      (is (nil? (get-in clean [:directory-cache "alice" :kem-member-keys])))
      (is (nil? (get-in clean [:directory-cache "alice" :mlkem768-dk])))
      (is (nil? (:kem-member-keys clean)))
      (is (nil? (:x25519-priv clean)))
      (is (nil? (:mlkem768-dk clean)))
      (is (nil? (:x25519-seed-hex clean)))
      (is (nil? (:mlkem768-seed-hex clean)))
      (is (nil? (:keybox-keyring clean)))
      (is (nil? (:epoch-master-key clean)))
      (is (true? (get-in clean [:broadcast-inbox 0 :encrypted?]))))))

;; =============================================================================
;; 2. Directory PoP, Attestation, Validation & Exec-Register `:kem-keys` Binding
;; =============================================================================

(deftest prop-phase1b-directory-pop-and-descriptor-kem-binding-test
  (testing "Generative (Rule 1, 50 trials): Directory PoP/attestation binds :kem-keys, preserves wire_map parity, preserves N+1 without :kem-keys, and fails closed on tamper or invalid :kem-keys"
    (let [agent (make-ed-id "dir-kem-agent")
          dir-auth (make-ed-id "dir-kem-auth")
          kem-meta (kp/generate-fresh-kem-keys-metadata)
          _ (is (true? (:ok? kem-meta)))
          base-kem (:kem-keys kem-meta)
          ;; Precompute SPKI variant (44B X25519 SPKI + 1206B ML-KEM-768 SPKI) too
          x-spki-hex (str "302a300506032b656e032100" (:x25519-pub base-kem))
          m-spki-hex (str "308204b2300b0609608648016503040402038204a100" (:mlkem768-ek base-kem))
          res (tc/quick-check
               50
               (prop/for-all
                [with-suites? gen/boolean
                 use-spki? gen/boolean
                 kseq (gen/choose 1 20)
                 ep (gen/choose 10 200)]
                (let [kem-in (if use-spki?
                               {:kem/seq kseq :x25519-pub x-spki-hex :mlkem768-ek m-spki-hex :kem/alg sb/hybrid-kem-keys-alg}
                               (assoc base-kem :kem/seq kseq))
                      suites (when with-suites? ["suite-v2-x25519-mlkem768-chacha20poly1305"])
                      pop-with-kem (hub-identity/create-directory-pop
                                    (:privkey-bytes agent)
                                    (cond-> {:domain "bitecho.org"
                                             :nickname "kem-agent"
                                             :pubkey (:pubkey-hex agent)
                                             :home-set ["ns1" "ns2"]
                                             :epoch ep
                                             :kem-keys kem-in}
                                      with-suites? (assoc :crypto-suites suites)))
                      ;; N+1 legacy PoP without :kem-keys must still work
                      pop-no-kem (hub-identity/create-directory-pop
                                  (:privkey-bytes agent)
                                  (cond-> {:domain "bitecho.org"
                                           :nickname "kem-agent"
                                           :pubkey (:pubkey-hex agent)
                                           :home-set ["ns1"]
                                           :epoch ep}
                                    with-suites? (assoc :crypto-suites suites)))
                      pop-ok? (true? (hub-identity/verify-directory-pop pop-with-kem))
                      pop-legacy-ok? (true? (hub-identity/verify-directory-pop pop-no-kem))
                      ;; Tampering :kem/seq or stripping :kem-keys after signing MUST fail PoP
                      tampered-seq-pop (assoc-in pop-with-kem [:kem-keys :kem/seq] (inc kseq))
                      stripped-kem-pop (dissoc pop-with-kem :kem-keys)
                      malformed-kem-pop (assoc pop-with-kem :kem-keys {:kem/seq 0 :kem/alg "rsa"})
                      tampered-pop-rejected? (and (false? (hub-identity/verify-directory-pop tampered-seq-pop))
                                                  (false? (hub-identity/verify-directory-pop stripped-kem-pop))
                                                  (false? (hub-identity/verify-directory-pop malformed-kem-pop)))
                      ;; Validate directory register request fails closed on malformed/tampered :kem-keys
                      bad-reg (hub-identity/validate-directory-register-request
                               {:net-uri "bitecho.org" :dir-path "kem-agent" :pop malformed-kem-pop :current-epoch ep})
                      good-reg (hub-identity/validate-directory-register-request
                                {:net-uri "bitecho.org" :dir-path "kem-agent" :pop pop-with-kem :current-epoch ep})
                      ;; Countersign & wire roundtrip
                      cs (hub-identity/countersign-directory-pop (:privkey-bytes dir-auth) (:pubkey-hex dir-auth) pop-with-kem ep)
                      wmap (:wire-map cs)
                      v-wire (hub-identity/verify-directory-descriptor wmap (:pubkey-hex dir-auth) ep)
                      ;; Tampered wire descriptor :kem-keys (both value flip and malformed shape) MUST fail verification
                      tampered-wire (assoc-in wmap ["kem_keys" "x25519_pub"] (apply str (repeat 64 "f")))
                      v-tampered-wire (hub-identity/verify-directory-descriptor tampered-wire (:pubkey-hex dir-auth) ep)
                      malformed-wire (assoc wmap "kem_keys" {"kem_seq" 0 "kem_alg" "rsa"})
                      v-malformed-wire (hub-identity/verify-directory-descriptor malformed-wire (:pubkey-hex dir-auth) ep)
                      ;; Verify normalized output fields
                      norm-kem (get-in v-wire [:descriptor :kem-keys])]
                  (and pop-ok?
                       pop-legacy-ok?
                       tampered-pop-rejected?
                       (false? (:ok? bad-reg))
                       (= 400 (:status bad-reg))
                       (true? (:ok? good-reg))
                       (true? (:ok? cs))
                       (true? (:ok? v-wire))
                       (= kseq (:kem/seq norm-kem))
                       (= (:x25519-pub base-kem) (:x25519-pub norm-kem))
                       (= (:mlkem768-ek base-kem) (:mlkem768-ek norm-kem))
                       (= kseq (get-in wmap ["kem_keys" "kem_seq"]))
                       (false? (:ok? v-tampered-wire))
                       (false? (:ok? v-malformed-wire))
                       (= "invalid-kem-keys" (:error v-malformed-wire))))))]
      (is (true? (:pass? res)) (pr-str res)))

    (testing "exec-directory-register embeds state :kem-keys into :http/post-directory pop"
      (let [agent (make-ed-id "dir-exec-agent")
            kem-meta (kp/generate-fresh-kem-keys-metadata)
            st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex agent)
                                               :pubkey-hex (:pubkey-hex agent)
                                               :kem-keys (:kem-keys kem-meta)}
                                              {:subnet-id "bitecho.org/dev" :epoch 50})
                   (assoc :kem-keys (:kem-keys kem-meta)))
            reg-res (hub-dispatch/handle-command
                     st
                     {"cmd" "directory-register"
                      "domain" "bitecho.org"
                      "nickname" "kem-agent"
                      "nodes" ["ns1"]}
                     (:privkey-bytes agent))
            pop-sent (get-in reg-res [:effects 0 :pop])]
        (is (= :http/post-directory (get-in reg-res [:effects 0 :op])))
        (is (map? (get pop-sent "kem_keys")))
        (is (true? (hub-identity/verify-directory-pop pop-sent)))))))

;; =============================================================================
;; 3. Non-Breaking Encrypted Broadcast Receive, Decrypt, Replay Dedup & Keybox Fetch Guard
;; =============================================================================

(deftest prop-phase1b-encrypted-broadcast-wire-decrypt-and-fetch-guard-test
  (testing "Generative (Rule 1, 50 trials): :p2p-encrypted-broadcast decrypts via keyring, enforces T-ENC-2 outer sig first, triggers bounded keybox fetch on miss, and keeps :p2p-broadcast cleartext unflipped"
    (let [sender (make-ed-id "bcast-sender")
          recv-ed (make-ed-id "bcast-receiver")
          steward (make-mldsa65-id "bcast-steward")
          recv-kem (kp/generate-fresh-kem-keys-metadata)
          _ (is (true? (:ok? recv-kem)))
          member-keys (assoc (:member-keys recv-kem) :member-id (:pubkey-hex recv-ed))
          res (tc/quick-check
               50
               (prop/for-all
                [suite (gen/elements [sb/mti-cipher-suite sb/secondary-cipher-suite])
                 sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "bitecho.org/dev"])
                 key-ep (gen/choose 1 10)
                 seq-n (gen/choose 1 500)
                 msg-idx (gen/choose 1 9999)]
                (let [txt (str "secret-payload-" msg-idx)
                      mk (crypto/sha256 (fressian/utf8->bytes (str "bcast-mk-" sub "-" key-ep)))
                      bundle (:bundle (sb/seal-epoch-keybox-bundle
                                       {:subnet-id sub
                                        :key-epoch key-ep
                                        :min-key-epoch key-ep
                                        :reason :scheduled
                                        :epoch-master-key mk
                                        :stewards [steward]
                                        :members [(assoc (:kem-keys recv-kem) :member-id (:pubkey-hex recv-ed))]}))
                      verify-opts {:subnet-id sub
                                   :trusted-stewards [(:principal-id steward)]
                                   :threshold 1
                                   :require-pqc? true}
                      kr0 (sb/init-keybox-keyring-state)
                      kr1 (:state (sb/apply-verified-keybox-bundle kr0 bundle member-keys verify-opts))
                      sealed-res (sb/seal-subnet-broadcast
                                  {:subnet-id sub
                                   :key-epoch key-ep
                                   :suite-id suite
                                   :sender (:pubkey-hex sender)
                                   :privkey (:privkey-bytes sender)
                                   :seq seq-n
                                   :text txt
                                   :epoch 200
                                   :burn-amount 0
                                   :epoch-master-key mk})
                      enc-env (:envelope sealed-res)
                      wire-enc (fressian/encode-canonical enc-env)
                      ;; State A: Keyring already has epoch master key
                      st-with-key (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-ed)}
                                                                 {:subnet-id sub :epoch 200})
                                      (assoc :subscribed-subnets #{sub}
                                             :keybox-keyring kr1
                                             :kem-member-keys member-keys))
                      r-ok (hub-dispatch/handle-wire-payload st-with-key wire-enc (:privkey-bytes recv-ed) {:now-ms 10000})
                      ;; Replay duplicate must drop cleanly without double-delivering
                      r-dup (hub-dispatch/handle-wire-payload (:state r-ok) wire-enc (:privkey-bytes recv-ed) {:now-ms 10001})
                      ;; T-ENC-2: Forged outer signature rejects BEFORE keyring/dedup/fetch
                      forged-env (assoc enc-env :signature (apply str (repeat 128 "0")))
                      r-forged (hub-dispatch/handle-wire-payload st-with-key (fressian/encode-canonical forged-env) (:privkey-bytes recv-ed) {:now-ms 10002})
                      ;; State B: Missing epoch key triggers bounded :http/fetch-keybox-bundle & pending decrypt on bundle commit
                      st-cold (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-ed)}
                                                             {:subnet-id sub :epoch 200})
                                  (assoc :subscribed-subnets #{sub}
                                         :keybox-keyring kr0
                                         :kem-member-keys member-keys))
                      r-miss (hub-dispatch/handle-wire-payload st-cold wire-enc (:privkey-bytes recv-ed) {:now-ms 10000})
                      fetch-eff (first (filter #(= :http/fetch-keybox-bundle (:op %)) (:effects r-miss)))
                      r-commit (hub-dispatch/commit-keybox-bundle-fetch-outcome
                                (:state r-miss)
                                fetch-eff
                                {:ok? true :bundle bundle :verify-opts verify-opts})
                      ;; Phase 1b guarantee: cleartext :p2p-broadcast remains accepted on default policy
                      clear-prep (hub-msg/prepare-broadcast
                                  (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex sender)}
                                                                 {:subnet-id sub :epoch 200 :economy-enabled? false})
                                      (assoc :account {:balance 1000 :spendable 1000 :seq 0}))
                                  {"subnet_id" sub "text" "cleartext-ok" "burn" 0}
                                  (:privkey-bytes sender))
                      r-clear (hub-dispatch/handle-wire-payload (:state r-ok) (fressian/encode-canonical (env2-h/upgrade-env (first (:net-envelopes clear-prep)) (:privkey-bytes sender))) (:privkey-bytes recv-ed) {:now-ms 10003})]
                  (and (true? (get-in r-ok [:response "ok"]))
                       (= txt (get-in r-ok [:state :broadcast-inbox 0 :text]))
                       (true? (get-in r-ok [:state :broadcast-inbox 0 :encrypted?]))
                       (= "broadcast-received" (get-in r-ok [:stdout-events 0 "event"]))
                       (true? (get-in r-ok [:stdout-events 0 "encrypted"]))
                       (= txt (get-in r-ok [:stdout-events 0 "text"]))
                       (empty? (get-in r-dup [:stdout-events]))
                       (= 1 (count (get-in r-dup [:state :broadcast-inbox])))
                       (= 1 (get-in r-dup [:state :diagnostics :broadcast-duplicates-dropped]))
                       (false? (get-in r-forged [:response "ok"]))
                       (= 0 (count (get-in r-forged [:state :broadcast-inbox])))
                       (pos? (get-in r-forged [:state :diagnostics :broadcast-sig-invalid] 0))
                       (some? fetch-eff)
                       (= (sb/keybox-bundle-path sub key-ep) (:path fetch-eff))
                       (pos? (get-in r-miss [:state :diagnostics :encrypted-broadcast-decrypt-failed] 0))
                       (true? (:ok? r-commit))
                       (= txt (get-in r-commit [:state :broadcast-inbox 0 :text]))
                       (= "broadcast-received" (get-in r-commit [:stdout-events 0 "event"]))
                       (= "cleartext-ok" (get-in r-clear [:state :broadcast-inbox 1 :text]))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest test-phase1b-wire-dispatch-init-state-and-default-kdf
  (testing "init-light-state propagates :kem-keys, dispatch-wire-effects! fulfills :http/fetch-keybox-bundle, and default PBKDF2 iterations succeed once"
    (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "d93-default-kdf-seed"))
          ed-kp (crypto/pure-ed25519-keypair ed-seed)
          ed-pub (basalt/bytes->hex (:public ed-kp))
          pass "default-kdf-passphrase!"
          ks0 (kp/seal-keystore-edn {:pubkey ed-pub
                                     :seed-bytes ed-seed
                                     :passphrase pass
                                     :created-ms 2000})
          prov (kp/provision-keystore-kem-keys {:keystore-map ks0 :passphrase pass})
          open1 (kp/open-keystore-edn (:keystore-map prov) pass)
          kem1 (kp/open-keystore-kem-keys open1)
          _ (is (true? (:ok? prov)))
          _ (is (true? (:ok? kem1)))
          st0 (hub-pers/init-light-state {:pubkey ed-pub :kem-keys (:kem-keys kem1)}
                                         {:subnet-id "bitecho.org/dev" :epoch 200})
          _ (is (= (:kem-keys kem1) (:kem-keys st0)))
          st-with-secrets (assoc st0
                                 :kem-member-keys (:member-keys kem1)
                                 :epoch-master-key (crypto/sha256 (fressian/utf8->bytes "dummy-emk")))
          sanitized (first (hub-pers/sanitize-core-state-for-persistence st-with-secrets))
          _ (is (= (:kem-keys kem1) (:kem-keys sanitized)))
          _ (is (nil? (:kem-member-keys sanitized)))
          _ (is (nil? (:epoch-master-key sanitized)))
          ;; End-to-end dispatch-wire-effects! smoke
          sender (make-ed-id "dispatch-sender")
          recv-ed (make-ed-id "dispatch-receiver")
          steward (make-mldsa65-id "dispatch-steward")
          member-keys (assoc (:member-keys kem1) :member-id (:pubkey-hex recv-ed))
          sub "bitecho.org/dev"
          key-ep 7
          mk (crypto/sha256 (fressian/utf8->bytes "dispatch-mk-7"))
          bundle (:bundle (sb/seal-epoch-keybox-bundle
                           {:subnet-id sub
                            :key-epoch key-ep
                            :min-key-epoch key-ep
                            :reason :scheduled
                            :epoch-master-key mk
                            :stewards [steward]
                            :members [(assoc (:kem-keys kem1) :member-id (:pubkey-hex recv-ed))]}))
          verify-opts {:subnet-id sub
                       :trusted-stewards [(:principal-id steward)]
                       :threshold 1
                       :require-pqc? true}
          sealed-res (sb/seal-subnet-broadcast
                      {:subnet-id sub
                       :key-epoch key-ep
                       :suite-id sb/mti-cipher-suite
                       :sender (:pubkey-hex sender)
                       :privkey (:privkey-bytes sender)
                       :seq 11
                       :text "dispatch-ok"
                       :epoch 200
                       :burn-amount 0
                       :epoch-master-key mk})
          wire-enc (fressian/encode-canonical (:envelope sealed-res))
          cold-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-ed)}
                                                 {:subnet-id sub :epoch 200})
                      (assoc :subscribed-subnets #{sub}
                             :keybox-keyring (sb/init-keybox-keyring-state)
                             :kem-member-keys member-keys))
          r-miss (hub-dispatch/handle-wire-payload cold-st wire-enc (:privkey-bytes recv-ed) {:now-ms 30000})
          st-atom (atom (:state r-miss))
          ev-atom (atom [])
          dispatched-atom (atom [])]
      (ln-shared/dispatch-wire-effects!
       (:effects r-miss)
       {:fetch-keybox-bundle!
        (fn [eff id sa _sf eo rurl]
          (swap! dispatched-atom conj [eff id rurl])
          (let [res (atom nil)]
            (swap! sa (fn [s]
                        (let [c (hub-dispatch/commit-keybox-bundle-fetch-outcome
                                 s eff {:ok? true :bundle bundle :verify-opts verify-opts})]
                          (reset! res c)
                          (:state c))))
            (doseq [ev (:stdout-events @res)]
              (eo ev))))}
       {:pubkey-hex (:pubkey-hex recv-ed) :kem-member-keys member-keys}
       st-atom nil #(swap! ev-atom conj %) "https://devnet.bitecho.org")
      (is (= 1 (count @dispatched-atom)))
      (is (= "dispatch-ok" (get-in @st-atom [:broadcast-inbox 0 :text])))
      (is (= "broadcast-received" (get-in @ev-atom [0 "event"]))))))

;; =============================================================================
;; 4. FOLLOWUP-BIP-B-PROVISION-KEM-KEYS-CTL (Flip #3 Prep)
;; =============================================================================

(deftest test-followup-kem-status-and-cli-desugar
  (testing "status.kem_keys renders null when absent and canonical snake_case wire map when present without leaking secret keys"
    (let [ed (make-ed-id "kem-status-ed")
          st-empty (hub-pers/init-light-state {:pubkey (:pubkey-hex ed)} {:subnet-id "devnet.bitecho.org"})
          r-empty (status-core/render-status st-empty {:runtime :nodejs})
          e-empty (hub-ops/exec-status st-empty 1000)
          fresh (kp/generate-fresh-kem-keys-metadata)
          _ (is (true? (:ok? fresh)))
          st-with-kem (assoc st-empty
                             :kem-keys (:kem-keys fresh)
                             :kem-member-keys (:member-keys fresh))
          r-with-kem (status-core/render-status st-with-kem {:runtime :nodejs})
          e-with-kem (hub-ops/exec-status st-with-kem 1000)
          b-with-kem (status-core/project-browser-status r-with-kem {})
          wire-kem (sb/kem-keys->wire-map (:kem-keys fresh))]
      (is (contains? r-empty "kem_keys"))
      (is (nil? (get r-empty "kem_keys")))
      (is (contains? (:response e-empty) "kem_keys"))
      (is (nil? (get-in e-empty [:response "kem_keys"])))
      (is (= wire-kem (get r-with-kem "kem_keys")))
      (is (= wire-kem (get-in e-with-kem [:response "kem_keys"])))
      (is (= wire-kem (get b-with-kem "kem_keys")))
      (is (= wire-kem (get b-with-kem "kemKeys")))
      (is (not (contains? (set (keys (get r-with-kem "kem_keys"))) "x25519_priv")))
      (is (not (contains? (set (keys (get r-with-kem "kem_keys"))) "mlkem768_dk")))))

  (testing "provision-kem-keys and rotate-kem-keys register in CLI/runtime/browser-cli and parse Stage C flags"
    (doseq [v ["provision-kem-keys" "rotate-kem-keys"]]
      (is (contains? cli/all-recognized-cli-verbs-set v))
      (is (contains? light-rt/stage-c-verbs v))
      (let [desugared (cli/desugar-cli-cmd-map {"cmd" v})]
        (is (= "ctl" (get desugared "canonical_cmd")))
        (is (= v (get desugared "cmd"))))
      (is (contains? browser-cli/browser-cli-verb-inventory v))
      (is (= "ctl" (get-in browser-cli/browser-cli-verb-inventory [v :canonical]))))
    (let [m-prov (cli/build-cmd-map "provision-kem-keys" ["--keystore-passphrase-file" "/tmp/pass" "--rotate" "--kem-seq" "3" "--subnet-id" "bitecho.org/dev"])
          m-rot (cli/build-cmd-map "rotate-kem-keys" ["--passphrase-file" "/tmp/pass2" "--seq" "4"])]
      (is (= "provision-kem-keys" (get m-prov "cmd")))
      (is (= "/tmp/pass" (get m-prov "keystore_passphrase_file")))
      (is (true? (get m-prov "rotate")))
      (is (= 3 (get m-prov "kem_seq")))
      (is (= "bitecho.org/dev" (get m-prov "subnet_id")))
      (is (= "rotate-kem-keys" (get m-rot "cmd")))
      (is (= "/tmp/pass2" (get m-rot "passphrase_file")))
      (is (= 4 (get m-rot "kem_seq"))))))

#?(:clj
   (defn- delete-dir-tree!
     [^java.io.File root]
     (when (.exists root)
       (doseq [f (reverse (file-seq root))]
         (.delete f)))))

#?(:clj
   (deftest jvm-followup-provision-kem-keys-and-rotate-kem-keys-ctl-test
     (testing "provision-kem-keys backfills Case 1 keystores idempotently, updates status.kem_keys & :live-kem-keys-atom, rotates monotonically, and fails closed"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-kem-ctl-" (into-array FileAttribute [])))
             missing-dir (.toFile (Files/createTempDirectory "bitecho-kem-missing-" (into-array FileAttribute [])))
             pass "kem-ctl-secret-2026"
             id-dir (io/file tmp-dir "identity")
             enc-file (io/file id-dir "keystore.enc.edn")
             ed-seed (crypto/sha256 (fressian/utf8->bytes "kem-ctl-ed-seed"))
             ed-prov (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
             mldsa-fresh (kp/generate-fresh-mldsa65-metadata)
             _ (is (true? (:ok? mldsa-fresh)))
             ;; Seed existing Case 1 keystore WITH ML-DSA-65 + metadata, WITHOUT :kem-keys
             sealed-case1 (kp/seal-keystore-edn {:pubkey (kp/public-key ed-prov)
                                                 :seed-bytes ed-seed
                                                 :passphrase pass
                                                 :iterations 100
                                                 :created-ms 1797500000000
                                                 :metadata (merge {:fingerprint "cc:dd:ee"}
                                                                  (:metadata-patch mldsa-fresh))})]
         (try
           (.mkdirs id-dir)
           (spit enc-file (pr-str sealed-case1))
           (let [loaded (identity/load-key-provider-identity! (.getAbsolutePath tmp-dir) :light-node {:passphrase pass})
                 _ (is (true? (:ok? loaded)))
                 _ (is (nil? (:kem-keys loaded)) "existing Case 1 keystore starts with kem-keys absent")
                 _ (is (some? (:live-kem-keys-atom loaded)))
                 _ (is (nil? @(:live-kem-keys-atom loaded)))
                 st0 (hub-pers/init-light-state loaded {:subnet-id "bitecho.org/dev" :epoch 500})
                 _ (is (nil? (get-in (hub-ops/exec-status st0 1000) [:response "kem_keys"])))
                 sa (atom st0)
                 ;; Fail-closed negative guards
                 missing-pw (@#'jvm-ln/handle-jvm-stage-c-verb!
                             "provision-kem-keys" {"cmd" "provision-kem-keys"} sa loaded nil
                             {:state-dir (.getAbsolutePath tmp-dir)})
                 wrong-pw (@#'jvm-ln/handle-jvm-stage-c-verb!
                           "provision-kem-keys" {"cmd" "provision-kem-keys" "passphrase" "wrong-pass"} sa loaded nil
                           {:state-dir (.getAbsolutePath tmp-dir)})
                 no-enc-ks (@#'jvm-ln/handle-jvm-stage-c-verb!
                            "provision-kem-keys" {"cmd" "provision-kem-keys" "passphrase" pass} (atom st0)
                            (dissoc loaded :live-kem-keys-atom) nil
                            {:state-dir (.getAbsolutePath missing-dir)})
                 ;; Positive first-time backfill
                 prov1 (@#'jvm-ln/handle-jvm-stage-c-verb!
                        "provision-kem-keys" {"cmd" "provision-kem-keys" "passphrase" pass} sa loaded nil
                        {:state-dir (.getAbsolutePath tmp-dir)})
                 kem1-wire (get-in prov1 [:response "kem_keys"])
                 kem1-norm (get-in prov1 [:state :kem-keys])]
             (is (false? (get-in missing-pw [:response "ok"])))
             (is (= "keystore-unlock-failed" (get-in missing-pw [:response "error"])))
             (is (false? (get-in wrong-pw [:response "ok"])))
             (is (= "keystore-unlock-failed" (get-in wrong-pw [:response "error"])))
             (is (false? (get-in no-enc-ks [:response "ok"])))
             (is (= "encrypted-keystore-required" (get-in no-enc-ks [:response "error"])))
             (is (true? (get-in prov1 [:response "ok"])) (pr-str prov1))
             (is (true? (get-in prov1 [:response "provisioned"])))
             (is (true? (get-in prov1 [:response "modified"])))
             (is (false? (get-in prov1 [:response "already_provisioned"])))
             (is (= 1 (get kem1-wire "kem_seq")))
             (is (= sb/hybrid-kem-keys-alg (get kem1-wire "kem_alg")))
             (is (= kem1-wire (get-in (hub-ops/exec-status (:state prov1) 1000) [:response "kem_keys"])))
             ;; directory-register picks up newly provisioned :kem-keys automatically
             (let [dir-res (hub-dispatch/handle-command (:state prov1)
                                                        {"cmd" "directory-register" "nickname" "kemctl" "domain" "bitecho.org"}
                                                        (:privkey-bytes (assoc loaded :privkey-bytes (get-in loaded [:keypair :private]))))]
               (is (= kem1-wire (get-in dir-res [:response "pop" "kem_keys"]))))
             ;; :live-kem-keys-atom updated immediately for in-process keybox decapsulation without restart
             (let [live-val @(:live-kem-keys-atom loaded)
                   _ (is (= kem1-norm (:kem-keys live-val)))
                   _ (is (some? (:kem-member-keys live-val)))
                   steward (make-mldsa65-id "live-stew")
                   mk (crypto/sha256 (fressian/utf8->bytes "live-mk-1"))
                   bundle-res (sb/seal-epoch-keybox-bundle
                               {:subnet-id "bitecho.org/dev"
                                :key-epoch 1
                                :min-key-epoch 1
                                :reason :scheduled
                                :epoch-master-key mk
                                :stewards [steward]
                                :members [(assoc kem1-norm :member-id (:pubkey-hex loaded))]})
                   open-box (sb/open-epoch-keybox-bundle
                             (:bundle bundle-res)
                             (assoc (:kem-member-keys live-val) :member-id (:pubkey-hex loaded))
                             {:subnet-id "bitecho.org/dev"
                              :trusted-stewards [(:principal-id steward)]
                              :threshold 1
                              :require-pqc? true})]
               (is (true? (:ok? open-box)))
               (is (= (basalt/bytes->hex mk) (basalt/bytes->hex (:epoch-master-key open-box)))))
             ;; Idempotent repeat leaves keystore & seq=1 unchanged
             (reset! sa (:state prov1))
             (let [idem (@#'jvm-ln/handle-jvm-stage-c-verb!
                         "provision-kem-keys" {"cmd" "provision-kem-keys" "passphrase" pass} sa loaded nil
                         {:state-dir (.getAbsolutePath tmp-dir)})]
               (is (true? (get-in idem [:response "ok"])))
               (is (true? (get-in idem [:response "already_provisioned"])))
               (is (false? (get-in idem [:response "modified"])))
               (is (= kem1-wire (get-in idem [:response "kem_keys"]))))
             ;; Monotonic rotation via rotate-kem-keys -> seq=2, reject non-monotonic --kem-seq
             (let [bad-seq (@#'jvm-ln/handle-jvm-stage-c-verb!
                            "rotate-kem-keys" {"cmd" "rotate-kem-keys" "passphrase" pass "kem_seq" 1} sa loaded nil
                            {:state-dir (.getAbsolutePath tmp-dir)})
                   rot2 (@#'jvm-ln/handle-jvm-stage-c-verb!
                         "rotate-kem-keys" {"cmd" "rotate-kem-keys" "passphrase" pass} sa loaded nil
                         {:state-dir (.getAbsolutePath tmp-dir)})
                   _ (reset! sa (:state rot2))
                   rot3 (@#'jvm-ln/handle-jvm-stage-c-verb!
                         "provision-kem-keys" {"cmd" "provision-kem-keys" "passphrase" pass "rotate" true} sa loaded nil
                         {:state-dir (.getAbsolutePath tmp-dir)})
                   reloaded (identity/load-key-provider-identity! (.getAbsolutePath tmp-dir) :light-node {:passphrase pass})]
               (is (false? (get-in bad-seq [:response "ok"])))
               (is (= "invalid-kem-seq" (get-in bad-seq [:response "error"])))
               (is (true? (get-in rot2 [:response "ok"])))
               (is (true? (get-in rot2 [:response "rotated"])))
               (is (= 2 (get-in rot2 [:response "kem_keys" "kem_seq"])))
               (is (not= (get kem1-wire "mlkem768_ek") (get-in rot2 [:response "kem_keys" "mlkem768_ek"])))
               (is (true? (get-in rot3 [:response "ok"])))
               (is (= 3 (get-in rot3 [:response "kem_keys" "kem_seq"])))
               (is (= (:pubkey-hex loaded) (:pubkey-hex reloaded)))
               (is (= (:principal-id loaded) (:principal-id reloaded)))
               (is (= "cc:dd:ee" (:fingerprint reloaded)))
               (is (= 3 (get-in reloaded [:kem-keys :kem/seq])))
               (is (= (get-in rot3 [:state :kem-keys]) (:kem-keys reloaded)))))
           (finally
             (delete-dir-tree! tmp-dir)
             (delete-dir-tree! missing-dir)))))

     (testing "Node.js node_main.cljs and CLI docs wire provision-kem-keys, rotate-kem-keys, and :live-kem-keys-atom"
       (let [node-src (slurp "src/bitecho/node_main.cljs")]
         (is (str/includes? node-src "\"provision-kem-keys\""))
         (is (str/includes? node-src "\"rotate-kem-keys\""))
         (is (str/includes? node-src "kp/provision-keystore-kem-keys"))
         (is (str/includes? node-src ":live-kem-keys-atom"))))))

(deftest normalize-kem-keys-snake-case-keyword-and-directory-lookup-test
  (testing "FIX-KEM-KEYS-SNAKE-CASE-KEYWORD-NORMALIZE: normalize-kem-keys-input accepts JSON-keywordized underscore keys (:kem_seq, :kem_alg, :x25519_pub, :mlkem768_ek) and namespaced keys, unblocking verify-directory-descriptor / directory-lookup"
    (let [owner (make-ed-id "prism-dir-owner")
          steward (make-ed-id "prism-dir-steward")
          kem-res (kp/generate-fresh-kem-keys-metadata {:kem-seq 1})
          _ (is (true? (:ok? kem-res)))
          canon-kem (:kem-keys kem-res)
          snake-kw-kem {:kem_seq (:kem/seq canon-kem)
                        :kem_alg (:kem/alg canon-kem)
                        :x25519_pub (:x25519-pub canon-kem)
                        :mlkem768_ek (:mlkem768-ek canon-kem)}
          ns-kw-kem {:kem/seq (:kem/seq canon-kem)
                     :kem/alg (:kem/alg canon-kem)
                     :kem/x25519-pub (:x25519-pub canon-kem)
                     :kem/mlkem768-ek (:mlkem768-ek canon-kem)}
          n1 (sb/normalize-kem-keys-input snake-kw-kem)
          n2 (sb/normalize-kem-keys-input ns-kw-kem)]
      (is (true? (:ok? n1)) (pr-str n1))
      (is (= canon-kem (:kem-keys n1)))
      (is (true? (:ok? n2)) (pr-str n2))
      (is (= canon-kem (:kem-keys n2)))
      ;; Full end-to-end verify-directory-descriptor with JSON-keywordized {:kem_keys {:kem_seq ...}}
      (let [pop (hub-identity/create-directory-pop
                 (:privkey-bytes owner)
                 {:domain "bitecho.org"
                  :nickname "prism"
                  :pubkey (:pubkey-hex owner)
                  :home-set ["ns1" "ns2"]
                  :epoch 296937
                  :kem-keys canon-kem})
            cs (hub-identity/countersign-directory-pop
                (:privkey-bytes steward)
                (:pubkey-hex steward)
                pop
                296937)
            wmap (:wire-map cs)
            ;; Simulate HTTP JSON parse with :keywordize-keys true -> nested :kem_keys {:kem_seq ...}
            json-keywordized (into {}
                                   (map (fn [[k v]]
                                          [(keyword k)
                                           (if (map? v)
                                             (into {} (map (fn [[k2 v2]] [(keyword k2) v2]) v))
                                             v)]))
                                   wmap)
            vres (hub-identity/verify-directory-descriptor
                  json-keywordized
                  (:pubkey-hex steward)
                  296940)]
        (is (true? (:ok? vres)) (pr-str vres))
        (is (= canon-kem (get-in vres [:descriptor :kem-keys]))))))
  (testing "Generative property: all key-style representations (canonical, hyphenated, snake_case keywords, snake_case strings, namespaced) normalize identically"
    (let [kem-base (:kem-keys (kp/generate-fresh-kem-keys-metadata {:kem-seq 1}))
          res (tc/quick-check
               40
               (prop/for-all [kseq (gen/choose 1 1000)
                              style (gen/elements [:canonical :hyphen :snake-kw :snake-str :namespaced])]
                             (let [expected (assoc kem-base :kem/seq kseq)
                                   raw (case style
                                         :canonical expected
                                         :hyphen {:kem-seq kseq
                                                  :kem-alg (:kem/alg kem-base)
                                                  :x25519-pub (:x25519-pub kem-base)
                                                  :mlkem768-ek (:mlkem768-ek kem-base)}
                                         :snake-kw {:kem_seq kseq
                                                    :kem_alg (:kem/alg kem-base)
                                                    :x25519_pub (:x25519-pub kem-base)
                                                    :mlkem768_ek (:mlkem768-ek kem-base)}
                                         :snake-str {"kem_seq" kseq
                                                     "kem_alg" (:kem/alg kem-base)
                                                     "x25519_pub" (:x25519-pub kem-base)
                                                     "mlkem768_ek" (:mlkem768-ek kem-base)}
                                         :namespaced {:kem/seq kseq
                                                      :kem/alg (:kem/alg kem-base)
                                                      :kem/x25519-pub (:x25519-pub kem-base)
                                                      :kem/mlkem768-ek (:mlkem768-ek kem-base)})
                                   out (sb/normalize-kem-keys-input raw)]
                               (and (true? (:ok? out))
                                    (= expected (:kem-keys out))))))]
      (is (:pass? res) (pr-str res)))))

(deftest browser-deterministic-kem-provisioning-and-unlock-hydration-test
  (testing "FOLLOWUP-BROWSER-KEM-PROVISIONING-AND-UNLOCK: deterministic derivation from unlocked IKeyProvider, idempotent unlock re-hydration, monotonic rotation, fail-closed on locked provider, keybox seal/unseal roundtrip, and zero secret persistence"
    (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "browser-kem-prov-seed-1"))
          provider (kp/make-memory-key-provider ed-seed :webauthn-prf-non-extractable)
          spki-pk (kp/pubkey-hex->spki-hex (kp/public-key provider))
          locked (kp/make-locked-key-provider spki-pk)
          ;; Locked provider fails closed with :diagnose
          locked-res (kp/derive-deterministic-kem-keys-from-provider {:key-provider locked})
          ;; Initial provision -> kem_seq=1
          prov1 (kp/derive-deterministic-kem-keys-from-provider {:key-provider provider :member-id spki-pk})
          ;; Idempotent re-provision / unlock hydration -> modified? false, bit-identical keys + hydrated :member-keys
          rehyd (kp/derive-deterministic-kem-keys-from-provider
                 {:key-provider provider
                  :member-id spki-pk
                  :existing-kem-keys (:kem-keys prov1)})
          ;; Non-monotonic rotation rejected fail-closed
          bad-rot (kp/derive-deterministic-kem-keys-from-provider
                   {:key-provider provider
                    :member-id spki-pk
                    :existing-kem-keys (:kem-keys prov1)
                    :rotate? true
                    :kem-seq 1})
          ;; Monotonic rotation -> kem_seq=2 with fresh distinct X25519 & ML-KEM-768 keys
          rot2 (kp/derive-deterministic-kem-keys-from-provider
                {:key-provider provider
                 :member-id spki-pk
                 :existing-kem-keys (:kem-keys prov1)
                 :rotate? true})]
      (is (false? (:ok? locked-res)))
      (is (= :hardware-unlock-required (:error locked-res)))
      (is (= :fx/diagnose (get-in locked-res [:diagnose :fx/type])))
      (is (true? (:ok? prov1)) (pr-str prov1))
      (is (true? (:modified? prov1)))
      (is (false? (:already-provisioned? prov1)))
      (is (= 1 (get-in prov1 [:kem-keys :kem/seq])))
      (is (= "hybrid-x25519-mlkem768-v1" (get-in prov1 [:kem-keys :kem/alg])))
      (is (= spki-pk (get-in prov1 [:member-keys :member-id])))
      (is (true? (:ok? rehyd)) (pr-str rehyd))
      (is (false? (:modified? rehyd)))
      (is (true? (:already-provisioned? rehyd)))
      (is (= (:kem-keys prov1) (:kem-keys rehyd)))
      (is (= (get-in prov1 [:kem-keys :x25519-pub]) (get-in rehyd [:kem-keys :x25519-pub])))
      (is (some? (get-in rehyd [:member-keys :x25519-priv])))
      (is (some? (get-in rehyd [:member-keys :mlkem768-dk])))
      (is (false? (:ok? bad-rot)))
      (is (= :invalid-kem-seq (:error bad-rot)))
      (is (true? (:ok? rot2)) (pr-str rot2))
      (is (true? (:modified? rot2)))
      (is (true? (:rotated? rot2)))
      (is (= 2 (get-in rot2 [:kem-keys :kem/seq])))
      (is (not= (get-in prov1 [:kem-keys :x25519-pub]) (get-in rot2 [:kem-keys :x25519-pub])))
      (is (not= (get-in prov1 [:kem-keys :mlkem768-ek]) (get-in rot2 [:kem-keys :mlkem768-ek])))
      ;; End-to-end keybox seal -> unseal using browser-derived :kem-keys + re-hydrated :member-keys
      (let [steward (make-mldsa65-id "browser-kem-steward")
            mk (crypto/sha256 (fressian/utf8->bytes "browser-emk-42"))
            sealed (sb/seal-epoch-keybox-bundle
                    {:subnet-id "chat/simon-nexus-axiom"
                     :key-epoch 42
                     :min-key-epoch 42
                     :reason :scheduled
                     :epoch-master-key mk
                     :stewards [steward]
                     :members [(assoc (:kem-keys prov1) :member-id spki-pk)]})
            unsealed (sb/open-epoch-keybox-bundle
                      (:bundle sealed)
                      (:member-keys rehyd)
                      {:subnet-id "chat/simon-nexus-axiom"
                       :trusted-stewards [(:principal-id steward)]
                       :threshold 1
                       :require-pqc? true})]
        (is (true? (:ok? sealed)))
        (is (true? (:ok? unsealed)) (pr-str unsealed))
        (is (= (fressian/bytes->hex mk) (fressian/bytes->hex (:epoch-master-key unsealed)))))
      ;; Sanitized browser persistence keeps public :kem-keys and strips private :kem-member-keys
      (let [node-st {:light-state {:pubkey spki-pk :kem-keys (:kem-keys prov1)}
                     :kem-member-keys (:member-keys prov1)}
            sanitized (browser/sanitize-state-for-persistence node-st)]
        (is (= (:kem-keys prov1) (get-in sanitized [:light-state :kem-keys])))
        (is (nil? (:kem-member-keys sanitized))))))
  (testing "Generative property: distinct kem-seqs from the same unlocked provider produce distinct valid hybrid KEM keypairs deterministically"
    (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "browser-kem-prop-seed"))
          provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
          res (tc/quick-check
               12
               (prop/for-all [s1 (gen/choose 1 50)
                              delta (gen/choose 1 20)]
                             (let [s2 (+ s1 delta)
                                   r1a (kp/derive-deterministic-kem-keys-from-provider {:key-provider provider :kem-seq s1})
                                   r1b (kp/derive-deterministic-kem-keys-from-provider {:key-provider provider :kem-seq s1})
                                   r2 (kp/derive-deterministic-kem-keys-from-provider {:key-provider provider :kem-seq s2})]
                               (and (true? (:ok? r1a))
                                    (true? (:ok? r1b))
                                    (true? (:ok? r2))
                                    (= (:kem-keys r1a) (:kem-keys r1b))
                                    (not= (get-in r1a [:kem-keys :x25519-pub])
                                          (get-in r2 [:kem-keys :x25519-pub]))
                                    (not= (get-in r1a [:kem-keys :mlkem768-ek])
                                          (get-in r2 [:kem-keys :mlkem768-ek]))))))]
      (is (:pass? res) (pr-str res))))
  #?(:clj
     (testing "browser_main.cljs wires provisionKemKeys, rotateKemKeys, CLI dispatch, and unlock hydration"
       (let [bsrc (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? bsrc "kp/derive-deterministic-kem-keys-from-provider"))
         (is (str/includes? bsrc "\"provisionKemKeys\""))
         (is (str/includes? bsrc "\"rotateKemKeys\""))
         (is (str/includes? bsrc "hydrate-browser-kem-member-keys!"))))))

(deftest keybox-trusted-stewards-bootstrap-fallback-test
  (testing "FIX-KEYBOX-TRUSTED-STEWARDS-BOOTSTRAP-FALLBACK: commit-keybox-bundle-fetch-outcome derives :trusted-stewards + :threshold from :bootstrap :principal-proof :multisig-descriptor when :verify-opts omits them, and fails closed on under-threshold bundles"
    (let [s1 (make-mldsa65-id "w4-steward-1")
          s2 (make-mldsa65-id "w4-steward-2")
          s3 (make-mldsa65-id "w4-steward-3")
          member-ed (make-ed-id "kb-fallback-member")
          kem-res (kp/generate-fresh-kem-keys-metadata {:kem-seq 1})
          mkeys (assoc (:member-keys kem-res) :member-id (:pubkey-hex member-ed))
          mk (crypto/sha256 (fressian/utf8->bytes "kb-fallback-emk-1"))
          sub "chat/simon-nexus-axiom"
          ;; 2-of-3 signed bundle (valid against W4_MS threshold=2)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub
                        :key-epoch 1
                        :min-key-epoch 1
                        :reason :scheduled
                        :epoch-master-key mk
                        :stewards [s1 s2]
                        :members [(assoc (:kem-keys kem-res) :member-id (:pubkey-hex member-ed))]}))
          ;; 1-of-3 signed bundle (under-threshold for W4_MS threshold=2 -> MUST fail closed!)
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub
                        :key-epoch 1
                        :min-key-epoch 1
                        :reason :scheduled
                        :epoch-master-key mk
                        :stewards [s1]
                        :members [(assoc (:kem-keys kem-res) :member-id (:pubkey-hex member-ed))]}))
          st-w4 (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex member-ed)}
                                               {:subnet-id sub :epoch 297700})
                    (assoc :bootstrap {:principal-proof
                                       {:signer-alg :multisig-mldsa65
                                        :multisig-descriptor
                                        {:version 1
                                         :threshold 2
                                         :members [(:principal-id s1)
                                                   (:principal-id s2)
                                                   (:principal-id s3)]}}}
                           :kem-member-keys mkeys))
          eff {:effect :http/fetch-keybox-bundle :subnet-id sub :key-epoch 1}
          resolved (hub-msg/resolve-keybox-trusted-stewards st-w4 sub)
          res-2of3 (hub-dispatch/commit-keybox-bundle-fetch-outcome
                    st-w4 eff {:ok? true :bundle b2 :now-ms 50000})
          res-1of3 (hub-dispatch/commit-keybox-bundle-fetch-outcome
                    st-w4 eff {:ok? true :bundle b1 :now-ms 50000})
          ;; Empty bootstrap still fails closed with :missing-steward-quorum
          st-empty (dissoc st-w4 :bootstrap)
          res-empty (hub-dispatch/commit-keybox-bundle-fetch-outcome
                     st-empty eff {:ok? true :bundle b2 :now-ms 50000})
          ;; Lumen L1: explicit caller :trusted-stewards without :threshold must NOT inherit derived threshold=2
          res-explicit-1 (hub-dispatch/commit-keybox-bundle-fetch-outcome
                          st-w4 eff {:ok? true :bundle b1 :now-ms 50000
                                     :verify-opts {:trusted-stewards [(:principal-id s1)]}})
          ;; FIX-KEYBOX-MEMBER-ID-FALLBACK: raw keystore :member-keys without :member-id falls back to (:pubkey state)
          res-no-mid (hub-dispatch/commit-keybox-bundle-fetch-outcome
                      (dissoc st-w4 :kem-member-keys)
                      eff
                      {:ok? true :bundle b2 :member-keys (:member-keys kem-res) :now-ms 50000})]
      (is (= 2 (:threshold resolved)))
      (is (= #{(:principal-id s1) (:principal-id s2) (:principal-id s3)}
             (set (:trusted-stewards resolved))))
      (is (true? (:ok? res-2of3)) (pr-str res-2of3))
      (is (false? (:ok? res-1of3)))
      (is (false? (:ok? res-empty)))
      (is (true? (:ok? res-explicit-1)) (pr-str res-explicit-1))
      (is (true? (:ok? res-no-mid)) (pr-str res-no-mid))
      #?(:clj
         (let [bsrc (slurp "src/bitecho/browser_main.cljs")]
           (is (str/includes? bsrc ":stewards [\"echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj\""))
           (is (str/includes? bsrc ":steward-threshold 2"))))))
  (testing "Generative property: resolve-keybox-trusted-stewards honors strict precedence (:bootstrap :stewards > :multisig-descriptor > :subnet-policies)"
    (let [res (tc/quick-check
               40
               (prop/for-all [thresh (gen/choose 1 3)
                              has-explicit? gen/boolean]
                             (let [ms-members ["echp1aaa" "echp1bbb" "echp1ccc"]
                                   ex-stewards ["echp1explicit"]
                                   st {:bootstrap (cond-> {:principal-proof {:multisig-descriptor {:members ms-members :threshold thresh}}}
                                                    has-explicit? (assoc :stewards ex-stewards))}
                                   out (hub-msg/resolve-keybox-trusted-stewards st "chat/simon-nexus-axiom")]
                               (if has-explicit?
                                 (= ex-stewards (vec (:trusted-stewards out)))
                                 (and (= ms-members (vec (:trusted-stewards out)))
                                      (= thresh (:threshold out)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest browser-keybox-fetch-base-url-and-lazy-hydrate-test
  #?(:clj
     (testing "FIX-BROWSER-KEYBOX-FETCH-BASE-URL-AND-LAZY-HYDRATE: browser_main.cljs + shell/browser.cljc declare browser-artifact-base-url, use base URL fallback, lazily hydrate KEM keys, emit counted :keybox-fetch-skipped-no-member-keys, and pass {:subnet-id sub} so steward threshold derives cleanly"
       (let [bsrc (slurp "src/bitecho/browser_main.cljs")
             bshell (slurp "src/bitecho/shell/browser.cljc")]
         (is (str/includes? bsrc "(declare get-status fetch-relay-chain-state! start-browser-auto-sync! start-browser-tab-lock! release-browser-tab-lock! hydrate-browser-kem-member-keys! provision-kem-keys! rotate-kem-keys! browser-artifact-base-url)"))
         (is (or (str/includes? bsrc "(browser-artifact-base-url raw-rurl)")
                 (and (str/includes? bsrc "browser/resolve-keybox-artifact-base-url")
                      (str/includes? bshell "(artifact-base-fn raw-rurl)"))))
         (is (str/includes? bsrc "(hydrate-browser-kem-member-keys! node-atom)"))
         (is (str/includes? bsrc ":keybox-fetch-skipped-no-member-keys"))
         (is (str/includes? bsrc ":verify-opts {:subnet-id sub}"))
         (is (str/includes? bsrc "(hub-dispatch/handle-wire-payload st env privkey"))
         (is (str/includes? bsrc ":now-ms (.now js/Date)"))
         (is (str/includes? bsrc ":chat-history")))))
  #?(:cljs
     (testing "browser-artifact-base-url handles nil/blank/relay URLs cleanly"
       (is (= "https://bitecho.org" (browser-main/browser-artifact-base-url nil)))
       (is (= "https://bitecho.org" (browser-main/browser-artifact-base-url "")))
       (is (= "https://bitecho.org" (browser-main/browser-artifact-base-url "   ")))
       (is (= "https://ns1.bitecho.org" (browser-main/browser-artifact-base-url "https://ns1.bitecho.org/relay/v1/")))))
  #?(:cljs
     (testing "CLJS runtime: execute-browser-wire-keybox-effects! falls back to https://bitecho.org when :relay-url is nil, lazily hydrates :kem-member-keys, fetches 2-of-3 W4_MS bundle, decrypts pending encrypted broadcast, and diagnoses missing keys fail-visibly"
       (async done
              (let [s1 (make-mldsa65-id "br-kb-steward-1")
                    s2 (make-mldsa65-id "br-kb-steward-2")
                    s3 (make-mldsa65-id "br-kb-steward-3")
                    auth-id (make-ed-id "br-kb-ptr-auth")
                    sender-ed (make-ed-id "br-kb-sender")
                    sender-dsa (make-mldsa65-id "br-kb-sender-dsa")
                    mem-seed (crypto/sha256 (fressian/utf8->bytes "br-kb-member-seed"))
                    provider (kp/make-memory-key-provider mem-seed :encrypted-keystore-0600)
                    pub-spki (kp/pubkey-hex->spki-hex (kp/public-key provider))
                    prov1 (kp/derive-deterministic-kem-keys-from-provider {:key-provider provider :member-id pub-spki :kem-seq 1})
                    mk (crypto/sha256 (fressian/utf8->bytes "br-kb-emk-1"))
                    sub "chat/simon-nexus-axiom"
                    bundle-path (sb/keybox-bundle-path sub 1)
                    bundle (:bundle (sb/seal-epoch-keybox-bundle
                                     {:subnet-id sub
                                      :key-epoch 1
                                      :min-key-epoch 1
                                      :reason :scheduled
                                      :epoch-master-key mk
                                      :stewards [s1 s2]
                                      :members [(assoc (:kem-keys prov1) :member-id pub-spki)]}))
                    bundle-edn-map (update bundle :steward-signatures
                                           (fn [sigs]
                                             (into {}
                                                   (map (fn [[k v]]
                                                          [k (cond-> v
                                                               (and (map? v) (some? (:signer-pk v)) (not (string? (:signer-pk v))))
                                                               (update :signer-pk basalt/bytes->hex)
                                                               (and (map? v) (some? (:sig v)) (not (string? (:sig v))))
                                                               (update :sig basalt/bytes->hex))]))
                                                   sigs)))
                    bundle-str (pr-str bundle-edn-map)
                    bundle-blob (data/make-blob bundle-str "application/edn")
                    ptr (data/sign-pointer (:privkey-bytes auth-id)
                                           {:pointer/subnet sub
                                            :pointer/path bundle-path
                                            :pointer/target (:blob/cid bundle-blob)
                                            :pointer/seq 1
                                            :pointer/authority (:pubkey-hex auth-id)
                                            :pointer/timestamp 1796875000000
                                            :pointer/proof {:proof/type :self}})
                    sealed-bcast (:envelope (sb/seal-subnet-broadcast
                                             {:subnet-id sub
                                              :key-epoch 1
                                              :suite-id sb/mti-cipher-suite
                                              :sender (:pubkey-hex sender-ed)
                                              :privkey (:privkey-bytes sender-ed)
                                              :sig-alg :hybrid-ed25519-mldsa65
                                              :mldsa65-pk (:signer-pk sender-dsa)
                                              :mldsa65-sk (:signer-sk sender-dsa)
                                              :require-pqc? true
                                              :seq 42
                                              :text "STEP3-BROWSER-DECRYPT-OK"
                                              :epoch 298280
                                              :burn-amount 0
                                              :epoch-master-key mk}))
                    st0 (-> (hub-pers/init-light-state {:pubkey pub-spki}
                                                       {:subnet-id sub
                                                        :epoch 298280
                                                        :require-pqc? true})
                            (assoc :kem-keys (:kem-keys prov1)
                                   :trusted-dac-anchors nil
                                   :bootstrap (assoc browser-main/default-bootstrap-descriptor
                                                     :stewards [(:principal-id s1)
                                                                (:principal-id s2)
                                                                (:principal-id s3)]
                                                     :steward-threshold 2)))
                    na (atom {:peer-id "browser-kb-test"
                              :relay-url nil
                              :key-provider provider
                              :keypair (let [ek (crypto/pure-ed25519-keypair mem-seed)]
                                         {:public-key (:public ek)
                                          :private-key (:secret ek)})
                              :kem-member-keys nil
                              :active-channels {}
                              :mesh-conns {:peers {}}
                              :light-state st0})
                    na-no-keys (atom {:peer-id "browser-kb-no-keys"
                                      :relay-url nil
                                      :light-state (dissoc st0 :kem-keys)})
                    events-atom (atom [])
                    unsub (browser-main/on-event #(swap! events-atom conj (js->clj % :keywordize-keys true)))
                    orig-fetch (gobj/get js/globalThis "fetch")
                    fetch-log (atom [])
                    restore! (fn []
                               (unsub)
                               (if (some? orig-fetch)
                                 (gobj/set js/globalThis "fetch" orig-fetch)
                                 (js-delete js/globalThis "fetch")))]
                (gobj/set js/globalThis "fetch"
                          (fn [url init]
                            (let [u (str url)
                                  hdrs (when init (gobj/get init "headers"))]
                              (swap! fetch-log conj {:url u :has-read-sig? (boolean (and hdrs (gobj/get hdrs "X-Bitecho-Read-Sig")))})
                              (cond
                                (str/includes? u "/artifact/v1/pointer")
                                (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve (pr-str {:pointer ptr})))})

                                (str/includes? u (str "/artifact/v1/blob/" (:blob/cid bundle-blob)))
                                (let [bs (:blob/bytes bundle-blob)
                                      ab (.slice (.-buffer bs) (.-byteOffset bs) (+ (.-byteOffset bs) (.-byteLength bs)))]
                                  (js/Promise.resolve #js {:ok true :status 200 :arrayBuffer (fn [] (js/Promise.resolve ab))}))

                                :else
                                (js/Promise.resolve #js {:ok false :status 404 :text (fn [] (js/Promise.resolve "not-found"))})))))
                ;; 1. Missing unlocked KEM keys emits counted Rule 5 :diagnose without firing fetch
                (browser-main/execute-browser-wire-keybox-effects!
                 na-no-keys
                 [{:fx/type :fx/send :op :http/fetch-keybox-bundle :subnet-id sub :key-epoch 1 :path bundle-path}])
                (is (= 0 (count @fetch-log)))
                (is (= 1 (get-in @na-no-keys [:light-state :diagnostics :keybox-fetch-skipped-no-member-keys])))
                (is (some #(= "keybox-fetch-skipped-no-member-keys" (:reason %)) @events-atom))
                ;; 2. Full inbound hybrid PQC encrypted broadcast triggers fetch with nil :relay-url + lazy KEM hydration + decrypts
                (browser-main/handle-inbound-wire-envelope! na sealed-bcast)
                (js/setTimeout
                 (fn []
                   (try
                     (is (some #(and (str/starts-with? (:url %) "https://bitecho.org/artifact/v1/pointer")
                                     (:has-read-sig? %))
                               @fetch-log)
                         (pr-str @fetch-log))
                     (is (some #(and (str/starts-with? (:url %) (str "https://bitecho.org/artifact/v1/blob/" (:blob/cid bundle-blob)))
                                     (:has-read-sig? %))
                               @fetch-log)
                         (pr-str @fetch-log))
                     (is (map? (:kem-member-keys @na)))
                     (is (some? (get-in @na [:light-state :keybox-keyring :subnets sub :keys 1 :epoch-master-key])))
                     (is (some #(= "STEP3-BROWSER-DECRYPT-OK" (:text %))
                               (get-in @na [:light-state :broadcast-inbox]))
                         (pr-str (get-in @na [:light-state :broadcast-inbox])))
                     (is (some #(and (= "broadcast-received" (:type %))
                                     (= "STEP3-BROWSER-DECRYPT-OK" (:text %))
                                     (true? (:encrypted %)))
                               @events-atom)
                         (pr-str @events-atom))
                     (is (some #(and (= "STEP3-BROWSER-DECRYPT-OK" (:text %))
                                     (= :incoming (:direction %))
                                     (true? (:encrypted %)))
                               (:chat-history @na))
                         (pr-str (:chat-history @na)))
                     (let [fetch-ts (get-in @na [:light-state :keybox-keyring :fetch-attempts [sub 1]])]
                       (is (and (seq fetch-ts) (every? #(and (number? %) (pos? %)) fetch-ts))
                           (pr-str fetch-ts)))
                     (finally
                       (restore!)
                       (done))))
                 120))))))

(deftest outbound-encrypted-broadcast-auto-seal-test
  (testing "prepare-broadcast auto-seals with Hybrid Ed25519+ML-DSA-65 when active epoch key is cached, pre-records self-echo dedup, fails closed when :require-pqc? lacks PQC keys, and roundtrips end-to-end"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          peer-kp (crypto/generate-keypair)
          peer-pub (basalt/bytes->hex (:public-key peer-kp))
          peer-priv (:private-key peer-kp)
          dsa-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "outbound-e2ee-dsa-seed-1")))
          dsa-pk-hex (str/lower-case (basalt/bytes->hex (:public-key dsa-kp)))
          dsa-sk (:private-key dsa-kp)
          ep-key (crypto/sha256 (fressian/utf8->bytes "outbound-e2ee-epoch2-master-key"))
          sub "chat/simon-nexus-axiom"
          kr (-> (sb/init-keybox-keyring-state)
                 (assoc-in [:subnets sub] {:min-key-epoch 1
                                           :current-key-epoch 2
                                           :last-bundle-cid "63865c6302b59dc865cb14dbe62abe25c83a5459aa8c5d918ceeda02361dd543"
                                           :keys {2 {:epoch-master-key ep-key :key-epoch 2}}}))
          st-sender (-> (hub-pers/init-light-state {:pubkey sender-pub} {:subnet-id sub :epoch 299200 :require-pqc? true})
                        (assoc :keybox-keyring kr))
          st-peer (-> (hub-pers/init-light-state {:pubkey peer-pub} {:subnet-id sub :epoch 299200 :require-pqc? true})
                      (assoc :keybox-keyring kr))
          pqc-opts {:mldsa65-pk-hex dsa-pk-hex :mldsa65-privkey-bytes dsa-sk}
          prep (hub-msg/prepare-broadcast st-sender
                                          {"subnet_id" sub "text" "HELLO-PHASE2A-E2EE" "now_ms" 1797567000000}
                                          sender-priv
                                          pqc-opts)
          wire-env (first (:net-envelopes prep))
          wire-v2 (env2-h/upgrade-env wire-env sender-priv)
          inner-payload (when wire-env (hub-wire/unwrap-wire-message wire-env))
          ;; Peer decrypts with --require-pqc
          peer-rx (hub-dispatch/handle-wire-payload st-peer wire-v2 peer-priv {:require-pqc? true :now-ms 1797567000100})
          ;; Self-echo to sender is deduplicated (zero duplicate broadcast-received)
          self-rx (hub-dispatch/handle-wire-payload (:state prep) wire-v2 sender-priv {:require-pqc? true :now-ms 1797567000200})
          ;; Commit delivery propagates encrypted + key_epoch + suite_id + msg_id
          committed (hub-dispatch/commit-delivery-outcome (:state prep)
                                                          (:fanout-intent prep)
                                                          {:mesh-submitted? true :mesh-peers-targeted 1 :now-ms 1797567000300})
          ;; Fail-closed when :require-pqc? true and ML-DSA-65 keys are absent (NO cleartext downgrade!)
          fail-pqc (hub-msg/prepare-broadcast st-sender
                                              {"subnet_id" sub "text" "MUST-NOT-DOWNGRADE" "now_ms" 1797567000400}
                                              sender-priv
                                              nil)
          ;; Axiom M1 / Lumen M1: keyring-tracked subnet with missing or malformed key MUST fail closed (NO cleartext downgrade!)
          st-missing-key (assoc-in st-sender [:keybox-keyring :subnets sub :keys] {})
          fail-missing (hub-msg/prepare-broadcast st-missing-key
                                                  {"subnet_id" sub "text" "MUST-FAIL-CLOSED-NO-KEY" "now_ms" 1797567000450}
                                                  sender-priv
                                                  pqc-opts)
          st-malformed-key (assoc-in st-sender [:keybox-keyring :subnets sub :keys 2 :epoch-master-key] (fressian/utf8->bytes "too-short"))
          fail-malformed (hub-msg/prepare-broadcast st-malformed-key
                                                    {"subnet_id" sub "text" "MUST-FAIL-CLOSED-BAD-KEY" "now_ms" 1797567000460}
                                                    sender-priv
                                                    pqc-opts)
          ;; Explicit :cleartext? true escape hatch or subnet without keybox still emits :p2p-broadcast
          prep-clear (hub-msg/prepare-broadcast st-sender
                                                {"subnet_id" "bitecho.org/welcome-01" "text" "PUBLIC-GREETING" "now_ms" 1797567000500}
                                                sender-priv
                                                pqc-opts)
          clear-payload (when-let [e (first (:net-envelopes prep-clear))]
                          (hub-wire/unwrap-wire-message e))]
      (is (true? (:ok? prep)) (pr-str prep))
      (is (= :p2p-encrypted-broadcast (:bitecho/type inner-payload)))
      (is (= 2 (:key-epoch inner-payload)))
      (is (= :hybrid-ed25519-mldsa65 (:sig-alg inner-payload)))
      (is (= sub (or (:subnet-id wire-env) (get-in wire-env [:event :subnet-id]))))
      (is (true? (:p2p-broadcast? wire-env)))
      (is (true? (get-in prep [:response "encrypted"])))
      (is (= 2 (get-in prep [:response "key_epoch"])))
      (is (true? (get-in committed [:response "encrypted"])))
      (is (= 2 (get-in committed [:response "key_epoch"])))
      (is (= (get-in prep [:response "msg_id"]) (get-in committed [:response "msg_id"])))
      (is (some #(and (= "broadcast-received" (get % "event"))
                      (= "HELLO-PHASE2A-E2EE" (get % "text"))
                      (true? (get % "encrypted"))
                      (= 2 (get % "key_epoch")))
                (:stdout-events peer-rx))
          (pr-str (:stdout-events peer-rx)))
      (is (empty? (filter #(= "broadcast-received" (get % "event")) (:stdout-events self-rx)))
          "Self-echo must be deduplicated via :encrypted-broadcast-dedup")
      (is (false? (:ok? fail-pqc)) "Must fail closed rather than downgrade to cleartext under :require-pqc?")
      (is (empty? (:net-envelopes fail-pqc)))
      (is (some #(= :fx/diagnose (:fx/type %)) (:effects fail-pqc)))
      (is (false? (:ok? fail-missing)) "Keyring-tracked subnet with missing key must fail closed")
      (is (= "encrypted-broadcast-missing-key" (get-in fail-missing [:response "error"])))
      (is (empty? (:net-envelopes fail-missing)))
      (is (some #(= :encrypted-broadcast-missing-key (:reason %)) (:effects fail-missing)))
      (is (false? (:ok? fail-malformed)) "Keyring-tracked subnet with malformed key must fail closed")
      (is (= "encrypted-broadcast-missing-key" (get-in fail-malformed [:response "error"])))
      (is (empty? (:net-envelopes fail-malformed)))
      (is (true? (:ok? prep-clear)))
      (is (= :p2p-broadcast (:bitecho/type clear-payload)))
      #?(:clj
         (let [bsrc (slurp "src/bitecho/browser_main.cljs")]
           (is (str/includes? bsrc "hydrate-browser-live-mldsa65!"))
           (is (str/includes? bsrc "\"encrypted\""))
           (is (str/includes? bsrc "\"keyEpoch\""))
           (is (some? (re-find #"privkey\s+pqc-opts\)" bsrc)))))))
  (testing "Generative property (25 trials): active epoch keybox always produces encrypted gossip envelope that peer decrypts to exact plaintext"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          peer-kp (crypto/generate-keypair)
          peer-pub (basalt/bytes->hex (:public-key peer-kp))
          peer-priv (:private-key peer-kp)
          dsa-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "outbound-e2ee-prop-dsa")))
          pqc-opts {:mldsa65-pk-hex (str/lower-case (basalt/bytes->hex (:public-key dsa-kp)))
                    :mldsa65-privkey-bytes (:private-key dsa-kp)}
          sub "chat/simon-nexus-axiom"
          res (tc/quick-check
               25
               (prop/for-all [ep-k (gen/choose 1 10)
                              txt (gen/such-that #(not (str/blank? %)) gen/string-ascii 20)]
                             (let [ep-key (crypto/sha256 (fressian/utf8->bytes (str "prop-key-" ep-k)))
                                   kr (-> (sb/init-keybox-keyring-state)
                                          (assoc-in [:subnets sub] {:min-key-epoch 1
                                                                    :current-key-epoch ep-k
                                                                    :keys {ep-k {:epoch-master-key ep-key :key-epoch ep-k}}}))
                                   st-s (assoc (hub-pers/init-light-state {:pubkey sender-pub} {:subnet-id sub :epoch 299200 :require-pqc? true})
                                               :keybox-keyring kr)
                                   st-p (assoc (hub-pers/init-light-state {:pubkey peer-pub} {:subnet-id sub :epoch 299200 :require-pqc? true})
                                               :keybox-keyring kr)
                                   prep (hub-msg/prepare-broadcast st-s {"subnet_id" sub "text" txt "now_ms" 1797567000000} sender-priv pqc-opts)
                                   env (first (:net-envelopes prep))
                                   inner (when env (hub-wire/unwrap-wire-message env))
                                   rx (when env (hub-dispatch/handle-wire-payload st-p (env2-h/upgrade-env env sender-priv) peer-priv {:require-pqc? true :now-ms 1797567000100}))]
                               (and (:ok? prep)
                                    (= :p2p-encrypted-broadcast (:bitecho/type inner))
                                    (= ep-k (:key-epoch inner))
                                    (boolean (some #(and (= "broadcast-received" (get % "event"))
                                                         (= txt (get % "text"))
                                                         (true? (get % "encrypted"))
                                                         (= ep-k (get % "key_epoch")))
                                                   (:stdout-events rx)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest pre-flip3-keybox-boot-hydration-and-cleartext-guard-test
  (testing "FIX-PRE-FLIP3-KEYBOX-BOOT-HYDRATION-AND-CLEARTEXT-GUARD: fail-closed :cleartext? escape hatch & unhydrated keyring guard when :reject-cleartext? true"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          sub "chat/simon-nexus-axiom"
          ep-key (crypto/sha256 (fressian/utf8->bytes "pre-flip3-emk-2"))
          kr (-> (sb/init-keybox-keyring-state)
                 (assoc-in [:subnets sub] {:min-key-epoch 1
                                           :current-key-epoch 2
                                           :keys {2 {:epoch-master-key ep-key :key-epoch 2}}}))
          st-enforced (-> (hub-pers/init-light-state {:pubkey sender-pub} {:subnet-id sub :epoch 299700})
                          (assoc :keybox-keyring kr
                                 :subnet-policies {sub {:confidentiality/mode :encrypted-members
                                                        :confidentiality/reject-cleartext? true
                                                        :confidentiality/min-key-epoch 2}}))
          ;; 1. Explicit :cleartext? true MUST fail closed when :reject-cleartext? true
          res-cmd-clear (hub-msg/prepare-broadcast st-enforced {"subnet_id" sub "text" "leak?" "cleartext" true} sender-priv)
          res-opt-clear (hub-msg/prepare-broadcast st-enforced {"subnet_id" sub "text" "leak?"} sender-priv {:cleartext? true})
          ;; 2. Unhydrated keyring on :reject-cleartext? true MUST fail closed (never downgrade to cleartext)
          st-unhydrated (dissoc st-enforced :keybox-keyring)
          res-unhydrated (hub-msg/prepare-broadcast st-unhydrated {"subnet_id" sub "text" "before-hydrate"} sender-priv)
          ;; 3. Rollout Phase 2a (:reject-cleartext? false) still permits explicit :cleartext? true
          st-phase2a (assoc-in st-enforced [:subnet-policies sub :confidentiality/reject-cleartext?] false)
          res-phase2a (hub-msg/prepare-broadcast st-phase2a {"subnet_id" sub "text" "opt-clear" "cleartext" true} sender-priv)]
      (is (true? (hub-msg/subnet-reject-cleartext? st-enforced sub)))
      (is (false? (hub-msg/subnet-reject-cleartext? st-phase2a sub)))
      (is (false? (:ok? res-cmd-clear)))
      (is (= "cleartext-rejected-on-encrypted-subnet" (get-in res-cmd-clear [:response "error"])))
      (is (empty? (:net-envelopes res-cmd-clear)))
      (is (= 1 (get-in res-cmd-clear [:state :diagnostics :cleartext-rejected-on-encrypted-subnet])))
      (is (some #(= :cleartext-rejected-on-encrypted-subnet (:reason %)) (:effects res-cmd-clear)))
      (is (false? (:ok? res-opt-clear)))
      (is (= "cleartext-rejected-on-encrypted-subnet" (get-in res-opt-clear [:response "error"])))
      (is (false? (:ok? res-unhydrated)))
      (is (= "encrypted-broadcast-missing-key" (get-in res-unhydrated [:response "error"])))
      (is (empty? (:net-envelopes res-unhydrated)))
      (is (= 1 (get-in res-unhydrated [:state :diagnostics :encrypted-broadcast-missing-key])))
      (is (true? (:ok? res-phase2a)))))

  (testing "commit-keybox-bundle-fetch-outcome records public :keybox-known-epochs; sanitize-core-state-for-persistence strips secret key bytes while preserving public epoch numbers"
    (let [s1 (make-mldsa65-id "boot-hyd-steward-1")
          s2 (make-mldsa65-id "boot-hyd-steward-2")
          member-ed (make-ed-id "boot-hyd-member")
          kem-res (kp/generate-fresh-kem-keys-metadata {:kem-seq 1})
          mkeys (assoc (:member-keys kem-res) :member-id (:pubkey-hex member-ed))
          mk (crypto/sha256 (fressian/utf8->bytes "boot-hyd-emk-2"))
          sub "chat/simon-nexus-axiom"
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub
                        :key-epoch 2
                        :min-key-epoch 1
                        :reason :scheduled
                        :epoch-master-key mk
                        :stewards [s1 s2]
                        :members [(assoc (:kem-keys kem-res) :member-id (:pubkey-hex member-ed))]}))
          st0 (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex member-ed)} {:subnet-id sub :epoch 299700})
                  (assoc :bootstrap {:stewards [(:principal-id s1) (:principal-id s2)] :steward-threshold 2}
                         :kem-member-keys mkeys))
          eff {:effect :http/fetch-keybox-bundle :subnet-id sub :key-epoch 2}
          committed (hub-dispatch/commit-keybox-bundle-fetch-outcome st0 eff {:ok? true :bundle b2 :now-ms 60000})
          st-comm (:state committed)
          ;; Inject a bogus secret field inside :keybox-known-epochs to verify sanitizer strips it
          st-dirty (assoc-in st-comm [:keybox-known-epochs sub :epoch-master-key] mk)
          [sanitized _] (hub-pers/sanitize-core-state-for-persistence st-dirty)]
      (is (true? (:ok? committed)) (pr-str committed))
      (is (= {:key-epoch 2 :min-key-epoch 1} (get-in st-comm [:keybox-known-epochs sub])))
      (is (nil? (:keybox-keyring sanitized)))
      (is (nil? (:epoch-master-key sanitized)))
      (is (= {:key-epoch 2 :min-key-epoch 1} (get-in sanitized [:keybox-known-epochs sub])))
      (is (nil? (get-in sanitized [:keybox-known-epochs sub :epoch-master-key])))))

  (testing "Pure plan-keybox-boot-hydration schedules bounded fetches for known-epoch & :encrypted-members subnets, skips public & already-ready subnets, and enforces rate limits"
    (let [ep-key (crypto/sha256 (fressian/utf8->bytes "boot-ready-emk"))
          st (-> (hub-pers/init-light-state {:pubkey (str "302a300506032b6570032100" (apply str (repeat 64 "a")))}
                                            {:subnet-id "devnet.bitecho.org" :epoch 299700})
                 (assoc :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/welcome-01" "chat/simon-nexus-axiom" "chat/policy-only" "chat/already-ready"}
                        :keybox-known-epochs {"chat/simon-nexus-axiom" {:key-epoch 2 :min-key-epoch 1}
                                              "chat/already-ready" {:key-epoch 1 :min-key-epoch 1}}
                        :subnet-policies {"chat/policy-only" {:confidentiality/mode :encrypted-members
                                                              :confidentiality/min-key-epoch 3}}
                        :keybox-keyring (-> (sb/init-keybox-keyring-state)
                                            (assoc-in [:subnets "chat/already-ready"]
                                                      {:min-key-epoch 1 :current-key-epoch 1
                                                       :keys {1 {:epoch-master-key ep-key :key-epoch 1}}}))))
          plan1 (hub-msg/plan-keybox-boot-hydration st {:now-ms 100000})
          effs1 (:effects plan1)
          by-sub (into {} (map (juxt :subnet-id identity) effs1))
          ;; Calling again immediately within 60s window hits rate-limit cleanly
          plan2 (hub-msg/plan-keybox-boot-hydration (:state plan1) {:now-ms 100500})
          plan3 (hub-msg/plan-keybox-boot-hydration (:state plan2) {:now-ms 101000})
          plan4 (hub-msg/plan-keybox-boot-hydration (:state plan3) {:now-ms 101500})]
      (is (= #{"chat/simon-nexus-axiom" "chat/policy-only"} (set (keys by-sub))))
      (is (= 2 (get-in by-sub ["chat/simon-nexus-axiom" :key-epoch])))
      (is (= (sb/keybox-bundle-path "chat/simon-nexus-axiom" 2) (get-in by-sub ["chat/simon-nexus-axiom" :path])))
      (is (= 3 (get-in by-sub ["chat/policy-only" :key-epoch])))
      (is (every? #(= :http/fetch-keybox-bundle (:op %)) effs1))
      (is (empty? (:effects plan4)))
      (is (pos? (long (or (get-in plan4 [:state :diagnostics :keybox-fetch-rate-limited]) 0))))))

  (testing "Generative property (30 trials): plan-keybox-boot-hydration never emits fetch effects for public-cleartext or already-ready subnets and always targets max(known-epoch, min-key-epoch, 1)"
    (let [res (tc/quick-check
               30
               (prop/for-all [known-ep (gen/choose 1 12)
                              min-ep (gen/choose 1 12)
                              already-ready? gen/boolean]
                             (let [sub "chat/prop-boot"
                                   ep-key (crypto/sha256 (fressian/utf8->bytes (str "boot-prop-" known-ep)))
                                   st (cond-> (assoc (hub-pers/init-light-state {:pubkey (str "302a300506032b6570032100" (apply str (repeat 64 "b")))}
                                                                                {:subnet-id "devnet.bitecho.org" :epoch 299700})
                                                     :subscribed-subnets #{"devnet.bitecho.org" sub}
                                                     :keybox-known-epochs {sub {:key-epoch known-ep :min-key-epoch 1}}
                                                     :subnet-policies {sub {:confidentiality/mode :encrypted-members
                                                                            :confidentiality/min-key-epoch min-ep}})
                                        already-ready?
                                        (assoc-in [:keybox-keyring :subnets sub]
                                                  {:min-key-epoch min-ep :current-key-epoch (max known-ep min-ep)
                                                   :keys {(max known-ep min-ep) {:epoch-master-key ep-key :key-epoch (max known-ep min-ep)}}}))
                                   plan (hub-msg/plan-keybox-boot-hydration st {:now-ms 200000})
                                   effs (:effects plan)]
                               (if already-ready?
                                 (empty? effs)
                                 (and (= 1 (count effs))
                                      (= sub (:subnet-id (first effs)))
                                      (= (max known-ep min-ep) (:key-epoch (first effs))))))))]
      (is (:pass? res) (pr-str res))))

  #?(:clj
     (testing "JVM, Node.js, and Browser shells all invoke plan-keybox-boot-hydration on startup/connect"
       (is (str/includes? (slurp "src/bitecho/shell/light_node.clj") "hub-msg/plan-keybox-boot-hydration"))
       (is (str/includes? (slurp "src/bitecho/node_main.cljs") "hub-msg/plan-keybox-boot-hydration"))
       (is (str/includes? (slurp "src/bitecho/browser_main.cljs") "hub-msg/plan-keybox-boot-hydration")))))

(deftest pre-flip3-2l-and-web-ui-e2ee-metadata-test
  (testing "Prism L2 / Axiom L1: subnet-reject-cleartext? and plan-keybox-boot-hydration fall back to [:governance :subnet-policies sub-id]"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          sub "chat/simon-nexus-axiom"
          st-gov (-> (hub-pers/init-light-state {:pubkey sender-pub} {:subnet-id sub :epoch 299800})
                     (assoc-in [:governance :subnet-policies sub]
                               {:confidentiality/mode :encrypted-members
                                :confidentiality/reject-cleartext? true
                                :confidentiality/min-key-epoch 2}))
          res-clear (hub-msg/prepare-broadcast st-gov {"subnet_id" sub "text" "blocked" "cleartext" true} sender-priv)
          plan (hub-msg/plan-keybox-boot-hydration st-gov {:now-ms 300000})]
      (is (true? (hub-msg/subnet-encrypted-members? st-gov sub)))
      (is (true? (hub-msg/subnet-reject-cleartext? st-gov sub)))
      (is (false? (:ok? res-clear)))
      (is (= "cleartext-rejected-on-encrypted-subnet" (get-in res-clear [:response "error"])))
      (is (= 1 (count (:effects plan))))
      (is (= sub (:subnet-id (first (:effects plan)))))
      (is (= 2 (:key-epoch (first (:effects plan)))))))

  #?(:clj
     (testing "Prism L1: browser/sanitize-state-for-persistence preserves :keybox-known-epochs and chat/* subnet keys while stripping secret keyring bytes"
       (let [mk (crypto/sha256 (fressian/utf8->bytes "br-idb-emk-2"))
             raw-st {:light-state {:pubkey (str "302a300506032b6570032100" (apply str (repeat 64 "c")))
                                   :keybox-known-epochs {"chat/simon-nexus-axiom" {:key-epoch 2 :min-key-epoch 1}}
                                   :keybox-keyring {:subnets {"chat/simon-nexus-axiom" {:current-key-epoch 2 :keys {2 mk}}}}
                                   :epoch-master-key mk}}
             san ((requiring-resolve 'bitecho.shell.browser/sanitize-state-for-persistence) raw-st)]
         (is (= {:key-epoch 2 :min-key-epoch 1}
                (get-in san [:light-state :keybox-known-epochs "chat/simon-nexus-axiom"])))
         (is (nil? (get-in san [:light-state :keybox-keyring])))
         (is (nil? (get-in san [:light-state :epoch-master-key]))))))

  #?(:clj
     (testing "Simon Web UI metadata request: chat.js renders encrypted/cleartext badge, epoch, and local timestamp next to seq; browser_main.cljs + shell/browser.cljc forward :epoch, :encrypted, and :key-epoch"
       (let [chat-js (slurp "resources/public/chat.js")
             bmain (str (slurp "src/bitecho/browser_main.cljs") "\n" (slurp "src/bitecho/shell/browser.cljc"))]
         (is (str/includes? chat-js "data-e2ee-mode"))
         (is (str/includes? chat-js "cleartext"))
         (is (str/includes? chat-js "toLocaleTimeString"))
         (is (str/includes? chat-js "epoch "))
         (is (or (str/includes? bmain ":epoch (or (:epoch b) (get b \"epoch\"))")
                 (str/includes? bmain "(kget m \"epoch\" :epoch)")))
         (is (or (str/includes? bmain ":encrypted (true? (or (:encrypted b) (:encrypted? b) (get b \"encrypted\") (get b \"encrypted?\")))")
                 (str/includes? bmain ":encrypted (true? (kget m \"encrypted\" \"encrypted?\" :encrypted :encrypted?))")))))))

(deftest pre-unlock-keybox-hydration-and-kem-persistence-test
  (testing "Generative prop: locked pre-unlock missing-key replays record :keybox-known-epochs without burning rate-limit, and unlock :bypass-rate-limit? hydrates immediately"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          rx-kp (crypto/generate-keypair)
          rx-pub (basalt/bytes->hex (:public-key rx-kp))
          rx-priv (:private-key rx-kp)
          sub "chat/simon-nexus-axiom"
          res (tc/quick-check
               25
               (prop/for-all [ep1 (gen/choose 1 5)
                              ep2 (gen/choose 1 8)
                              t0 (gen/choose 100000 500000)]
                             (let [emk1 (crypto/sha256 (fressian/utf8->bytes (str "emk-" ep1)))
                                   emk2 (crypto/sha256 (fressian/utf8->bytes (str "emk-" ep2)))
                                   msg1 (:envelope (sb/seal-subnet-broadcast
                                                    {:subnet-id sub :sender sender-pub :privkey sender-priv
                                                     :suite-id sb/mti-cipher-suite
                                                     :epoch 302700 :key-epoch ep1 :seq 1 :text "locked-1"
                                                     :burn-amount 0 :epoch-master-key emk1 :timestamp-ms t0}))
                                   msg2 (:envelope (sb/seal-subnet-broadcast
                                                    {:subnet-id sub :sender sender-pub :privkey sender-priv
                                                     :suite-id sb/mti-cipher-suite
                                                     :epoch 302700 :key-epoch ep2 :seq 2 :text "locked-2"
                                                     :burn-amount 0 :epoch-master-key emk2 :timestamp-ms (+ t0 100)}))
                                   wire1 (fressian/encode-canonical msg1)
                                   wire2 (fressian/encode-canonical msg2)
                                   st0 (-> (hub-pers/init-light-state {:pubkey rx-pub} {:subnet-id sub :epoch 302700})
                                           (update :subscribed-subnets (fnil conj #{}) sub))
                                   ;; Locked pre-unlock ingress (:skip-keybox-fetch? true)
                                   r1 (hub-dispatch/handle-wire-payload st0 wire1 rx-priv {:now-ms t0 :skip-keybox-fetch? true})
                                   r2 (hub-dispatch/handle-wire-payload (:state r1) wire2 rx-priv {:now-ms (+ t0 100) :skip-keybox-fetch? true})
                                   st-locked (:state r2)
                                   max-ep (max ep1 ep2)
                                   known-ep (get-in st-locked [:keybox-known-epochs sub :key-epoch])
                                   ;; Normal unlock plan immediately emits fetch for max-ep with zero rate-limit
                                   plan-normal (hub-msg/plan-keybox-boot-hydration st-locked {:now-ms (+ t0 500)})
                                   ;; Even if rate-limit slot WAS already burned by an earlier unlocked/pre-unlock attempt,
                                   ;; :bypass-rate-limit? true on explicit unlock STILL emits fetch immediately!
                                   r-burn (hub-dispatch/handle-wire-payload st0 wire2 rx-priv {:now-ms t0})
                                   plan-bypass (hub-msg/plan-keybox-boot-hydration (:state r-burn)
                                                                                   {:now-ms (+ t0 500)
                                                                                    :bypass-rate-limit? true})]
                               (and (empty? (:effects r1))
                                    (empty? (:effects r2))
                                    (= 0 (long (or (get-in st-locked [:diagnostics :keybox-fetch-rate-limited]) 0)))
                                    (= max-ep known-ep)
                                    (= 1 (count (:effects plan-normal)))
                                    (= max-ep (:key-epoch (first (:effects plan-normal))))
                                    (= 1 (count (:effects plan-bypass)))
                                    (= ep2 (:key-epoch (first (:effects plan-bypass))))))))]
      (is (:pass? res) (pr-str res))))

  (testing "plan-keybox-boot-hydration discovers pending encrypted broadcasts even when :keybox-known-epochs is empty"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          rx-kp (crypto/generate-keypair)
          rx-pub (basalt/bytes->hex (:public-key rx-kp))
          sub "chat/simon-nexus-axiom"
          emk (crypto/sha256 (fressian/utf8->bytes "emk-pending-only"))
          msg (:envelope (sb/seal-subnet-broadcast
                          {:subnet-id sub :sender sender-pub :privkey sender-priv
                           :suite-id sb/mti-cipher-suite
                           :epoch 302700 :key-epoch 3 :seq 1 :text "pending-only"
                           :burn-amount 0 :epoch-master-key emk :timestamp-ms 100000}))
          st (-> (hub-pers/init-light-state {:pubkey rx-pub} {:subnet-id "bitecho.org/dev" :epoch 302700})
                 (assoc-in [:pending-encrypted-broadcasts sub] [msg]))
          plan (hub-msg/plan-keybox-boot-hydration st {:now-ms 100500 :bypass-rate-limit? true})]
      (is (= 1 (count (:effects plan))))
      (is (= sub (:subnet-id (first (:effects plan)))))
      (is (= 3 (:key-epoch (first (:effects plan)))))))

  #?(:clj
     (testing "browser/sanitize-state-for-persistence preserves full :kem-keys (:kem/seq, :kem/alg, :kem/x25519-pub, :kem/mlkem768-ek) while stripping :kem-member-keys"
       (let [raw-st {:light-state {:pubkey (str "302a300506032b6570032100" (apply str (repeat 64 "d")))
                                   :kem-keys {:kem/seq 1
                                              :kem/alg :hybrid-x25519-mlkem768-v1
                                              :kem/x25519-pub "18d29771a89c97c8d0c537179bec0fe27eb63bf6498d3c1cee7bb7a3c2a04e03"
                                              :kem/mlkem768-ek "4ea03eddfca4aad7"}}
                     :kem-member-keys {:x25519-priv "secret" :mlkem768-dk "secret"}}
             san ((requiring-resolve 'bitecho.shell.browser/sanitize-state-for-persistence) raw-st)]
         (is (= {:kem/seq 1
                 :kem/alg :hybrid-x25519-mlkem768-v1
                 :kem/x25519-pub "18d29771a89c97c8d0c537179bec0fe27eb63bf6498d3c1cee7bb7a3c2a04e03"
                 :kem/mlkem768-ek "4ea03eddfca4aad7"}
                (get-in san [:light-state :kem-keys])))
         (is (nil? (:kem-member-keys san))))))

  #?(:clj
     (testing "browser_main.cljs auto-derives KEM keys on unlock even when :kem-keys absent, skips pre-unlock keybox fetch while locked, and bypasses rate-limit on unlock"
       (let [bmain (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? bmain ":skip-keybox-fetch? (and locked? (not (map? (:kem-member-keys node))))"))
         (is (str/includes? bmain "(= :webauthn-locked (kp/security-tier (active-browser-key-provider node)))"))
         (is (str/includes? bmain "(not= :webauthn-locked (kp/security-tier provider))"))
         (is (str/includes? bmain ":bypass-rate-limit? true"))
         (is (str/includes? bmain "assoc-in [:light-state :kem-keys] (:kem-keys res)"))))))

(deftest flip3-server-confidentiality-enforcement-test
  (testing "Generative prop (Rule 1): relay/submit-envelope enforces :confidentiality/reject-cleartext? true and :confidentiality/min-key-epoch on HTTP & DC-bridge broadcasts while preserving public cleartext subnets"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          sub "chat/simon-nexus-axiom"
          pub-sub "bitecho.org/welcome-01"
          res (tc/quick-check
               25
               (prop/for-all [min-ep (gen/choose 2 6)
                              revoked-delta (gen/choose 1 1)
                              ok-delta (gen/choose 0 3)
                              from-val? gen/boolean]
                             (let [revoked-ep (max 1 (- min-ep revoked-delta))
                                   ok-ep (+ min-ep ok-delta)
                                   rst (relay/init-relay-state
                                        {:rotation-registry (env2-h/rot-reg-for {:pubkey-hex sender-pub :privkey-bytes sender-priv})
                                         :subnet-policies {sub {:speak-policy :allowlist
                                                                :allowlist #{sender-pub}
                                                                :confidentiality/mode :encrypted-members
                                                                :confidentiality/reject-cleartext? true
                                                                :confidentiality/min-key-epoch min-ep}}
                                         :zero-burn-subnets #{sub pub-sub}})
                                   ;; 1. Cleartext :p2p-broadcast on encrypted subnet -> REJECTED
                                   clear-inner {:type :p2p-broadcast :subnet-id sub :sender sender-pub :seq 1 :text "clear-blocked" :epoch 302900}
                                   clear-env (env2-h/upgrade-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical clear-inner) 0 sub) sender-priv)
                                   r-clear (relay/submit-envelope rst {:envelope clear-env
                                                                       :from-validator? from-val?
                                                                       :now-ms 100000})
                                   ;; 2. Encrypted broadcast with key-epoch < min-key-epoch -> REJECTED
                                   emk-old (crypto/sha256 (fressian/utf8->bytes (str "old-" revoked-ep)))
                                   old-inner (:envelope (sb/seal-subnet-broadcast
                                                         {:subnet-id sub :sender sender-pub :privkey sender-priv
                                                          :suite-id sb/mti-cipher-suite :epoch 302900
                                                          :key-epoch revoked-ep :seq 2 :text "old-ep"
                                                          :burn-amount 0 :epoch-master-key emk-old :timestamp-ms 100100}))
                                   old-env (env2-h/upgrade-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical old-inner) 0 sub) sender-priv)
                                   r-old (relay/submit-envelope rst {:envelope old-env
                                                                     :from-validator? from-val?
                                                                     :now-ms 100100})
                                   ;; 3. Encrypted broadcast with key-epoch >= min-key-epoch -> ADMITTED
                                   emk-ok (crypto/sha256 (fressian/utf8->bytes (str "ok-" ok-ep)))
                                   ok-inner (:envelope (sb/seal-subnet-broadcast
                                                        {:subnet-id sub :sender sender-pub :privkey sender-priv
                                                         :suite-id sb/mti-cipher-suite :epoch 302900
                                                         :key-epoch ok-ep :seq 3 :text "ok-ep"
                                                         :burn-amount 0 :epoch-master-key emk-ok :timestamp-ms 100200}))
                                   ok-env (env2-h/upgrade-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical ok-inner) 0 sub) sender-priv)
                                   r-ok (relay/submit-envelope rst {:envelope ok-env
                                                                    :from-validator? from-val?
                                                                    :now-ms 100200})
                                   ;; 4. Public subnet cleartext broadcast -> ADMITTED
                                   pub-inner {:type :p2p-broadcast :subnet-id pub-sub :sender sender-pub :seq 4 :text "pub-ok" :epoch 302900}
                                   pub-env (env2-h/upgrade-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical pub-inner) 0 pub-sub) sender-priv)
                                   r-pub (relay/submit-envelope rst {:envelope pub-env
                                                                     :from-validator? from-val?
                                                                     :now-ms 100300})]
                               (and (false? (:ok? r-clear))
                                    (= :cleartext-rejected-on-encrypted-subnet (:error r-clear))
                                    (pos? (long (or (get-in r-clear [:state :diagnostics :cleartext-rejected-on-encrypted-subnet]) 0)))
                                    (false? (:ok? r-old))
                                    (= :encrypted-broadcast-epoch-revoked (:error r-old))
                                    (pos? (long (or (get-in r-old [:state :diagnostics :encrypted-broadcast-epoch-revoked]) 0)))
                                    (true? (:ok? r-ok))
                                    (true? (:ok? r-pub))))))]
      (is (:pass? res) (pr-str res))))

  #?(:clj
     (testing "full_node_main.cljs merges top-level :subnet-policies into relay-atom init"
       (let [fnm (slurp "src/bitecho/full_node_main.cljs")
             http-clj (slurp "src/bitecho/shell/http.clj")
             shared-cljc (slurp "src/bitecho/shell/server_shared.cljc")]
         (is (str/includes? fnm "merge-with merge (:subnet-policies config)"))
         (is (str/includes? http-clj "merge-with merge (:subnet-policies config)"))
         (is (str/includes? fnm ":cleartext-rejected-on-encrypted-subnet"))
         (is (str/includes? shared-cljc ":cleartext-rejected-on-encrypted-subnet"))
         (is (or (str/includes? http-clj "server-shared/classify-relay-send-error-status")
                 (and (str/includes? http-clj "server-shared/execute-relay-send-body!")
                      (str/includes? shared-cljc "classify-relay-send-error-status")))))))

  (testing "Lumen H2a/H2b regression: :bitecho/type :broadcast and inner :subnet-id \"*\" cannot bypass Flip #3 confidentiality or speak-policy"
    (let [member-kp (crypto/generate-keypair)
          member-pub (basalt/bytes->hex (:public-key member-kp))
          member-priv (:private-key member-kp)
          stranger-kp (crypto/generate-keypair)
          stranger-pub (basalt/bytes->hex (:public-key stranger-kp))
          stranger-priv (:private-key stranger-kp)
          sub "chat/simon-nexus-axiom"
          rst (relay/init-relay-state
               {:rotation-registry (env2-h/rot-reg-for {:pubkey-hex member-pub :privkey-bytes member-priv}
                                                       {:pubkey-hex stranger-pub :privkey-bytes stranger-priv})
                :subnet-policies {sub {:speak-policy :allowlist
                                       :allowlist #{member-pub}
                                       :confidentiality/mode :encrypted-members
                                       :confidentiality/reject-cleartext? true
                                       :confidentiality/min-key-epoch 2}}
                :zero-burn-subnets #{sub}})
          ;; H2a: {:bitecho/type :broadcast :subnet-id sub} must be rejected!
          h2a-inner {:bitecho/type :broadcast :subnet-id sub :sender member-pub :seq 1 :text "h2a-clear" :epoch 302900}
          h2a-env (env2-h/upgrade-env (hub-common/build-gossip-envelope member-pub member-priv (fressian/encode-canonical h2a-inner) 0 sub) member-priv)
          r-h2a (relay/submit-envelope rst {:envelope h2a-env :now-ms 100000})
          ;; H2b: stranger with inner {:type :p2p-broadcast :subnet-id "*"} inside outer sub must be rejected!
          h2b-stranger-inner {:type :p2p-broadcast :subnet-id "*" :sender stranger-pub :seq 1 :text "h2b-stranger" :epoch 302900}
          h2b-stranger-env (env2-h/upgrade-env (hub-common/build-gossip-envelope stranger-pub stranger-priv (fressian/encode-canonical h2b-stranger-inner) 100 sub) stranger-priv)
          r-h2b-stranger (relay/submit-envelope rst {:envelope h2b-stranger-env :now-ms 100100})
          ;; H2b: member with inner {:type :p2p-broadcast :subnet-id "*"} inside outer sub must ALSO be rejected!
          h2b-member-inner {:type :p2p-broadcast :subnet-id "*" :sender member-pub :seq 2 :text "h2b-member-clear" :epoch 302900}
          h2b-member-env (env2-h/upgrade-env (hub-common/build-gossip-envelope member-pub member-priv (fressian/encode-canonical h2b-member-inner) 0 sub) member-priv)
          r-h2b-member (relay/submit-envelope rst {:envelope h2b-member-env :now-ms 100200})]
      (is (false? (:ok? r-h2a)))
      (is (= :cleartext-rejected-on-encrypted-subnet (:error r-h2a)))
      (is (false? (:ok? r-h2b-stranger)))
      (is (= :subnet-speak-denied (:error r-h2b-stranger)))
      (is (false? (:ok? r-h2b-member)))
      (is (= :cleartext-rejected-on-encrypted-subnet (:error r-h2b-member)))))

  (testing "Lumen H1 regression: mesh-shared/forward-gossip-to-agents! blocks cleartext and revoked-epoch broadcasts to direct DC peers"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub (basalt/bytes->hex (:public-key sender-kp))
          sender-priv (:private-key sender-kp)
          peer-kp (crypto/generate-keypair)
          peer-pub (basalt/bytes->hex (:public-key peer-kp))
          sub "chat/simon-nexus-axiom"
          pols {sub {:speak-policy :allowlist
                     :read-policy :allowlist
                     :allowlist #{sender-pub peer-pub}
                     :confidentiality/mode :encrypted-members
                     :confidentiality/reject-cleartext? true
                     :confidentiality/min-key-epoch 2}}
          delivered (atom [])
          diags (atom [])
          agent-conns (atom {peer-pub {:channel-id 0
                                       :subscribed-subnets #{sub}
                                       :sent-msg-ids (atom #{})
                                       :on-message (fn [wb] (swap! delivered conj wb))}})
          apply-ev! (fn [_conns _pk ev] (swap! diags conj ev))
          ;; Cleartext DC broadcast -> must NOT be delivered
          clear-inner {:type :p2p-broadcast :subnet-id sub :sender sender-pub :seq 1 :text "dc-clear" :epoch 302900}
          clear-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical clear-inner) 0 sub)
          ;; Revoked epoch-1 encrypted DC broadcast -> must NOT be delivered
          emk1 (crypto/sha256 (fressian/utf8->bytes "dc-emk-1"))
          old-inner (:envelope (sb/seal-subnet-broadcast
                                {:subnet-id sub :sender sender-pub :privkey sender-priv
                                 :suite-id sb/mti-cipher-suite :epoch 302900
                                 :key-epoch 1 :seq 2 :text "dc-old"
                                 :burn-amount 0 :epoch-master-key emk1 :timestamp-ms 100100}))
          old-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical old-inner) 0 sub)
          ;; Valid epoch-2 encrypted DC broadcast -> MUST be delivered
          emk2 (crypto/sha256 (fressian/utf8->bytes "dc-emk-2"))
          ok-inner (:envelope (sb/seal-subnet-broadcast
                               {:subnet-id sub :sender sender-pub :privkey sender-priv
                                :suite-id sb/mti-cipher-suite :epoch 302900
                                :key-epoch 2 :seq 3 :text "dc-ok"
                                :burn-amount 0 :epoch-master-key emk2 :timestamp-ms 100200}))
          ok-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical ok-inner) 0 sub)]
      (mesh-shared/forward-gossip-to-agents! agent-conns clear-env sender-pub {:apply-event! apply-ev! :subnet-policies pols})
      (mesh-shared/forward-gossip-to-agents! agent-conns old-env sender-pub {:apply-event! apply-ev! :subnet-policies pols})
      (is (= 0 (count @delivered)))
      (is (some #(= :cleartext-rejected-on-encrypted-subnet (:reason %)) @diags))
      (is (some #(= :encrypted-broadcast-epoch-revoked (:reason %)) @diags))
      (mesh-shared/forward-gossip-to-agents! agent-conns ok-env sender-pub {:apply-event! apply-ev! :subnet-policies pols})
      (is (= 1 (count @delivered)))))

  #?(:clj
     (testing "lumen-0176 parity: full_node_main.cljs cmd-run! and JVM shell/mesh.clj enforce active-subnet-policies-atom on validator DC ingress/fanout/replay"
       (let [fnm (slurp "src/bitecho/full_node_main.cljs")
             mesh-clj (slurp "src/bitecho/shell/mesh.clj")
             mesh-ns (do (require 'bitecho.shell.mesh) (find-ns 'bitecho.shell.mesh))
             set-pols! (ns-resolve mesh-ns 'set-active-subnet-policies!)
             fwd-fn (ns-resolve mesh-ns 'forward-gossip-to-agents!)
             sender-kp (crypto/generate-keypair)
             sender-pub (basalt/bytes->hex (:public-key sender-kp))
             sender-priv (:private-key sender-kp)
             peer-kp (crypto/generate-keypair)
             peer-pub (basalt/bytes->hex (:public-key peer-kp))
             sub "chat/simon-nexus-axiom"
             pols {sub {:speak-policy :allowlist
                        :read-policy :allowlist
                        :allowlist #{sender-pub peer-pub}
                        :confidentiality/mode :encrypted-members
                        :confidentiality/reject-cleartext? true
                        :confidentiality/min-key-epoch 2}}
             delivered (atom [])
             agent-conns (atom {peer-pub {:channel-id 0
                                          :subscribed-subnets #{sub}
                                          :sent-msg-ids (atom #{})
                                          :on-message (fn [wb] (swap! delivered conj wb))}})
             clear-env (hub-common/build-gossip-envelope
                        sender-pub sender-priv
                        (fressian/encode-canonical {:type :p2p-broadcast :subnet-id sub :sender sender-pub :seq 1 :text "jvm-dc-clear" :epoch 303500})
                        0 sub)
             emk2 (crypto/sha256 (fressian/utf8->bytes "jvm-dc-emk-2"))
             ok-inner (:envelope (sb/seal-subnet-broadcast
                                  {:subnet-id sub :sender sender-pub :privkey sender-priv
                                   :suite-id sb/mti-cipher-suite :epoch 303500
                                   :key-epoch 2 :seq 2 :text "jvm-dc-ok"
                                   :burn-amount 0 :epoch-master-key emk2 :timestamp-ms 100200}))
             ok-env (hub-common/build-gossip-envelope sender-pub sender-priv (fressian/encode-canonical ok-inner) 0 sub)]
         (is (some? set-pols!))
         (is (str/includes? fnm "(merge-with merge (:subnet-policies cfg) (get-in cfg [:http :relay :subnet-policies]))"))
         (is (or (str/includes? mesh-clj "relay/check-gossip-wire-confidentiality")
                 (and (str/includes? mesh-clj "mesh-shared/make-shared-agent-connection-handler")
                      (str/includes? (slurp "src/bitecho/shell/mesh_shared.cljc")
                                     "relay/check-gossip-wire-confidentiality"))))
         (when set-pols!
           (try
             (set-pols! pols)
             (fwd-fn agent-conns clear-env sender-pub)
             (is (= 0 (count @delivered)))
             (fwd-fn agent-conns ok-env sender-pub)
             (is (= 1 (count @delivered)))
             (finally
               (set-pols! {}))))))))

(deftest select-effective-browser-transport-prop-test
  (testing "select-effective-browser-transport switches back from http-relay to webrtc whenever open-peer-count > 0 even when relay-url is set"
    (let [prop (prop/for-all [open-n (gen/choose 0 8)
                              relay-fb? gen/boolean
                              has-relay-url? gen/boolean
                              conn-tr (gen/elements [nil :webrtc "webrtc" :http-relay "http-relay" :datachannel])]
                             (let [out (browser/select-effective-browser-transport
                                        {:open-peer-count open-n
                                         :relay-fallback-active? relay-fb?
                                         :conn-transport conn-tr
                                         :relay-url (when has-relay-url? "https://bitecho.org/relay/v1")})]
                               (cond
                                 (pos? open-n)
                                 (and (not= "http-relay" out)
                                      (or (= out "webrtc") (= out "datachannel")))

                                 relay-fb?
                                 (= "http-relay" out)

                                 :else
                                 (string? out))))]
      (is (:pass? (tc/quick-check 50 prop))))))

#?(:cljs
   (deftest browser-kem-keys-mismatch-self-heal-test
     (testing "hydrate-browser-kem-member-keys! counts :kem-keys-mismatch and self-heals stale ephemeral [:light-state :kem-keys] on an unlocked provider"
       (let [eph-seed (crypto/sha256 (fressian/utf8->bytes "eph-boot-seed-kem-mismatch"))
             yk-seed (crypto/sha256 (fressian/utf8->bytes "yk-prf-seed-kem-mismatch"))
             eph-prov (kp/make-memory-key-provider eph-seed :ephemeral-memory)
             yk-prov (kp/make-memory-key-provider yk-seed :webauthn-prf-non-extractable)
             yk-pk (kp/pubkey-hex->spki-hex (kp/public-key yk-prov))
             eph-kem (:kem-keys (kp/derive-deterministic-kem-keys-from-provider {:key-provider eph-prov}))
             yk-expected (:kem-keys (kp/derive-deterministic-kem-keys-from-provider {:key-provider yk-prov :member-id yk-pk}))
             na (atom {:keypair {:public-key (basalt/hex->bytes yk-pk) :private-key nil}
                       :key-provider yk-prov
                       :webauthn {:hardware-unlocked? true :prf-active? true}
                       :light-state {:pubkey yk-pk
                                     :kem-keys eph-kem
                                     :diagnostics {}}})]
         (let [res (browser-main/hydrate-browser-kem-member-keys! na)]
           (is (true? (:ok? res)) (pr-str res))
           (is (= 1 (get-in @na [:light-state :diagnostics :kem-keys-mismatch])))
           (is (= yk-expected (get-in @na [:light-state :kem-keys])))
           (is (map? (:kem-member-keys @na)))
           (is (= yk-pk (get-in @na [:kem-member-keys :member-id]))))))

     (testing "deferConnect skips relay-poll-timer on init-node; getStatus reports relayFallbackActive/degraded accurately across deferred boot -> connect-mesh (0/6 WebRTC closed) -> disconnect-mesh -> reconnect"
       (let [auth-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "d93-defer-boot-auth")))
             auth-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key auth-kp)))
             signed-boot (boot-codec/sign-bootstrap-descriptor
                          {:signer-alg :mldsa65
                           :signer-pk (:public-key auth-kp)
                           :signer-sk (:private-key auth-kp)}
                          (assoc browser-main/default-bootstrap-descriptor
                                 :authority-pubkey auth-pid
                                 :directory-pubkey auth-pid))
             na (browser-main/init-node #js {:deferConnect true
                                             :restorePersisted false
                                             :relayUrl "https://bitecho.org/relay/v1"
                                             :bootstrap signed-boot})
             _ (swap! na assoc :trusted-authority-pubkeys #{auth-pid})]
         (try
           (is (nil? (:relay-poll-timer @na)))
           (let [st-boot (js->clj (browser-main/get-status na))]
             (is (false? (get st-boot "relayFallbackActive")))
             (is (false? (get st-boot "degraded")))
             (is (not= "open" (get st-boot "phase"))))
           ;; Real connect-mesh (0/6 WebRTC peers fail/closed in Node without RTCPeerConnection)
           (browser-main/connect-mesh #js {:trustedAuthorityPubkeys #js [auth-pid]})
           (is (some? (:relay-poll-timer @na)))
           (let [st-conn (js->clj (browser-main/get-status na))]
             (is (true? (get st-conn "relayFallbackActive")))
             (is (= "http-relay" (get st-conn "transport"))))
           ;; Simulate WebRTC dial failure setting [:conn :phase] :closed while relay poll is active
           (swap! na assoc
                  :redial-state {:peers {"node1" {:attempts 1}}}
                  :mesh-conns {:peers {"node1" {:phase :closed :generation 2 :diagnostics {:ignored-stale 0}}}}
                  :conn {:phase :closed :generation 2 :diagnostics {:phase :closed}})
           (let [st-fb-closed (js->clj (browser-main/get-status na))]
             (is (true? (get st-fb-closed "relayFallbackActive")))
             (is (= "http-relay" (get st-fb-closed "transport"))))
           ;; Disconnect clears timer, marks redial-state disconnected + bumps generation (2 -> 3), clears degraded & relayFallbackActive
           (browser-main/disconnect-mesh na)
           (is (nil? (:relay-poll-timer @na)))
           (is (true? (get-in @na [:redial-state :disconnected?])))
           (is (= 2 (get-in @na [:redial-state :timer-generation])))
           (is (= :closed (get-in @na [:mesh-conns :peers "node1" :phase])))
           (is (= 3 (get-in @na [:mesh-conns :peers "node1" :generation])))
           (let [st-disc (js->clj (browser-main/get-status na))]
             (is (false? (get st-disc "relayFallbackActive")))
             (is (false? (get st-disc "degraded")))
             (is (= "closed" (get st-disc "phase"))))
           ;; Re-connecting after disconnect re-arms timer and restores relayFallbackActive cleanly
           (browser-main/connect-mesh #js {:trustedAuthorityPubkeys #js [auth-pid]})
           (is (some? (:relay-poll-timer @na)))
           (let [st-reconn (js->clj (browser-main/get-status na))]
             (is (true? (get st-reconn "relayFallbackActive"))))
           (finally
             (browser-main/stop-node na)))))))

#?(:clj
   (deftest browser-kem-mismatch-and-connect-ux-wiring-test
     (testing "browser_main.cljs and chat.js wire KEM identity-switch reset, WebRTC transport recovery, deferred connect polling, and Connect/Disconnect toggle"
       (let [bmain (slurp "src/bitecho/browser_main.cljs")
             bshell (slurp "src/bitecho/shell/browser.cljc")
             chat-js (slurp "resources/public/chat.js")]
         (is (or (str/includes? bmain "browser/select-effective-browser-transport")
                 (str/includes? bshell "select-effective-browser-transport")))
         (is (str/includes? bmain "(dissoc :kem-member-keys)"))
         (is (str/includes? bmain "defn disconnect-mesh"))
         (is (str/includes? bmain "defer-connect?"))
         (is (str/includes? chat-js "deferConnect: true"))
         (is (str/includes? chat-js "Disconnect Node"))))))

(deftest summarize-mesh-diagnostics-recovers-when-all-peers-open-prop-test
  (testing "summarize-mesh-diagnostics clears :degraded? and :last-error once all peers recover to :open (preserving historical counters per Rule 5), and stays :degraded? true while any peer is closed"
    (let [prop (prop/for-all [dial-fails (gen/choose 1 10)
                              ice-disc (gen/choose 1 10)
                              n-peers (gen/choose 1 6)]
                             (let [pids (mapv #(str "node" (inc %)) (range n-peers))
                                   open-peers-map (into {}
                                                        (map (fn [pid]
                                                               [pid {:phase :open
                                                                     :generation 3
                                                                     :diagnostics {:phase :open
                                                                                   :generation 3
                                                                                   :last-error nil
                                                                                   :dial-failures dial-fails
                                                                                   :ice-disconnects ice-disc
                                                                                   :ice-reconnects 0}}]))
                                                        pids)
                                   recovered-mesh {:peers open-peers-map
                                                   :recent-events [{:kind :dial-failed :peer-id "node1" :reason "ice-timeout"}
                                                                   {:kind :ice-disconnected :peer-id "node1" :reason "ice-disconnected"}]}
                                   s-rec (browser/summarize-mesh-diagnostics recovered-mesh)
                                   partial-mesh (assoc-in recovered-mesh [:peers "node1" :phase] :closed)
                                   s-part (browser/summarize-mesh-diagnostics partial-mesh)
                                   idle-mesh (assoc-in recovered-mesh [:peers "node1" :phase] :idle)
                                   s-idle (browser/summarize-mesh-diagnostics idle-mesh)
                                   dial-mesh (assoc-in recovered-mesh [:peers "node1" :phase] :dialing)
                                   s-dial (browser/summarize-mesh-diagnostics dial-mesh)
                                   err-mesh (assoc-in recovered-mesh [:peers "node1" :diagnostics :last-error] "dc-reset")
                                   s-err (browser/summarize-mesh-diagnostics err-mesh)]
                               (and (false? (:degraded? s-rec))
                                    (nil? (:last-error s-rec))
                                    (= (* n-peers dial-fails) (:dial-failures s-rec))
                                    (= (* n-peers ice-disc) (:ice-disconnects s-rec))
                                    (= n-peers (count (:open-peers s-rec)))
                                    (true? (:degraded? s-part))
                                    (true? (:degraded? s-idle))
                                    (true? (:degraded? s-dial))
                                    (true? (:degraded? s-err))
                                    (= "dc-reset" (:last-error s-err)))))]
      (is (:pass? (tc/quick-check 40 prop))))))

(deftest inbound-encrypted-broadcast-pill-parity-test
  (testing "normalize-browser-event preserves :encrypted? true from :broadcast-inbox items (including mixed :encrypted false + :encrypted? true)"
    (let [ev (browser-cli/normalize-browser-event
              {}
              {:type "broadcast-received"
               :subnet-id "chat/simon-nexus-axiom"
               :encrypted? true
               :key-epoch 2
               :text "hello"})
          ev-mixed (browser-cli/normalize-browser-event
                    {}
                    {:type "broadcast-received"
                     :subnet-id "chat/simon-nexus-axiom"
                     :encrypted false
                     :encrypted? true
                     :key-epoch 2
                     :text "hello"})]
      (is (true? (:encrypted ev)))
      (is (= 2 (:key-epoch ev)))
      (is (true? (:encrypted ev-mixed)))))
  #?(:clj
     (testing "browser_main.cljs + shell/browser.cljc and chat.js project :encrypted? and distinguish WebRTC degraded from HTTP relay fallback"
       (let [bmain (str (slurp "src/bitecho/browser_main.cljs") "\n" (slurp "src/bitecho/shell/browser.cljc"))
             chat-js (slurp "resources/public/chat.js")]
         (is (or (str/includes? bmain "(:encrypted? b)")
                 (str/includes? bmain "(kget m \"encrypted\" \"encrypted?\" :encrypted :encrypted?)")))
         (is (or (str/includes? bmain "(:encrypted? m)")
                 (str/includes? bmain "(kget m :encrypted :encrypted? \"encrypted\" \"encrypted?\")")))
         (is (str/includes? chat-js "m[\"encrypted?\"] === true"))
         (is (str/includes? chat-js "DEGRADED (${meshOpenPeers} WebRTC)"))))))

(deftest transition-conn-stale-open-and-connection-reconnected-prop-test
  (testing "Lumen M1+M2: stale-generation callback on :open peer never taints :last-error or flips mesh :degraded?, and :connection-state-change \"connected\" recovers :degraded peer to :open"
    (let [prop (prop/for-all [stale-n (gen/choose 1 5)
                              curr-gen (gen/choose 2 10)]
                             (let [c0 {:phase :open
                                       :generation curr-gen
                                       :peer-id "node1"
                                       :channel :mock-dc
                                       :diagnostics {:phase :open
                                                     :generation curr-gen
                                                     :last-error nil
                                                     :ignored-stale 0
                                                     :dial-failures 0
                                                     :ice-disconnects 0
                                                     :ice-reconnects 0}}
                                   ;; M1: N stale-generation callbacks arrive while peer is :open
                                   [c-after-stale stale-effs]
                                   (reduce (fn [[c effs] _]
                                             (let [[nc e] (browser/transition-conn
                                                           c
                                                           {:type :on-close
                                                            :generation (dec curr-gen)
                                                            :peer-id "node1"
                                                            :reason "old-gen-close"})]
                                               [nc (into effs e)]))
                                           [c0 []]
                                           (range stale-n))
                                   s-stale (browser/summarize-mesh-diagnostics {:peers {"node1" c-after-stale}})
                                   ;; M2: peer drops via :connection-state-change "disconnected", then recovers via "connected"
                                   [c-disc _] (browser/transition-conn
                                               c-after-stale
                                               {:type :connection-state-change
                                                :generation curr-gen
                                                :peer-id "node1"
                                                :connection-state "disconnected"})
                                   [c-rec rec-effs] (browser/transition-conn
                                                     c-disc
                                                     {:type :connection-state-change
                                                      :generation curr-gen
                                                      :peer-id "node1"
                                                      :connection-state "connected"})
                                   s-rec (browser/summarize-mesh-diagnostics {:peers {"node1" c-rec}})]
                               (and (= :open (:phase c-after-stale))
                                    (nil? (get-in c-after-stale [:diagnostics :last-error]))
                                    (= stale-n (get-in c-after-stale [:diagnostics :ignored-stale]))
                                    (= stale-n (count stale-effs))
                                    (false? (:degraded? s-stale))
                                    (nil? (:last-error s-stale))
                                    (= :degraded (:phase c-disc))
                                    (= "connection-disconnected" (get-in c-disc [:diagnostics :last-error]))
                                    (= :open (:phase c-rec))
                                    (nil? (get-in c-rec [:diagnostics :last-error]))
                                    (= :connection-reconnected (:kind (first rec-effs)))
                                    (false? (:degraded? s-rec))
                                    (nil? (:last-error s-rec)))))]
      (is (:pass? (tc/quick-check 40 prop))))))
