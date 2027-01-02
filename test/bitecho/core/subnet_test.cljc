(ns bitecho.core.subnet-test
  "Cross-runtime (JVM + Node/CLJS) generative and unit tests for `bitecho.core.subnet`,
   multiplexer integration (`init-multi-subnet-multiplexer`), and thin Pointer adapters."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.pointer :as record]
            #?(:clj [bitecho.shell.light-node :as jvm-light])
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; -----------------------------------------------------------------------------
;; 1. Constrained Policy Axes (Gap G10)
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property: Subnet policy validation enforces G10 axis constraints fail-closed with counted :diagnose"}
  prop-subnet-policy-validation-axis-constraints 50
  (prop/for-all [gate-mode (gen/elements [:permissionless :permissioned])
                 admission (gen/elements [:open :allowlist :dac :mtls-cert :min-stake])
                 econ-mode (gen/elements [:none :burn-only :full-settlement])
                 ptr-rep (gen/elements [:gossip-crdt :streamlet-bft :leader-election])
                 blob-rep (gen/elements [:eager-push :pull-on-demand])
                 has-parent? gen/boolean]
                (let [anchor-pub (basalt/bytes->hex (:public (crypto/generate-keypair)))
                      policy {:subnet/id (if (= ptr-rep :streamlet-bft) "validator-core" "sub/test")
                              :subnet/parent-id (when has-parent? "global")
                              :subnet/gate {:gate/mode gate-mode
                                            :gate/admission (if (= gate-mode :permissionless)
                                                              (if (= admission :min-stake) :min-stake :open)
                                                              (if (= admission :open) :allowlist admission))
                                            :gate/trust-anchors #{anchor-pub}}
                              :subnet/economy {:economy/mode econ-mode
                                               :economy/burn-floor (if (= econ-mode :none) 0 100)
                                               :economy/settlement-take-bps (if (= econ-mode :full-settlement) 50 0)}
                              :subnet/replication {:replication/pointers ptr-rep
                                                   :replication/blobs blob-rep}}
                      eff-adm (get-in policy [:subnet/gate :gate/admission])
                      expected-valid? (and (or (not (contains? #{:streamlet-bft :leader-election} ptr-rep))
                                               (= gate-mode :permissioned))
                                           (or (not= eff-adm :min-stake)
                                               (contains? #{:burn-only :full-settlement} econ-mode))
                                           (or (not= econ-mode :full-settlement)
                                               has-parent?
                                               (= (:subnet/id policy) "global")
                                               (= (:subnet/id policy) "validator-core")))
                      res (subnet/init-subnet-instance policy {:now-ms 1000})]
                  (if expected-valid?
                    (:ok? res)
                    (and (false? (:ok? res))
                         (= :fx/diagnose (:fx/type (first (:effects res)))))))))

;; -----------------------------------------------------------------------------
;; 2. Relocated Bully Leader-Election Engine & Monotonic Term (Decision D1)
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property: Leader election enforces >=2 split-brain quorum and monotonic clock-free :leader-term"}
  prop-leader-election-bully-quorum-and-monotonic-term 50
  (prop/for-all [steps (gen/vector
                        (gen/tuple (gen/elements [:tick :hb-ns2 :hb-ns3 :advance-time])
                                   (gen/choose 500 4000))
                        5 25)]
                (let [le0 (subnet/init-leader-election {:node-id :ns2
                                                        :all-nodes #{:ns1 :ns2 :ns3}
                                                        :heartbeat-interval-ms 2000
                                                        :heartbeat-timeout-ms 6000})
                      final (reduce (fn [{:keys [st now terms ok?]} [op dt]]
                                      (let [t (+ now dt)
                                            st' (case op
                                                  :tick (:state (subnet/step-leader-election st {:type :tick} t))
                                                  :hb-ns2 (:state (subnet/step-leader-election st {:type :heartbeat :from :ns1 :term (inc (:term st))} t))
                                                  :hb-ns3 (:state (subnet/step-leader-election st {:type :heartbeat :from :ns3 :term (:term st)} t))
                                                  :advance-time (:state (subnet/step-leader-election st {:type :tick} t)))
                                            healthy-cnt (count (:healthy-nodes st'))
                                            quorum-respected? (if (< healthy-cnt 2)
                                                                (nil? (:leader-id st'))
                                                                (some? (:leader-id st')))
                                            monotonic-term? (>= (:term st') (last terms))]
                                        {:st st'
                                         :now t
                                         :terms (conj terms (:term st'))
                                         :ok? (and ok? quorum-respected? monotonic-term?)}))
                                    {:st le0 :now 1000 :terms [0] :ok? true}
                                    steps)]
                  (:ok? final))))

;; -----------------------------------------------------------------------------
;; 3. Gate Governance (G5), Five Canonical Instances (§6), & Eager Replication
;; -----------------------------------------------------------------------------

(deftest test-subnet-gate-governance-and-five-canonical-instances
  (testing "UNIFICATION.md §§5-6 & Gap G5: genesis-policy-cid pinning, hot-leader policy mutation blocked, quorum/cold-key governance allowed, and 5 canonical instances"
    (let [cold-root-kp (crypto/generate-keypair)
          ns1-kp (crypto/generate-keypair)
          ns2-kp (crypto/generate-keypair)
          ns3-kp (crypto/generate-keypair)
          simon-anchor-kp (crypto/generate-keypair)
          nexus-hot-kp (crypto/generate-keypair)
          cold-pub (basalt/bytes->hex (:public cold-root-kp))
          ns1-pub (basalt/bytes->hex (:public ns1-kp))
          ns2-pub (basalt/bytes->hex (:public ns2-kp))
          ns3-pub (basalt/bytes->hex (:public ns3-kp))
          simon-pub (basalt/bytes->hex (:public simon-anchor-kp))
          nexus-pub (basalt/bytes->hex (:public nexus-hot-kp))
          ;; Instance #3: bitecho.org/infra
          infra-base {:subnet/id "bitecho.org/infra"
                      :subnet/parent-id "global"
                      :subnet/gate {:gate/mode :permissioned
                                    :gate/admission :allowlist
                                    :gate/trust-anchors #{ns1-pub ns2-pub ns3-pub}
                                    :gate/governance {:governance/type :cold-key-or-quorum
                                                      :cold-pubkey cold-pub
                                                      :signers #{ns1-pub ns2-pub ns3-pub}
                                                      :threshold 2}}
                      :subnet/path-acl [{:pattern "subnet/policy"
                                         :principal {:type :governance}}
                                        {:pattern "acme/challenge/*"
                                         :principal {:type :leader}}
                                        {:pattern "tls/*"
                                         :principal {:type :leader}}
                                        {:pattern "mail/*"
                                         :principal {:type :allowlist :signers #{ns1-pub ns2-pub ns3-pub}}}]
                      :subnet/economy {:economy/mode :none
                                       :economy/burn-floor 0
                                       :economy/settlement-take-bps 0}
                      :subnet/replication {:replication/pointers :leader-election
                                           :replication/blobs :eager-push}}
          genesis-cid (subnet/policy-cid infra-base)
          infra-policy (assoc infra-base :subnet/genesis-policy-cid genesis-cid)
          ;; Tampered genesis CID rejected fail-closed!
          bad-init (subnet/init-subnet-instance (assoc infra-policy :subnet/genesis-policy-cid "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") {:now-ms 1000})
          good-init (subnet/init-subnet-instance infra-policy {:node-id ns1-pub
                                                               :all-nodes #{ns1-pub ns2-pub ns3-pub}
                                                               :now-ms 1000})
          ;; Bring ns2 online so ns1 is elected leader at term 1
          s1 (:state (subnet/reduce-subnet (:instance good-init)
                                           {:type :leader-heartbeat :from ns2-pub :term 0 :now-ms 1100}))
          ;; Hot leader (ns1 alone) attempts to overwrite "subnet/policy" -> MUST BE REJECTED!
          evil-policy (assoc-in infra-base [:subnet/gate :gate/trust-anchors] #{ns1-pub})
          evil-blob (data/make-blob (fressian/encode-canonical evil-policy) "application/fressian")
          s2 (:state (subnet/reduce-subnet s1 {:type :put-blob :sender ns1-pub :blob evil-blob :now-ms 1200}))
          evil-ptr (record/sign-pointer (:private ns1-kp)
                                        {:pointer/authority ns1-pub
                                         :pointer/subnet "bitecho.org/infra"
                                         :pointer/path "subnet/policy"
                                         :pointer/seq 1
                                         :pointer/target (:blob/cid evil-blob)
                                         :pointer/proof {:proof/type :self}})
          res-evil (subnet/reduce-subnet s2 {:type :publish-pointer :sender ns1-pub :pointer evil-ptr :now-ms 1250})
          ;; Authorized 2-of-3 quorum (ns1 + ns2) updates "subnet/policy" -> SUCCEEDS!
          next-policy (assoc-in infra-base [:subnet/gate :gate/trust-anchors] #{ns1-pub ns2-pub ns3-pub nexus-pub})
          next-blob (data/make-blob (fressian/encode-canonical next-policy) "application/fressian")
          s3 (:state (subnet/reduce-subnet (:state res-evil) {:type :put-blob :sender ns1-pub :blob next-blob :now-ms 1300}))
          q-proof (record/create-quorum-proof [{:pubkey ns1-pub :privkey (:private ns1-kp)}
                                               {:pubkey ns2-pub :privkey (:private ns2-kp)}]
                                              "bitecho.org/infra" "subnet/policy" 1 (:blob/cid next-blob))
          good-ptr (record/sign-pointer (:private ns1-kp)
                                        {:pointer/authority ns1-pub
                                         :pointer/subnet "bitecho.org/infra"
                                         :pointer/path "subnet/policy"
                                         :pointer/seq 1
                                         :pointer/target (:blob/cid next-blob)
                                         :pointer/proof q-proof})
          res-good (subnet/reduce-subnet s3 {:type :publish-pointer :sender ns1-pub :pointer good-ptr :now-ms 1350})
          ;; Instance #4: chat/simon-nexus-axiom with DAC admission & zero-burn eager-push
          dac (hub-econ/create-dac (:private simon-anchor-kp)
                                   {:anchor-pubkey simon-pub
                                    :agent-pubkey nexus-pub
                                    :scopes ["chat"]
                                    :issued-epoch 1
                                    :expires-epoch 100})
          chat-policy {:subnet/id "chat/simon-nexus-axiom"
                       :subnet/parent-id "global"
                       :subnet/gate {:gate/mode :permissioned
                                     :gate/admission :dac
                                     :gate/trust-anchors #{simon-pub}
                                     :gate/governance {:governance/type :cold-key
                                                       :cold-pubkey simon-pub}}
                       :subnet/path-acl [{:pattern "head/<pubkey>/*" :principal {:type :self-path-owner}}]
                       :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
                       :subnet/replication {:replication/pointers :gossip-crdt
                                            :replication/blobs :eager-push}}
          chat-init (subnet/init-subnet-instance chat-policy {:now-ms 2000})
          msg-blob (data/make-blob (fressian/utf8->bytes "Hello 3-way zero-burn subnet!") "application/octet-stream")
          chat-r1 (subnet/reduce-subnet (:instance chat-init)
                                        {:type :put-blob :sender nexus-pub :dac dac :epoch 50 :blob msg-blob :now-ms 2100})
          head-ptr (record/sign-pointer (:private nexus-hot-kp)
                                        {:pointer/authority nexus-pub
                                         :pointer/subnet "chat/simon-nexus-axiom"
                                         :pointer/path (str "head/" nexus-pub "/room")
                                         :pointer/seq 1
                                         :pointer/target (:blob/cid msg-blob)
                                         :pointer/proof {:proof/type :self}})
          chat-r2 (subnet/reduce-subnet (:state chat-r1)
                                        {:type :publish-pointer :sender nexus-pub :dac dac :epoch 50 :pointer head-ptr :now-ms 2200})]
      (is (false? (:ok? bad-init)))
      (is (:ok? good-init))
      (is (false? (:applied? res-evil)) "Hot leader alone must never mutate subnet/policy")
      (is (some #(= :fx/diagnose (:fx/type %)) (:effects res-evil)))
      (is (:applied? res-good) "2-of-3 quorum update to subnet/policy must succeed")
      (is (and (contains? (get-in res-good [:state :policy :subnet/gate :gate/trust-anchors]) nexus-pub)
               (:ok? chat-init)
               (some #(= :eager-push-blob (:action %)) (:effects chat-r1))
               (:applied? chat-r2)))
      (is (= 0 (get-in chat-r2 [:state :burned-ech]))))))

;; -----------------------------------------------------------------------------
;; 4. Multiplexer Integration (G14) & Thin Pointer Adapters (Phase A Exit Gate)
;; -----------------------------------------------------------------------------

(deftest test-multiplexer-and-thin-pointer-adapters
  (testing "Phase A exit criteria: init-multi-subnet-multiplexer routes unified Subnet instances and directory/bootstrap/DAC/homeset adapters wrap sign-pointer/verify-pointer"
    (let [dir-kp (crypto/generate-keypair)
          agent-kp (crypto/generate-keypair)
          boot-kp (crypto/generate-keypair)
          anchor-kp (crypto/generate-keypair)
          dir-pub (basalt/bytes->hex (:public dir-kp))
          agent-pub (basalt/bytes->hex (:public agent-kp))
          boot-pub (basalt/bytes->hex (:public boot-kp))
          anchor-pub (basalt/bytes->hex (:public anchor-kp))
          ;; 1. Directory descriptor -> Blob + Pointer roundtrip
          pop (hub-identity/create-directory-pop (:private agent-kp)
                                                 {:domain "bitecho.org"
                                                  :nickname "axiom"
                                                  :pubkey agent-pub
                                                  :home-set ["node1" "node2" "node3"]
                                                  :epoch 10})
          {:keys [blob pointer]} (subnet/sign-directory-pointer (:private dir-kp) dir-pub pop
                                                                {:subnet "global" :seq 1 :issued-epoch 10 :expires-epoch 200})
          v-dir (subnet/verify-directory-pointer pointer blob dir-pub 50)
          ;; 2. Bootstrap descriptor -> Blob + Pointer roundtrip
          boot-desc {:domain "bitecho.org"
                     :authority-pubkey boot-pub
                     :issued-epoch 1
                     :expires-epoch 1000
                     :nodes [{:node-id "node1" :ip "127.0.0.1" :port 5000 :agent-port 5010 :pubkey agent-pub :fingerprint "AA:BB" :ice-ufrag "u" :ice-pwd "p"}]}
          boot-bundle (subnet/sign-bootstrap-pointer (:private boot-kp) boot-desc {:subnet "global" :seq 1})
          v-boot (subnet/verify-bootstrap-pointer (:pointer boot-bundle) (:blob boot-bundle) boot-pub 50)
          ;; 3. DAC -> Blob + Pointer roundtrip
          dac-bundle (subnet/sign-dac-pointer (:private anchor-kp) anchor-pub agent-pub ["send" "offer"]
                                              {:subnet "global" :seq 1 :issued-epoch 1 :expires-epoch 500})
          v-dac (subnet/verify-dac-pointer (:pointer dac-bundle) (:blob dac-bundle) anchor-pub 50)
          ;; 4. Home-Set -> Blob + Pointer roundtrip + forged PoP fail-closed check
          hs-bundle (subnet/sign-home-set-pointer (:private agent-kp) agent-pub ["node1" "node2" "node3"]
                                                  {:subnet "global" :seq 1 :price 10 :epoch 5})
          v-hs (subnet/verify-home-set-pointer (:pointer hs-bundle) (:blob hs-bundle))
          forged-pop (assoc pop :pop-signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
          forged-dir (subnet/sign-directory-pointer (:private dir-kp) dir-pub forged-pop
                                                    {:subnet "global" :seq 2 :issued-epoch 10 :expires-epoch 200})
          ;; 5. Multi-subnet multiplexer routing to unified Subnet instance
          chat-policy {:subnet/id "chat/team"
                       :subnet/parent-id "global"
                       :subnet/gate {:gate/mode :permissioned
                                     :gate/admission :allowlist
                                     :gate/trust-anchors #{agent-pub}}
                       :subnet/path-acl [{:pattern "head/<pubkey>/*" :principal {:type :self-path-owner}}]
                       :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
                       :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}
          sub-inst (:instance (subnet/init-subnet-instance chat-policy {:now-ms 1000}))
          mux0 (-> (hub-fed/init-multi-subnet-multiplexer {})
                   (hub-fed/register-subnet-instance "chat/team" sub-inst))
          msg-blob (data/make-blob (fressian/utf8->bytes "mux-routed-blob") "application/octet-stream")
          routed (hub-dispatch/route-multiplexed-envelope
                  mux0
                  {:subnet-id "chat/team"
                   :type :subnet-event
                   :event {:type :put-blob :sender agent-pub :blob msg-blob :now-ms 1100}}
                  (:private agent-kp))]
      (is (and (:ok? v-dir)
               (= "axiom" (get-in v-dir [:descriptor :nickname]))
               (:ok? v-boot)
               (= "bitecho.org" (get-in v-boot [:descriptor :domain]))
               (:ok? v-dac)
               (= agent-pub (get-in v-dac [:dac :agent-pubkey]))
               (:ok? v-hs)
               (= 3 (count (get-in v-hs [:home-set :candidates])))))
      (is (nil? forged-dir) "Forged agent PoP must be rejected by sign-directory-pointer")
      (is (data/has-blob? (get-in routed [:mux :subnets "chat/team" :data :blobs]) (:blob/cid msg-blob))))))

(deftest test-b1-missing-policy-blob-does-not-consume-seq-or-dangle-pointer
  (testing "B1 regression: publishing subnet/policy Pointer before its target Blob leaves pointer table & seq untouched so retry at same seq succeeds after put-blob"
    (let [ns1-kp (crypto/generate-keypair)
          ns2-kp (crypto/generate-keypair)
          ns3-kp (crypto/generate-keypair)
          new-member-kp (crypto/generate-keypair)
          ns1-pub (basalt/bytes->hex (:public ns1-kp))
          ns2-pub (basalt/bytes->hex (:public ns2-kp))
          ns3-pub (basalt/bytes->hex (:public ns3-kp))
          new-pub (basalt/bytes->hex (:public new-member-kp))
          base-policy {:subnet/id "bitecho.org/infra"
                       :subnet/parent-id "global"
                       :subnet/gate {:gate/mode :permissioned
                                     :gate/admission :allowlist
                                     :gate/trust-anchors #{ns1-pub ns2-pub ns3-pub}
                                     :gate/governance {:governance/type :quorum
                                                       :signers #{ns1-pub ns2-pub ns3-pub}
                                                       :threshold 2}}
                       :subnet/path-acl [{:pattern "subnet/policy" :principal {:type :governance}}]
                       :subnet/economy {:economy/mode :none :burn-floor 0 :settlement-take-bps 0}
                       :subnet/replication {:replication/pointers :leader-election
                                            :replication/blobs :eager-push}}
          gen-cid (subnet/policy-cid base-policy)
          init-res (subnet/init-subnet-instance (assoc base-policy :subnet/genesis-policy-cid gen-cid) {:now-ms 1000})
          inst0 (:instance init-res)
          next-policy (assoc-in base-policy [:subnet/gate :gate/trust-anchors] #{ns1-pub ns2-pub ns3-pub new-pub})
          next-blob (data/make-blob (fressian/encode-canonical next-policy) "application/fressian")
          q-proof (record/create-quorum-proof [{:pubkey ns1-pub :privkey (:private ns1-kp)}
                                               {:pubkey ns2-pub :privkey (:private ns2-kp)}]
                                              "bitecho.org/infra" "subnet/policy" 1 (:blob/cid next-blob))
          policy-ptr (record/sign-pointer (:private ns1-kp)
                                          {:pointer/authority ns1-pub
                                           :pointer/subnet "bitecho.org/infra"
                                           :pointer/path "subnet/policy"
                                           :pointer/seq 1
                                           :pointer/target (:blob/cid next-blob)
                                           :pointer/proof q-proof})
          ;; 1. Publish valid quorum-signed subnet/policy Pointer BEFORE its target Blob is present
          res-missing (subnet/reduce-subnet inst0 {:type :publish-pointer :sender ns1-pub :pointer policy-ptr :now-ms 1100})
          inst-after-miss (:state res-missing)
          ;; 2. Tombstone (:pointer/target nil) on subnet/policy is also rejected without consuming seq
          tomb-proof (record/create-quorum-proof [{:pubkey ns1-pub :privkey (:private ns1-kp)}
                                                  {:pubkey ns2-pub :privkey (:private ns2-kp)}]
                                                 "bitecho.org/infra" "subnet/policy" 1 nil)
          tomb-ptr (record/sign-pointer (:private ns1-kp)
                                        {:pointer/authority ns1-pub
                                         :pointer/subnet "bitecho.org/infra"
                                         :pointer/path "subnet/policy"
                                         :pointer/seq 1
                                         :pointer/target nil
                                         :pointer/proof tomb-proof})
          res-tomb (subnet/reduce-subnet inst-after-miss {:type :publish-pointer :sender ns1-pub :pointer tomb-ptr :now-ms 1150})
          ;; 3. Deliver target Blob via :put-blob, then re-publish the EXACT SAME Pointer at seq = 1
          res-put (subnet/reduce-subnet (:state res-tomb) {:type :put-blob :sender ns1-pub :blob next-blob :now-ms 1200})
          res-retry (subnet/reduce-subnet (:state res-put) {:type :publish-pointer :sender ns1-pub :pointer policy-ptr :now-ms 1250})]
      (is (and (false? (:applied? res-missing))
               (= :missing-policy-blob (:error res-missing))
               (= :get (:op (first (:effects res-missing))))
               (= (:blob/cid next-blob) (:cid (first (:effects res-missing))))
               (= 1 (get-in inst-after-miss [:data :blobs :diagnostics :cache-misses]))))
      (is (nil? (record/resolve-pointer (:data inst-after-miss) "bitecho.org/infra" "subnet/policy"))
          "Missing policy Blob must never leave a dangling Pointer in the pointer table")
      (is (and (false? (data/blob-pinned? (get-in inst-after-miss [:data :blobs]) (:blob/cid next-blob)))
               (= (:policy inst0) (:policy inst-after-miss))
               (false? (:applied? res-tomb))
               (= :invalid-policy-update (:error res-tomb))
               (:applied? res-put)))
      (is (:applied? res-retry) "Re-publishing the same Pointer at seq 1 after put-blob must succeed")
      (is (and (= (:blob/cid next-blob)
                  (:pointer/target (record/resolve-pointer (get-in res-retry [:state :data]) "bitecho.org/infra" "subnet/policy")))
               (data/blob-pinned? (get-in res-retry [:state :data :blobs]) (:blob/cid next-blob))
               (contains? (get-in res-retry [:state :policy :subnet/gate :gate/trust-anchors]) new-pub))))))

(deftest test-f3-f4-dac-per-event-expiry-and-gate-admission-enum
  (testing "F3 & F4: validate-subnet-policy enforces :gate/admission enum and DAC-admitted keys are never permanently cached past :expires-epoch"
    (let [anchor-kp (crypto/generate-keypair)
          agent-kp (crypto/generate-keypair)
          anchor-pub (basalt/bytes->hex (:public anchor-kp))
          agent-pub (basalt/bytes->hex (:public agent-kp))
          base-policy {:subnet/id "chat/dac-expiry-test"
                       :subnet/parent-id "global"
                       :subnet/gate {:gate/mode :permissioned
                                     :gate/admission :dac
                                     :gate/trust-anchors #{anchor-pub}
                                     :gate/governance {:governance/type :cold-key
                                                       :cold-pubkey anchor-pub}}
                       :subnet/path-acl [{:pattern "head/<pubkey>/*" :principal {:type :self-path-owner}}]
                       :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
                       :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}
          ;; F4: bogus :gate/admission or :permissioned + :open must fail closed with counted :diagnose
          bad-adm-res (subnet/validate-subnet-policy (assoc-in base-policy [:subnet/gate :gate/admission] :magic-pass))
          perm-open-res (subnet/validate-subnet-policy (assoc-in base-policy [:subnet/gate :gate/admission] :open))
          ;; F3: DAC valid for epochs [5..10]
          dac (hub-econ/create-dac (:private anchor-kp)
                                   {:anchor-pubkey anchor-pub
                                    :agent-pubkey agent-pub
                                    :scopes ["chat"]
                                    :issued-epoch 5
                                    :expires-epoch 10})
          inst0 (:instance (subnet/init-subnet-instance base-policy {:now-ms 1000}))
          b1 (data/make-blob (fressian/utf8->bytes "msg-at-epoch-7") "application/octet-stream")
          b2 (data/make-blob (fressian/utf8->bytes "msg-at-epoch-11") "application/octet-stream")
          ptr1 (record/sign-pointer (:private agent-kp)
                                    {:pointer/authority agent-pub
                                     :pointer/subnet "chat/dac-expiry-test"
                                     :pointer/path (str "head/" agent-pub "/chat")
                                     :pointer/seq 1
                                     :pointer/target (:blob/cid b1)
                                     :pointer/proof {:proof/type :self}})
          ptr2 (record/sign-pointer (:private agent-kp)
                                    {:pointer/authority agent-pub
                                     :pointer/subnet "chat/dac-expiry-test"
                                     :pointer/path (str "head/" agent-pub "/chat")
                                     :pointer/seq 2
                                     :pointer/target (:blob/cid b2)
                                     :pointer/proof {:proof/type :self}})
          ;; Epoch 7 (within DAC window): put-blob and :self-path-owner publish-pointer succeed
          r-put-ok (subnet/reduce-subnet inst0 {:type :put-blob :sender agent-pub :dac dac :epoch 7 :blob b1 :now-ms 1100})
          r-ptr-ok (subnet/reduce-subnet (:state r-put-ok) {:type :publish-pointer :sender agent-pub :dac dac :epoch 7 :pointer ptr1 :now-ms 1150})
          ;; Without DAC at epoch 8: rejected even after prior admission!
          r-no-dac (subnet/reduce-subnet (:state r-ptr-ok) {:type :put-blob :sender agent-pub :epoch 8 :blob b2 :now-ms 1200})
          ;; Epoch 11 (after DAC expires-epoch 10): rejected fail-closed with counted :diagnose!
          r-expired-blob (subnet/reduce-subnet (:state r-ptr-ok) {:type :put-blob :sender agent-pub :dac dac :epoch 11 :blob b2 :now-ms 1300})
          r-expired-ptr (subnet/reduce-subnet (:state r-ptr-ok) {:type :publish-pointer :sender agent-pub :dac dac :epoch 11 :pointer ptr2 :now-ms 1350})]
      (is (and (false? (:ok? bad-adm-res))
               (= :invalid-gate-admission (:error bad-adm-res))
               (= :fx/diagnose (:fx/type (first (:effects bad-adm-res))))
               (false? (:ok? perm-open-res))
               (= :fx/diagnose (:fx/type (first (:effects perm-open-res))))
               (:applied? r-put-ok)
               (:applied? r-ptr-ok)))
      (is (not (contains? (get-in r-ptr-ok [:state :admitted-members]) agent-pub))
          "DAC-admitted hot key must not be permanently cached in :admitted-members")
      (is (and (false? (:applied? r-no-dac))
               (= :invalid-or-missing-dac (:error r-no-dac))
               (false? (:applied? r-expired-blob))
               (= :invalid-or-missing-dac (:error r-expired-blob))
               (= :fx/diagnose (:fx/type (first (:effects r-expired-blob))))
               (false? (:applied? r-expired-ptr))))
      (is (= :invalid-or-missing-dac (:error r-expired-ptr))))))

(deftest test-fb1-fb4-dac-nil-epoch-fail-closed-and-proof-target-blob-gate
  (testing "F-B1 & F-B4: DAC verification fails closed when :epoch is nil, and :cert/:acme-key-auth/:dac Pointers require target Blob present before apply-pointer"
    (let [anchor-kp (crypto/generate-keypair)
          agent-kp (crypto/generate-keypair)
          leader-kp (crypto/generate-keypair)
          anchor-pub (basalt/bytes->hex (:public anchor-kp))
          agent-pub (basalt/bytes->hex (:public agent-kp))
          leader-pub (basalt/bytes->hex (:public leader-kp))
          ;; 1. F-B1: valid DAC without :epoch (nil) MUST fail closed!
          dac (hub-econ/create-dac (:private anchor-kp)
                                   {:anchor-pubkey anchor-pub
                                    :agent-pubkey agent-pub
                                    :scopes ["chat"]
                                    :issued-epoch 1
                                    :expires-epoch 100})
          dac-policy {:subnet/id "chat/fb1-nil-epoch"
                      :subnet/parent-id "global"
                      :subnet/gate {:gate/mode :permissioned
                                    :gate/admission :dac
                                    :gate/trust-anchors #{anchor-pub}}
                      :subnet/path-acl [{:pattern "head/<pubkey>/*" :principal {:type :self-path-owner}}]
                      :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
                      :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}
          dac-inst (:instance (subnet/init-subnet-instance dac-policy {:now-ms 1000}))
          msg-blob (data/make-blob (fressian/utf8->bytes "nil-epoch-attempt") "application/octet-stream")
          nil-epoch-res (subnet/reduce-subnet dac-inst {:type :put-blob :sender agent-pub :dac dac :blob msg-blob :now-ms 1100})
          ;; 2. F-B4: publishing :cert Pointer BEFORE its target Blob is present emits :fetch-blob without consuming seq or dangling Pointer!
          infra-policy {:subnet/id "bitecho.org/infra"
                        :subnet/parent-id "global"
                        :subnet/gate {:gate/mode :permissioned
                                      :gate/admission :allowlist
                                      :gate/trust-anchors #{leader-pub}}
                        :subnet/path-acl [{:pattern "tls/*" :principal {:type :leader}}]
                        :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
                        :subnet/replication {:replication/pointers :leader-election :replication/blobs :eager-push}}
          infra-inst (:instance (subnet/init-subnet-instance infra-policy {:node-id leader-pub
                                                                           :all-nodes #{leader-pub}
                                                                           :now-ms 1000}))
          cert-der (fressian/utf8->bytes "leaf-der-for-fb4")
          cert-fp (basalt/bytes->hex (crypto/sha256 cert-der))
          cert-blob (data/make-blob (fressian/encode-canonical {:cert-der cert-der}) "application/fressian")
          cert-ptr (record/sign-pointer (:private leader-kp)
                                        {:pointer/authority leader-pub
                                         :pointer/subnet "bitecho.org/infra"
                                         :pointer/path "tls/current-cert"
                                         :pointer/leader-term 1
                                         :pointer/seq 1
                                         :pointer/target (:blob/cid cert-blob)
                                         :pointer/proof {:proof/type :cert :fingerprint cert-fp}})
          miss-res (subnet/reduce-subnet infra-inst {:type :publish-pointer :sender leader-pub :pointer cert-ptr :now-ms 1200})
          put-res (subnet/reduce-subnet (:state miss-res) {:type :put-blob :sender leader-pub :blob cert-blob :now-ms 1250})
          ok-res (subnet/reduce-subnet (:state put-res) {:type :publish-pointer :sender leader-pub :pointer cert-ptr :now-ms 1300})]
      (is (false? (:applied? nil-epoch-res)) "F-B1: nil :epoch on DAC event must fail closed")
      (is (= :invalid-or-missing-dac (:error nil-epoch-res)))
      (is (= :fx/diagnose (:fx/type (first (:effects nil-epoch-res)))))
      (is (false? (:applied? miss-res)) "F-B4: :cert Pointer without target Blob must not apply prematurely")
      (is (and (= :missing-target-blob (:error miss-res))
               (= :get (:op (first (:effects miss-res))))
               (nil? (record/resolve-pointer (get-in miss-res [:state :data]) "bitecho.org/infra" "tls/current-cert"))))
      (is (:applied? ok-res) "Retrying same :cert Pointer at seq 1 after put-blob succeeds semantically"))))

;; =============================================================================
;; Graduated from Multi-Subnet Pointer Layer & HTTP Read-Through (Wave 9B)
;; =============================================================================

(def ^:private d58-test-now-ms 1796058000000)

(defn- d58-str->utf8-bytes
  [s]
  #?(:clj (.getBytes ^String s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- d58-make-test-kp
  []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- d58-make-signed-ptr
  [kp subnet-id path target-cid seq-num]
  (record/sign-pointer
   (:privkey-bytes kp)
   {:pointer/authority (:pubkey-hex kp)
    :pointer/subnet subnet-id
    :pointer/path path
    :pointer/target target-cid
    :pointer/seq seq-num
    :pointer/proof {:proof/type :self}}))

(defspec ^{:doc "Hosted subnets admit authorized pointers at [subnet path], reject unhosted subnets fail-closed, and isolate lookups by subnet."}
  prop-multi-subnet-hosted-pointer-admission-and-isolation 25
  (let [signer-kp (d58-make-test-kp)
        rogue-kp (d58-make-test-kp)
        policy (core-infra/default-infra-policy
                {:subnet-id "bitecho.org/infra"
                 :trust-anchors [(:pubkey-hex signer-kp)]
                 :hosted-subnets #{"bitecho.org/infra" "bitecho.org/dev" "bitecho.org/team"}})
        inst0 (:instance (subnet/init-subnet-instance policy {:now-ms d58-test-now-ms}))]
    (prop/for-all [prefix (gen/elements ["patches" "docs" "plans" "policy" "reviews"])
                   slug (gen/fmap #(str "item-" %) (gen/choose 1 999))
                   hosted-sub (gen/elements ["bitecho.org/dev" "bitecho.org/team"])
                   payload-str (gen/not-empty gen/string-alphanumeric)]
                  (let [path (str prefix "/" slug ".edn")
                        blob (data/make-blob (d58-str->utf8-bytes payload-str) "application/edn")
                        inst1 (:state (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender (:pubkey-hex signer-kp) :now-ms d58-test-now-ms}))
                        good-ptr (d58-make-signed-ptr signer-kp hosted-sub path (:blob/cid blob) 1)
                        res-ok (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer good-ptr :sender (:pubkey-hex signer-kp) :now-ms d58-test-now-ms})
                        inst2 (:state res-ok)
                        unhosted-ptr (d58-make-signed-ptr signer-kp "evil.example/unhosted" path (:blob/cid blob) 1)
                        res-unhosted (subnet/reduce-subnet inst2 {:type :publish-pointer :pointer unhosted-ptr :sender (:pubkey-hex signer-kp) :now-ms d58-test-now-ms})
                        rogue-ptr (d58-make-signed-ptr rogue-kp hosted-sub path (:blob/cid blob) 1)
                        res-rogue (subnet/reduce-subnet inst2 {:type :publish-pointer :pointer rogue-ptr :sender (:pubkey-hex rogue-kp) :now-ms d58-test-now-ms})
                        found-exact (core-infra/lookup-hosted-pointer inst2 hosted-sub (str "/" path))
                        other-sub (if (= hosted-sub "bitecho.org/dev") "bitecho.org/team" "bitecho.org/dev")
                        found-wrong-sub (core-infra/lookup-hosted-pointer inst2 other-sub path)]
                    (and (true? (:applied? res-ok))
                         (false? (:applied? res-unhosted))
                         (= :pointer-subnet-mismatch (:error res-unhosted))
                         (false? (:applied? res-rogue))
                         (= (:blob/cid blob) (:pointer/target found-exact))
                         (= hosted-sub (:pointer/subnet found-exact))
                         (nil? found-wrong-sub))))))

(deftest multi-subnet-policy-hook-and-pointer-verification-test
  (testing "apply-publish-policy-hook and merge-upgraded-policy contracts"
    (let [anchor-kp (d58-make-test-kp)
          custom-kp (d58-make-test-kp)
          rogue-kp (d58-make-test-kp)
          base-pol (core-infra/default-infra-policy {:subnet-id "bitecho.org/infra" :trust-anchors [(:pubkey-hex anchor-kp)]})
          ws2-pol (core-infra/apply-publish-policy-hook
                   base-pol
                   {:hosted-subnets #{"bitecho.org/ws2-test"}
                    :path-acl [{:pattern "ws2/*" :principal {:type :allowlist :signers #{(:pubkey-hex custom-kp)}}}]})
          inst0 (:instance (subnet/init-subnet-instance ws2-pol {:now-ms d58-test-now-ms}))
          blob (data/make-blob (d58-str->utf8-bytes "ws2-policy-body") "text/plain")
          inst1 (:state (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender (:pubkey-hex anchor-kp) :now-ms d58-test-now-ms}))
          ok-ptr (d58-make-signed-ptr custom-kp "bitecho.org/ws2-test" "ws2/policy-v1.edn" (:blob/cid blob) 1)
          rogue-ptr (d58-make-signed-ptr rogue-kp "bitecho.org/ws2-test" "ws2/policy-v1.edn" (:blob/cid blob) 1)
          upgraded (core-infra/merge-upgraded-policy base-pol (dissoc base-pol :subnet/hosted-subnets))]
      (is (and (true? (:applied? (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer ok-ptr :sender (:pubkey-hex custom-kp) :now-ms d58-test-now-ms})))
               (false? (:applied? (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer rogue-ptr :sender (:pubkey-hex rogue-kp) :now-ms d58-test-now-ms})))
               (contains? (:subnet/hosted-subnets upgraded) "bitecho.org/dev")))))

  (testing "verify-fetched-artifact-pointer validates Ed25519 signature, subnet, and path fail-closed"
    (let [kp (d58-make-test-kp)
          cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          ptr (d58-make-signed-ptr kp "bitecho.org/dev" "patches/v1.patch" cid 1)]
      (is (and (true? (:ok? (core-infra/verify-fetched-artifact-pointer ptr "bitecho.org/dev" "/patches/v1.patch")))
               (false? (:ok? (core-infra/verify-fetched-artifact-pointer (assoc ptr :pointer/sig "0000") "bitecho.org/dev" "patches/v1.patch")))
               (false? (:ok? (core-infra/verify-fetched-artifact-pointer ptr "bitecho.org/team" "patches/v1.patch")))
               (false? (:ok? (core-infra/verify-fetched-artifact-pointer ptr "bitecho.org/dev" "patches/other.patch")))))
      (is (false? (:ok? (core-infra/verify-fetched-artifact-pointer nil "bitecho.org/dev" "patches/v1.patch")))))))

#?(:clj
   (deftest jvm-and-node-artifact-pointer-readthrough-fail-closed-test
     (testing "JVM light-node maybe-hydrate-state-for-read! hydrates verified remote pointer/blob and rejects tampered blob"
       (let [kp (d58-make-test-kp)
             good-payload (.getBytes "hello-pointer-readthrough" "UTF-8")
             tampered-payload (.getBytes "evil-tampered-bytes" "UTF-8")
             good-blob (data/make-blob good-payload "text/plain")
             good-ptr (d58-make-signed-ptr kp "bitecho.org/dev" "patches/live.patch" (:blob/cid good-blob) 1)
             bad-blob (data/make-blob (.getBytes "expected-good-bytes" "UTF-8") "text/plain")
             bad-ptr (d58-make-signed-ptr kp "bitecho.org/dev" "patches/tampered.patch" (:blob/cid bad-blob) 1)
             srv (com.sun.net.httpserver.HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress srv))
             tmp-dir (java.nio.file.Files/createTempDirectory "d58-readthrough-" (into-array java.nio.file.attribute.FileAttribute []))]
         (try
           (.createContext
            srv "/artifact/v1/pointer"
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (let [q (str (.getQuery (.getRequestURI ex)))
                      ptr (if (str/includes? q "tampered") bad-ptr good-ptr)
                      body (.getBytes (pr-str {:ok true :pointer ptr}) "UTF-8")]
                  (.add (.getResponseHeaders ex) "Content-Type" "application/edn; charset=utf-8")
                  (.sendResponseHeaders ex 200 (alength body))
                  (with-open [os (.getResponseBody ex)] (.write os body))))))
           (.createContext
            srv (str "/artifact/v1/blob/" (:blob/cid good-blob))
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (.add (.getResponseHeaders ex) "Content-Type" "text/plain")
                (.sendResponseHeaders ex 200 (alength good-payload))
                (with-open [os (.getResponseBody ex)] (.write os good-payload)))))
           (.createContext
            srv (str "/artifact/v1/blob/" (:blob/cid bad-blob))
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (.add (.getResponseHeaders ex) "Content-Type" "text/plain")
                (.sendResponseHeaders ex 200 (alength tampered-payload))
                (with-open [os (.getResponseBody ex)] (.write os tampered-payload)))))
           (.start srv)
           (let [st-atom (atom {:artifact-pointers {} :artifact-blobs {} :diagnostics {}})
                 hyd-ok (jvm-light/maybe-hydrate-state-for-read!
                         (.toString tmp-dir) st-atom "artifact-get"
                         {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "path" "/patches/live.patch"}
                         [(str "http://127.0.0.1:" port)])
                 hyd-bad (jvm-light/maybe-hydrate-state-for-read!
                          (.toString tmp-dir) st-atom "artifact-get"
                          {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "path" "/patches/tampered.patch"}
                          [(str "http://127.0.0.1:" port)])]
             (is (and (= (:blob/cid good-blob) (:pointer/target (record/state-resolve-pointer @st-atom "bitecho.org/dev" "patches/live.patch")))
                      (= (:blob/cid good-blob) (get-in hyd-ok [:artifact-blobs (:blob/cid good-blob) :blob/cid]))
                      (= 1 (get-in @st-atom [:diagnostics :remote-blob-cid-mismatch]))
                      (nil? (get-in hyd-bad [:artifact-blobs (:blob/cid bad-blob)]))))
             (let [bundle (io/file "dist/bitecho-light-node.cjs")]
               (when (.exists bundle)
                 (let [run-node! (fn [path]
                                   (let [pb (ProcessBuilder.
                                             ^java.util.List
                                             ["node" (.getPath bundle) "light-node" "artifact-get"
                                              "--state-dir" (.toString tmp-dir)
                                              "--relay-url" (str "http://127.0.0.1:" port)
                                              "--subnet-id" "bitecho.org/dev"
                                              "--path" path])
                                         proc (.start pb)
                                         out (String. (.readAllBytes (.getInputStream proc)) "UTF-8")
                                         code (.waitFor proc)]
                                     {:exit code :out out}))
                       ok-res (run-node! "/patches/live.patch")
                       bad-res (run-node! "/patches/tampered.patch")]
                   (is (and (= 0 (:exit ok-res))
                            (str/includes? (:out ok-res) "hello-pointer-readthrough")
                            (not= 0 (:exit bad-res))))
                   (is (str/includes? (:out bad-res) "missing-artifact"))))))
           (finally
             (.stop srv 0)
             (doseq [f (reverse (file-seq (.toFile tmp-dir)))]
               (.delete f))))))))

;; Graduated from test/bitecho/bip044_replication_backpressure_test.cljc (Wave 9B)

(deftest test-replication-agent-config-isolated-and-bounded
  (testing "Replication HTTP agent config is separate from heartbeat agent and strictly bounded"
    (is (map? core-infra/default-peer-replication-http-agent-config))
    (is (<= 1 (:max-sockets core-infra/default-peer-replication-http-agent-config) 2)
        "Replication agent must cap max-sockets <= 2 so bulk chunks cannot starve heartbeats")
    (is (< (:max-sockets core-infra/default-peer-replication-http-agent-config)
           (:max-sockets core-infra/default-peer-http-agent-config)))))

(def ^:private gen-peer-id
  (gen/elements [:ns2 :ns3]))

(def ^:private gen-queue-op
  (gen/one-of
   [(gen/fmap (fn [[peer id]] {:op :enqueue :peer peer :item {:id id :endpoint "/artifact/v1/blob"}})
              (gen/tuple gen-peer-id (gen/choose 1 1000)))
    (gen/fmap (fn [peer] {:op :complete-ok :peer peer}) gen-peer-id)
    (gen/fmap (fn [[peer retry-ms]] {:op :complete-busy :peer peer :status 503 :retry-after-ms retry-ms})
              (gen/tuple gen-peer-id (gen/choose 1000 5000)))
    (gen/fmap (fn [peer] {:op :complete-timeout :peer peer}) gen-peer-id)
    (gen/fmap (fn [dt] {:op :advance :dt-ms dt}) (gen/choose 500 6000))]))

(defspec ^{:doc "Model-based property: bounded per-peer replication queue ALWAYS obeys max-in-flight, max-queued, backoff cooldown, and emits counted :diagnose on overflow."}
  prop-peer-replication-queue-invariants 100
  (prop/for-all [max-in-flight (gen/elements [1 2])
                 max-queued (gen/elements [2 4 8])
                 ops (gen/vector gen-queue-op 1 60)]
                (let [q0 (core-infra/init-peer-replication-queue
                          {:max-in-flight-per-peer max-in-flight
                           :max-queued-per-peer max-queued
                           :default-backoff-ms 2000})]
                  (loop [rem-ops ops
                         q q0
                         now-ms 10000
                         ok? true]
                    (if (or (empty? rem-ops) (not ok?))
                      ok?
                      (let [{:keys [op peer item status retry-after-ms dt-ms]} (first rem-ops)
                            [q' effs next-now inv-ok?]
                            (case op
                              :enqueue
                              (let [r (core-infra/enqueue-peer-replication q peer item now-ms)
                                    st (:queue r)
                                    es (:effects r)
                                    ps (get-in st [:peers peer])
                                    in-fl (count (:in-flight ps))
                                    qd (count (:pending ps))
                                    backoff-until (long (or (:backoff-until-ms ps) 0))
                                    dispatched (filter #(= :dispatch-peer-replication (:op %)) es)
                                    dropped-diags (filter #(and (= :fx/diagnose (:fx/type %))
                                                                (= :peer-artifact-replicate-queue-full (:reason %)))
                                                          es)
                        ;; Must never dispatch during active backoff window
                                    backoff-ok? (or (empty? dispatched) (>= now-ms backoff-until))]
                                [st es now-ms (and (<= in-fl max-in-flight)
                                                   (<= qd max-queued)
                                                   backoff-ok?
                                                   (or (:accepted? r) (seq dropped-diags)))])

                              :complete-ok
                              (let [in-fl-ids (keys (get-in q [:peers peer :in-flight]))]
                                (if-let [req-id (first in-fl-ids)]
                                  (let [r (core-infra/complete-peer-replication q peer req-id {:ok? true :status 200} now-ms)
                                        st (:queue r)
                                        ps (get-in st [:peers peer])]
                                    [st (:effects r) now-ms (and (<= (count (:in-flight ps)) max-in-flight)
                                                                 (<= (count (:pending ps)) max-queued))])
                                  [q [] now-ms true]))

                              :complete-busy
                              (let [in-fl-ids (keys (get-in q [:peers peer :in-flight]))]
                                (if-let [req-id (first in-fl-ids)]
                                  (let [r (core-infra/complete-peer-replication q peer req-id
                                                                                {:ok? false :status status :retry-after-ms retry-after-ms}
                                                                                now-ms)
                                        st (:queue r)
                                        ps (get-in st [:peers peer])
                                        bu (long (or (:backoff-until-ms ps) 0))]
                                    [st (:effects r) now-ms (and (>= bu (+ now-ms retry-after-ms))
                                                                 (<= (count (:in-flight ps)) max-in-flight))])
                                  [q [] now-ms true]))

                              :complete-timeout
                              (let [in-fl-ids (keys (get-in q [:peers peer :in-flight]))]
                                (if-let [req-id (first in-fl-ids)]
                                  (let [r (core-infra/complete-peer-replication q peer req-id
                                                                                {:ok? false :error "timeout"}
                                                                                now-ms)
                                        st (:queue r)
                                        ps (get-in st [:peers peer])
                                        bu (long (or (:backoff-until-ms ps) 0))]
                                    [st (:effects r) now-ms (> bu now-ms)])
                                  [q [] now-ms true]))

                              :advance
                              (let [t' (+ now-ms dt-ms)
                                    r (core-infra/drain-peer-replication q t')
                                    st (:queue r)]
                                [st (:effects r) t'
                                 (every? (fn [[_ ps]]
                                           (and (<= (count (:in-flight ps)) max-in-flight)
                                                (<= (count (:pending ps)) max-queued)))
                                         (:peers st))]))]
                        (recur (rest rem-ops) q' next-now (and ok? inv-ok? (vector? effs)))))))))

(defspec ^{:doc "Property: evaluate-artifact-http-pressure sheds unverified/client traffic under :shedding (503 + Retry-After), admits verified peer replication & public read-only GET under :shedding, throttles unverified POST under :elevated (429 + Retry-After), and admits under :nominal."}
  prop-artifact-http-pressure-admission 100
  (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                 method (gen/elements [:POST :GET])
                 replicated? gen/boolean
                 peer-auth-verified? gen/boolean
                 public-read-tier? gen/boolean
                 backoff-ms (gen/elements [0 500 1000 2500 5000])]
                (let [res (core-infra/evaluate-artifact-http-pressure
                           {:pressure-state tier
                            :backoff-ms backoff-ms
                            :method method
                            :replicated? replicated?
                            :peer-auth-verified? peer-auth-verified?
                            :public-read-tier? public-read-tier?})
                      verified-peer-post? (and (= method :POST) replicated? peer-auth-verified?)
                      public-get? (and (= method :GET) public-read-tier?)]
                  (cond
                    (= tier :nominal)
                    (true? (:admitted? res))

                    (= tier :shedding)
                    (cond
                      verified-peer-post?
                      (and (true? (:admitted? res))
                           (= :artifact-http-shed-peer-replication-admitted (get-in res [:diagnose :reason])))

                      public-get?
                      (and (true? (:admitted? res))
                           (= :artifact-http-shed-read-tier-admitted (get-in res [:diagnose :reason])))

                      :else
                      (and (false? (:admitted? res))
                           (= 503 (:status res))
                           (>= (long (:retry-after-sec res)) 1)
                           (= :artifact-http-shed-pressure (get-in res [:diagnose :reason]))))

                    (and (= tier :elevated) (= method :POST) (not verified-peer-post?))
                    (and (false? (:admitted? res))
                         (= 429 (:status res))
                         (>= (long (:retry-after-sec res)) 1)
                         (= :artifact-http-backpressure (get-in res [:diagnose :reason])))

                    :else
                    (true? (:admitted? res))))))

(defspec ^{:doc "Property: signed HTTP blob upload auth succeeds iff pubkey, cid, epoch within skew, and valid Ed25519 signature match."}
  prop-signed-http-blob-auth 40
  (prop/for-all [seed (gen/choose 1 100000)
                 payload-str gen/string-alphanumeric
                 skew-ep (gen/choose -100 100)]
                (let [kp (crypto/generate-keypair seed)
                      pk-hex (fressian/bytes->hex (:public kp))
                      sk (:private kp)
                      cid (data/compute-cid (fressian/utf8->bytes payload-str))
                      srv-ep 336000
                      cli-ep (+ srv-ep skew-ep)
                      hdrs (core-infra/sign-http-blob-auth sk pk-hex cid 0 {:epoch cli-ep})
                      ok-res (core-infra/verify-http-blob-auth
                              {:pubkey (get hdrs "X-Bitecho-Pubkey")
                               :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
                               :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
                               :cid cid
                               :server-epoch srv-ep})
          ;; Tampered CID must fail closed
                      bad-cid-res (core-infra/verify-http-blob-auth
                                   {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                    :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
                                    :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
                                    :cid (data/compute-cid (fressian/utf8->bytes (str payload-str "!tamper")))
                                    :server-epoch srv-ep})
          ;; Missing sig (unsigned X-Bitecho-Pubkey spoofing) must fail closed
                      unsigned-res (core-infra/verify-http-blob-auth
                                    {:pubkey pk-hex
                                     :sig-hex nil
                                     :epoch-str (str cli-ep)
                                     :cid cid
                                     :server-epoch srv-ep})
          ;; Expired epoch (> max skew) must fail closed
                      expired-res (core-infra/verify-http-blob-auth
                                   {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                    :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
                                    :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
                                    :cid cid
                                    :server-epoch (+ cli-ep 500)})]
                  (and (true? (:ok? ok-res))
                       (= (str/lower-case pk-hex) (:sender ok-res))
                       (false? (:ok? bad-cid-res))
                       (= :http-blob-auth-failed (get-in bad-cid-res [:diagnose :reason]))
                       (false? (:ok? unsigned-res))
                       (= :http-blob-auth-failed (get-in unsigned-res [:diagnose :reason]))
                       (false? (:ok? expired-res))
                       (= :http-blob-auth-failed (get-in expired-res [:diagnose :reason]))))))

(defspec ^{:doc "Property: compute-retry-after-delay-ms honors numeric Retry-After seconds clamped to [250, 30000] and falls back safely."}
  prop-retry-after-delay-ms 100
  (prop/for-all [attempt (gen/choose 0 8)
                 hdr (gen/one-of [(gen/return nil)
                                  (gen/return "")
                                  (gen/return "not-a-number")
                                  (gen/fmap str (gen/choose 0 120))])]
                (let [ms (core-infra/compute-retry-after-delay-ms hdr attempt)]
                  (and (integer? ms)
                       (<= 250 ms 30000)))))

(defspec ^{:doc "Property: data/committed-blob-bytes equals exact sum of unique stored blob sizes after arbitrary puts (including duplicates and cold demotion)."}
  prop-data-committed-bytes-o1 60
  (prop/for-all [payloads (gen/vector (gen/such-that seq gen/string-alphanumeric) 1 25)]
                (let [s0 (data/init-blob-store {:max-hot-bytes 64})
                      s-final (reduce (fn [st s]
                                        (let [b (data/make-blob s "text/plain")
                                              r (data/put-blob st b {:now-ms 1000})]
                                          (:store r)))
                                      s0
                                      payloads)
                      expected (reduce (fn [acc [_ entry]]
                                         (+ acc (long (or (:size entry) 0))))
                                       0
                                       (:entries s-final))]
                  (= expected (data/committed-blob-bytes s-final)))))

(defspec ^{:doc "Property: replacing a size-0 placeholder (e.g. pre-pinned CID) with a real blob updates :committed-bytes and :unpinned-bytes by the exact delta in both hot and cold paths."}
  prop-data-committed-bytes-placeholder-delta 60
  (prop/for-all [payload (gen/such-that seq gen/string-alphanumeric)
                 pre-pin? gen/boolean
                 force-cold? gen/boolean]
                (let [b (data/make-blob payload "text/plain")
                      cid (:blob/cid b)
                      sz (alength ^bytes (:blob/bytes b))
                      s0 (data/init-blob-store (if force-cold?
                                                 {:max-hot-blob-bytes (max 1 (dec sz))}
                                                 {:max-hot-bytes 4096}))
                      ;; Seed a size-0 placeholder entry (same shape as pin-blob on unknown CID)
                      s1 (assoc-in s0 [:entries cid]
                                   {:cid cid :media-type "application/octet-stream"
                                    :bytes nil :size 0
                                    :pins (if pre-pin? 1 0)
                                    :app-pinned? false :last-access 0})
                      s2 (:store (data/put-blob s1 b {:now-ms 1000}))
                      expected-committed (reduce (fn [acc [_ e]] (+ acc (long (or (:size e) 0)))) 0 (:entries s2))
                      expected-unpinned (reduce (fn [acc [_ e]]
                                                  (if (zero? (long (or (:pins e) 0)))
                                                    (+ acc (long (or (:size e) 0)))
                                                    acc))
                                                0
                                                (:entries s2))]
                  (and (= expected-committed (data/committed-blob-bytes s2))
                       (= sz (data/committed-blob-bytes s2))
                       (= expected-unpinned (long (or (:unpinned-bytes s2) 0)))))))

(deftest test-verify-peer-artifact-hmac-fail-closed
  (testing "verify-peer-artifact-hmac fails closed on nil/blank/mismatched/tampered HMACs (H2)"
    (is (false? (core-infra/verify-peer-artifact-hmac nil nil))
        "nil expected (missing :tls-secret) MUST fail closed, never open")
    (is (and (false? (core-infra/verify-peer-artifact-hmac nil "deadbeef"))
             (false? (core-infra/verify-peer-artifact-hmac "deadbeef" nil))
             (false? (core-infra/verify-peer-artifact-hmac "" ""))
             (false? (core-infra/verify-peer-artifact-hmac "deadbeef" "deadbee0"))
             (false? (core-infra/verify-peer-artifact-hmac "deadbeef" "deadbeef00"))))
    (is (true? (core-infra/verify-peer-artifact-hmac "deadbeef" "deadbeef")))))
