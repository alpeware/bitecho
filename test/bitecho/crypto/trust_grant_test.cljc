(ns bitecho.crypto.trust-grant-test
  "Canonical trust grant verification and revocation persistence test suite (graduated from BIP-059 S2 & P2a)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.core.caretaker :as caretaker]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.observability.telemetry-archive :as archive]
            [bitecho.rpc.pipeline :as rpc-pipe]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.schema :as schema]
            [bitecho.state-machine :as sm]
            [bitecho.state.root :as state-root]
            [bitecho.storage.app-release :as app-release]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Graduated from bip059_s2_trust_grant_test.cljc
;; =============================================================================

(defn- flip-first-hex
  [s]
  (if (and (string? s) (seq s))
    (str (if (= \0 (first s)) \1 \0) (subs s 1))
    s))

(deftest prop-identity-alias-threshold-conservation-test
  (testing "P2 canonical SPKI constants, normalization across 64/88/ech1/echp1, and retired 64-hex protection"
    (is (= "302a300506032b6570032100" principal/ed25519-spki-prefix-hex))
    (is (= "302e020100300506032b657004220420" pqc/ed25519-pkcs8-prefix-hex))
    (is (= "308207b2300b0609608648016503040312038207a100" pqc/mldsa65-spki-prefix-hex))
    (is (= "308204b2300b0609608648016503040402038204a100" pqc/mlkem768-spki-prefix-hex))
    (is (= "302a300506032b656e032100" pqc/x25519-spki-prefix-hex))
    (is (= "3059301306072a8648ce3d020106082a8648ce3d03010703420004" pqc/ec2-p256-spki-prefix-hex))
    (let [k1 (env2-h/kp-from-seed 11)
          k2 (env2-h/kp-from-seed 29)
          dsa-prov (pqc/default-mldsa65-provider)
          pqc-kp (pqc/mldsa65-keygen dsa-prov)
          v1-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key pqc-kp)))
          rot-rec (principal/sign-rotation-record
                   {:prev-principal-id (:spki-hex k1)
                    :prev-signer {:signer-alg :ed25519 :signer-pk (:public k1) :signer-sk (:private k1)}
                    :new-principal-id v1-id
                    :new-signer {:signer-alg :mldsa65 :signer-pk (:public-key pqc-kp) :signer-sk (:private-key pqc-kp)}
                    :epoch 5}
                   dsa-prov)
          reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) (:record rot-rec) dsa-prov))]
      (is (= (:spki-hex k1) (principal/canonical-principal-id (:raw64-hex k1))))
      (is (= (:spki-hex k1) (principal/canonical-principal-id (:ech1 k1))))
      (is (true? (principal/principal-equal? (:raw64-hex k1) (:spki-hex k1) reg)))
      (is (true? (principal/principal-equal? (:ech1 k1) v1-id reg)))
      (is (false? (principal/principal-equal? (:raw64-hex k1) (:spki-hex k2) reg)))
      ;; Retired 64-hex raw Ed25519 MUST fail closed with :dual-identity-conflict (d0161f8 fix!)
      (let [chk64 (principal/check-dual-identity-write reg (:raw64-hex k1))
            chk-bad (principal/check-dual-identity-write reg "not-a-principal")]
        (is (false? (:ok? chk64)))
        (is (= :dual-identity-conflict (:error chk64)))
        (is (false? (:ok? chk-bad)))
        (is (= :invalid-principal-id (:error chk-bad))))
      ;; Corrupt cyclic rotation map > 16 hops MUST fail closed to nil (never return intermediate node)
      (let [cyclic-reg {:prev->new {"id-a" {:v1-id "id-b"} "id-b" {:v1-id "id-a"}}}]
        (is (nil? (principal/resolve-authoritative-id cyclic-reg "id-a"))))
      ;; schema/valid-principal? must reject invalid Bech32m checksums
      (is (false? (schema/valid-principal? "echp1invalidchecksum000000000000000000000000000000000000000")))
      (is (true? (schema/valid-principal? v1-id)))))

  (testing "verify-threshold: 1 physical key across 64/88/ech1/rotations = at most 1 vote; CRL/twin inside 0x04 fails closed"
    (let [k1 (env2-h/kp-from-seed 3)
          k2 (env2-h/kp-from-seed 7)
          dsa-prov (pqc/default-mldsa65-provider)
          m1 (pqc/mldsa65-keygen dsa-prov)
          m2 (pqc/mldsa65-keygen dsa-prov)
          m1-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key m1)))
          m2-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key m2)))
          payload-bytes (:bytes (principal/signing-bytes "bitecho-threshold-test" "devnet.bitecho.org" {:k 1}))
          sig1 (basalt/bytes->hex (crypto/sign (:private k1) payload-bytes))
          sig2 (basalt/bytes->hex (crypto/sign (:private k2) payload-bytes))
          ;; Property: feeding k1 under all alias encodings counts strictly 1 vote (threshold 2 rejects!)
          res (tc/quick-check
               25
               (prop/for-all [a1 (gen/elements [(:raw64-hex k1) (:spki-hex k1) (:ech1 k1) (:pid k1)])
                              a2 (gen/elements [(:raw64-hex k1) (:spki-hex k1) (:ech1 k1) (:pid k1)])]
                             (let [r-dup (principal/verify-threshold
                                          [(:spki-hex k1) (:spki-hex k2)]
                                          payload-bytes
                                          [{:signer a1 :sig sig1} {:signer a2 :sig sig1}]
                                          2
                                          {:allow-v0? true :context :pointer :skip-context-wrap? true})
                                   r-distinct (principal/verify-threshold
                                               [(:spki-hex k1) (:spki-hex k2)]
                                               payload-bytes
                                               {a1 sig1 (:ech1 k2) sig2}
                                               2
                                               {:allow-v0? true :context :pointer :skip-context-wrap? true})]
                               (and (false? (:ok? r-dup))
                                    (= 1 (:verified-count r-dup))
                                    (true? (:ok? r-distinct))
                                    (= 2 (:verified-count r-distinct))))))]
      (is (:pass? res) (pr-str res))
      ;; 0x04 multisig-mldsa65 with revoked inner member must fail closed
      (let [ms-desc {:version 1 :threshold 1 :members [m1-id m2-id]}
            ms-id (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
            p1 (:proof (principal/sign-principal-proof
                        {:signer-alg :mldsa65
                         :signer-pk (:public-key m1)
                         :signer-sk (:private-key m1)
                         :context :grant}
                        payload-bytes
                        dsa-prov))
            ms-proof {:principal-id ms-id
                      :signer-alg :multisig-mldsa65
                      :multisig-descriptor ms-desc
                      :member-proofs [p1]}
            ok-res (principal/verify ms-id payload-bytes ms-proof
                                     {:context :grant :dsa-provider dsa-prov})
            crl-res (principal/verify ms-id payload-bytes ms-proof
                                      {:context :grant :dsa-provider dsa-prov :revoked-ids #{m1-id}})
            twin-res (principal/verify ms-id payload-bytes ms-proof
                                       {:context :grant :dsa-provider dsa-prov :advisory-twins #{m1-id}})]
        (is (true? (:ok? ok-res)))
        (is (false? (:ok? crl-res)))
        (is (= :revoked-principal-signer (:error crl-res)))
        (is (false? (:ok? twin-res)))
        (is (= :advisory-twin-signing-forbidden (:error twin-res)))))))

(deftest prop-domain-separation-non-replayability-test
  (testing "P2 signing-bytes requires domain-tag and net-uri; rejects cross-domain / cross-network / cross-context replay"
    (is (false? (:ok? (principal/signing-bytes nil "devnet.bitecho.org" {:x 1}))))
    (is (false? (:ok? (principal/signing-bytes " " "devnet.bitecho.org" {:x 1}))))
    (is (false? (:ok? (principal/signing-bytes "bitecho-grant-v1" nil {:x 1}))))
    (is (false? (:ok? (principal/signing-bytes "bitecho-grant-v1" "" {:x 1}))))
    (let [k1 (env2-h/kp-from-seed 17)
          dsa-prov (pqc/default-mldsa65-provider)
          pqc-kp (pqc/mldsa65-keygen dsa-prov)
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key pqc-kp)))
          res (tc/quick-check
               25
               (prop/for-all [dom1 (gen/not-empty gen/string-alphanumeric)
                              dom2 (gen/not-empty gen/string-alphanumeric)
                              net1 (gen/not-empty gen/string-alphanumeric)
                              net2 (gen/not-empty gen/string-alphanumeric)
                              val-n (gen/choose 1 10000)]
                             (let [b1 (:bytes (principal/signing-bytes (str "d1-" dom1) (str "n1-" net1) val-n))
                                   b2 (:bytes (principal/signing-bytes (str "d2-" dom2) (str "n1-" net1) val-n))
                                   b3 (:bytes (principal/signing-bytes (str "d1-" dom1) (str "n2-" net2) val-n))
                                   pf (:proof (principal/sign-principal-proof
                                               {:signer-alg :mldsa65
                                                :signer-pk (:public-key pqc-kp)
                                                :signer-sk (:private-key pqc-kp)
                                                :context :grant}
                                               b1
                                               dsa-prov))
                                   v-ok (principal/verify pid b1 pf {:context :grant :dsa-provider dsa-prov})
                                   v-dom (principal/verify pid b2 pf {:context :grant :dsa-provider dsa-prov})
                                   v-net (principal/verify pid b3 pf {:context :grant :dsa-provider dsa-prov})
                                   v-ctx (principal/verify pid b1 pf {:context :pointer :dsa-provider dsa-prov})]
                               (and (true? (:ok? v-ok))
                                    (false? (:ok? v-dom))
                                    (false? (:ok? v-net))
                                    (false? (:ok? v-ctx))))))]
      (is (:pass? res) (pr-str res))
      ;; Verify wrap-context-bytes can fail closed when nil context rejected
      (is (false? (:ok? (principal/wrap-context-bytes nil (fressian/utf8->bytes "hi") {:require-context? true}))))
      ;; Also check W4_MS 0x04 deploy & web/app/release quorum envelope compatibility
      (let [m2 (pqc/mldsa65-keygen dsa-prov)
            m2-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key m2)))
            rel {:release-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :seq 97 :files {"bitecho-browser.js" {:size 100}}}
            rcid (app-release/release-cid rel)
            payload-bytes (fressian/utf8->bytes (app-release/release-envelope-signing-payload rcid))
            p-1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key pqc-kp)
                                                         :signer-sk (:private-key pqc-kp) :context :pointer}
                                                        payload-bytes dsa-prov))
            p-2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key m2)
                                                         :signer-sk (:private-key m2) :context :pointer}
                                                        payload-bytes dsa-prov))
            env-ok {:release-cid rcid :sigs [{:owner-pubkey pid :principal-proof p-1}
                                             {:owner-pubkey m2-id :principal-proof p-2}]}
            env-bad-ed {:release-cid rcid :sigs [{:owner-pubkey (:spki-hex k1) :sig "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}
                                                 {:owner-pubkey m2-id :principal-proof p-2}]}]
        (is (true? (:ok? (app-release/verify-release-quorum-envelope
                          rel env-ok {:trusted-signers #{pid m2-id} :threshold 2 :require-pqc-identity? true}))))
        (is (false? (:ok? (app-release/verify-release-quorum-envelope
                           rel env-bad-ed {:trusted-signers #{(:spki-hex k1) m2-id} :threshold 2 :require-pqc-identity? true}))))
        ;; W4_MS 0x04 :multisig-mldsa65 state-root/verify-config-pointer (active 2-of-3 pass & CRL member reject)
        (let [m3 (pqc/mldsa65-keygen dsa-prov)
              m3-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key m3)))
              ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:public-key pqc-kp) (:public-key m2) (:public-key m3)]))
              ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
              ptr {:seq 42 :activate-at-epoch 300000 :code-target-cid "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                   :domains {} :author-pubkey ms-pid}
              ptr-bytes (crypto/canonical-signing-bytes
                         (deploy/canonical-config-pointer-signing-payload
                          (deploy/canonical-config-pointer-map ptr)))
              mp1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key pqc-kp) :signer-sk (:private-key pqc-kp) :context :pointer} ptr-bytes dsa-prov))
              mp2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key m2) :signer-sk (:private-key m2) :context :pointer} ptr-bytes dsa-prov))
              ptr-0x04 (assoc ptr :principal-proof {:principal-id ms-pid :signer-alg :multisig-mldsa65 :multisig-descriptor ms-desc :member-proofs [mp1 mp2] :context :pointer})]
          (is (true? (schema/valid-principal? m3-id)))
          (is (true? (:ok? (state-root/verify-config-pointer {:trusted-deploy-authorities #{ms-pid}} ptr-0x04))))
          (is (= :revoked-deploy-authority
                 (:error (state-root/verify-config-pointer {:trusted-deploy-authorities #{ms-pid} :revoked-deploy-authorities #{m2-id}} ptr-0x04)))))
        ;; core/data :dac pointer proof must fail closed on tampered :signature (d0161f8 fix)
        (let [ag (env2-h/kp-from-seed 19)
              dac-ok {:anchor-pubkey (:spki-hex k1) :agent-pubkey (:spki-hex ag)
                      :issued-epoch 1 :expires-epoch 999 :max-spend-per-epoch 10 :scopes ["write"]}
              dac-str (data/canonical-dac-string dac-ok)
              sig-ok (basalt/bytes->hex (crypto/sign (:private k1) (fressian/utf8->bytes dac-str)))
              bad-blob (fressian/encode-canonical (assoc dac-ok :dac-id (data/canonical-dac-id dac-ok) :signature (flip-first-hex sig-ok)))
              bad-cid (basalt/bytes->hex (crypto/sha256 bad-blob))
              t-ptr (data/sign-pointer (:private k1)
                                       {:pointer/authority (:spki-hex k1)
                                        :pointer/subnet "bitecho.org/dev"
                                        :pointer/path (str "dac/" (:spki-hex ag))
                                        :pointer/seq 1
                                        :pointer/target bad-cid
                                        :pointer/expires-epoch 999
                                        :pointer/proof {:proof/type :dac
                                                        :agent-pubkey (:spki-hex ag)
                                                        :capabilities ["write"]}})
              ver-bad (data/verify-pointer t-ptr {:subnet "bitecho.org/dev"
                                                  :path-acl [{:pattern "dac/*" :principal {:type :pubkey :pubkey (:spki-hex k1)}}]
                                                  :blobs {:entries {bad-cid {:bytes bad-blob :media-type "application/fressian"}}}
                                                  :current-epoch 10})]
          (is (false? (:ok? ver-bad)))
          (is (= :invalid-dac-proof (:error ver-bad)))
          (is (= "invalid-dac-signature" (:detail ver-bad))))))))

(deftest prop-no-nil-punning-or-kind-confusion-test
  (testing "P3 explicit :grant/kind validation rejects nil budget, empty ops, float/neg amounts, nil clocks, and self-delegation"
    (let [issuer (env2-h/kp-from-seed 41)
          holder (env2-h/kp-from-seed 42)
          base-spend {:bitecho/type :grant-v1
                      :grant/kind :spend
                      :grant/issuer (:spki-hex issuer)
                      :grant/subject (:spki-hex holder)
                      :grant/network-uri "devnet.bitecho.org"
                      :grant/genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"
                      :grant/subnet "bitecho.org/dev"
                      :grant/ops #{:blob-get-chunk :pointer-get}
                      :grant/path-glob "patches/*"
                      :grant/budget {:kind :cap-ech :cap 500 :spent 0}
                      :grant/not-before 10
                      :grant/expires 100
                      :grant/nonce-policy {:mode :epoch-nullifier}}
          signed-spend (grant/sign-grant (:private issuer) base-spend)
          signed-adm (grant/sign-grant (:private issuer)
                                       (assoc base-spend
                                              :grant/kind :admission
                                              :grant/ops #{:subnet-join :read}
                                              :grant/budget {:kind :none}))
          ;; Malformed mutations
          bad-adm-budget (assoc signed-adm :grant/budget {:kind :cap-ech :cap 100 :spent 0})
          bad-adm-op (assoc signed-adm :grant/ops #{:transfer})
          bad-spend-nil-budget (assoc base-spend :grant/budget nil)
          bad-spend-zero-cap (assoc base-spend :grant/budget {:kind :cap-ech :cap 0 :spent 0})
          bad-spend-empty-ops (assoc base-spend :grant/ops #{})
          self-issued (grant/sign-grant (:private issuer)
                                        (assoc base-spend :grant/subject (:raw64-hex issuer)))
          base-pol {:network-uri "devnet.bitecho.org"
                    :genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"
                    :trust-anchors #{(:spki-hex issuer)}
                    :current-epoch 50
                    :revocation-sync-epoch 50}
          base-req {:op :blob-get-chunk
                    :subnet "bitecho.org/dev"
                    :path "patches/foo.patch"
                    :actor (:spki-hex holder)
                    :amount 25
                    :burn-fee 5}]
      (is (true? (:ok? (grant/authorized? {:grant signed-spend :request base-req :policy base-pol}))))
      ;; Admission grant can never spend funds
      (is (false? (:ok? (grant/authorized? {:grant bad-adm-budget :request {:op :subnet-join :subnet "bitecho.org/dev" :actor (:spki-hex holder)} :policy base-pol}))))
      (is (false? (:ok? (grant/authorized? {:grant bad-adm-op :request {:op :transfer :subnet "bitecho.org/dev" :actor (:spki-hex holder) :amount 10} :policy base-pol}))))
      ;; Nil/zero/empty punning fail closed
      (is (false? (:ok? (grant/validate-grant-schema bad-spend-nil-budget))))
      (is (false? (:ok? (grant/validate-grant-schema bad-spend-zero-cap))))
      (is (false? (:ok? (grant/validate-grant-schema bad-spend-empty-ops))))
      ;; Half-open expiry boundary [not-before, expires) + missing nil clock fail closed
      (is (true? (:ok? (grant/authorized? {:grant signed-spend :request base-req :policy (assoc base-pol :current-epoch 10)}))))
      (is (false? (:ok? (grant/authorized? {:grant signed-spend :request base-req :policy (assoc base-pol :current-epoch 9)}))))
      (is (false? (:ok? (grant/authorized? {:grant signed-spend :request base-req :policy (assoc base-pol :current-epoch 100)}))))
      (is (false? (:ok? (grant/authorized? {:grant signed-spend :request base-req :policy (dissoc base-pol :current-epoch)}))))
      ;; Negative / zero / float amount fails closed with :fx/diagnose
      (let [r-neg (grant/authorized? {:grant signed-spend :request (assoc base-req :amount -10) :policy base-pol})
            r-float (grant/authorized? {:grant signed-spend :request (assoc base-req :amount 1.5) :policy base-pol})]
        (is (false? (:ok? r-neg)))
        (is (= :fx/diagnose (get-in r-neg [:effects 0 :fx/type])))
        (is (false? (:ok? r-float))))
      ;; Self-delegation across 64-hex vs 88-hex fails closed
      (is (false? (:ok? (grant/authorized? {:grant self-issued :request base-req :policy base-pol})))))

    ;; Vault BigInt bps overflow check (bal = 10^15 * 500 bps overflows JVM signed Long!)
    (is (= 50000000000000 (grant/safe-mul-quot-10000 1000000000000000 500)))))

(deftest prop-attenuation-and-revocation-chain-test
  (testing "Monotonic attenuation narrowing, depth<=8 cap, cycle defense, ancestor revocation, and revocation staleness"
    (let [root-kp (env2-h/kp-from-seed 51)
          a-kp (env2-h/kp-from-seed 52)
          b-kp (env2-h/kp-from-seed 53)
          net "devnet.bitecho.org"
          gen-cid "2222222222222222222222222222222222222222222222222222222222222222"
          root-g (grant/sign-grant
                  (:private root-kp)
                  {:bitecho/type :grant-v1
                   :grant/kind :spend
                   :grant/issuer (:spki-hex root-kp)
                   :grant/subject (:spki-hex a-kp)
                   :grant/network-uri net
                   :grant/genesis-cid gen-cid
                   :grant/subnet "bitecho.org/dev"
                   :grant/ops #{:blob-get-chunk :pointer-get :pointer-put}
                   :grant/path-glob "patches/*"
                   :grant/budget {:kind :cap-ech :cap 1000 :spent 0}
                   :grant/not-before 10
                   :grant/expires 500
                   :grant/nonce-policy {:mode :epoch-nullifier}})
          child-g (grant/attenuate-grant
                   root-g
                   (:private a-kp)
                   {:grant/subject (:spki-hex b-kp)
                    :grant/ops #{:blob-get-chunk}
                    :grant/path-glob "patches/v1/*"
                    :grant/budget {:kind :cap-ech :cap 200 :spent 0}
                    :grant/not-before 20
                    :grant/expires 300})
          pol {:network-uri net
               :genesis-cid gen-cid
               :trust-anchors #{(:spki-hex root-kp)}
               :current-epoch 50
               :revocation-sync-epoch 40
               :max-revocation-staleness-epochs 64}
          req {:op :blob-get-chunk
               :subnet "bitecho.org/dev"
               :path "patches/v1/r2.patch"
               :actor (:spki-hex b-kp)
               :amount 50}]
      (is (true? (:ok? child-g)))
      (is (= 1 (get-in child-g [:grant :grant/depth])))
      (is (= (:grant/id root-g) (get-in child-g [:grant :grant/parent-cid])))
      (is (true? (:ok? (grant/authorized? {:grant (:grant child-g)
                                           :parent-chain [root-g]
                                           :request req
                                           :policy pol}))))
      ;; Stale revocation sync fails closed (:revocation-state-stale)
      (let [r-stale (grant/authorized? {:grant (:grant child-g)
                                        :parent-chain [root-g]
                                        :request req
                                        :policy (assoc pol :current-epoch 200 :revocation-sync-epoch 50)})]
        (is (false? (:ok? r-stale)))
        (is (= :revocation-state-stale (:error r-stale))))
      ;; Root revocation invalidates child grant
      (let [r-rev (grant/authorized? {:grant (:grant child-g)
                                      :parent-chain [root-g]
                                      :request req
                                      :policy (assoc pol :revoked-ids #{(:grant/id root-g)})})]
        (is (false? (:ok? r-rev)))
        (is (= :grant-revoked (:error r-rev))))
      ;; Widening ANY axis fails closed (generative check)
      (let [res (tc/quick-check
                 20
                 (prop/for-all [widen-mode (gen/elements [:kind :ops :path :path-traversal :reserved-path :cap :expires :not-before :subnet :network :genesis])]
                               (let [bad-delta (case widen-mode
                                                 :kind {:grant/kind :write}
                                                 :ops {:grant/ops #{:blob-get-chunk :transfer}}
                                                 :path {:grant/path-glob "other/*"}
                                                 :path-traversal {:grant/path-glob "patches/../secrets/*"}
                                                 :reserved-path {:grant/path-glob "config/*"}
                                                 :cap {:grant/budget {:kind :cap-ech :cap 1500 :spent 0}}
                                                 :expires {:grant/expires 999}
                                                 :not-before {:grant/not-before 1}
                                                 :subnet {:grant/subnet "bitecho.org/ops"}
                                                 :network {:grant/network-uri "mainnet.bitecho.org"}
                                                 :genesis {:grant/genesis-cid "9999999999999999999999999999999999999999999999999999999999999999"})
                                     forged (grant/sign-grant (:private a-kp)
                                                              (merge (:grant child-g) bad-delta))
                                     chk (grant/verify-attenuation-chain forged [root-g] pol)]
                                 (false? (:ok? chk)))))]
        (is (:pass? res) (pr-str res))))))

(deftest phase-a-legacy-compatibility-and-d0161f8-security-fixes-test
  (testing "Writers preserve exact legacy wire payloads across all 8 delegation formats + unified adapters"
    (let [issuer (env2-h/kp-from-seed 61)
          holder (env2-h/kp-from-seed 62)
          net "devnet.bitecho.org"
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          ;; 1. DAC-v1 canonical wire string matches frozen format identically
          dac-map {:anchor-pubkey (:spki-hex issuer)
                   :agent-pubkey (:spki-hex holder)
                   :issued-epoch 10
                   :expires-epoch 200
                   :max-spend-per-epoch 100
                   :scopes ["read" "send"]}
          dac-str (data/canonical-dac-string dac-map)
          _ (is (= (str "bitecho-dac-v1|" (:spki-hex issuer) "|" (:spki-hex holder) "|10|200|100|read,send")
                   dac-str))
          signed-dac (assoc dac-map
                            :dac-id (data/canonical-dac-id dac-map)
                            :signature (basalt/bytes->hex (crypto/sign (:private issuer) (fressian/utf8->bytes dac-str))))
          g-dac (grant/dac-v1->grant signed-dac {:network-uri net :genesis-cid gen-cid})
          ;; 2. Spend-DAC canonical 7-tuple preserves unchanged wire payload
          sdac (spend-dac/issue-spend-dac (:spki-hex issuer) (:private issuer)
                                          {:dac-id "sd-1" :holder (:spki-hex holder) :cap 500 :issued-epoch 10 :expiry-epoch 100 :allowed-ops #{:blob-get-chunk}})
          _ (is (= ["bitecho-spend-dac-v1" "sd-1" (:spki-hex issuer) (:spki-hex holder) 500 10 100 [:allowed-ops ["blob-get-chunk"]]]
                   (spend-dac/canonical-spend-dac-signing-payload sdac)))
          g-sdac (grant/spend-dac->grant sdac {:network-uri net :genesis-cid gen-cid})
          ;; 3. Read-only Vault-DAC adapter
          ph64 "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          v-create-sig (basalt/bytes->hex (crypto/sign-canonical (:private issuer)
                                                                 (account/vault-create-signing-tuple {:network-uri net :network-genesis-cid "" :vault-id "v-s2" :entity-uri "" :custody-bucket nil :puzzle-hash ph64 :payer (:spki-hex issuer) :balance 10000000 :created-epoch 1})))
          v-st (-> (vault/create-vault
                    {:network-uri net :vaults {} :vault-spend-dacs {} :ledger {(:spki-hex issuer) {:balance 20000000 :seq 0 :deps []}} :diagnostics {}}
                    {:vault-id "v-s2" :puzzle-hash ph64 :payer (:spki-hex issuer) :balance 10000000 :created-epoch 1 :signature v-create-sig})
                   :state
                   (assoc :network-uri net))
          v-iss-sig (basalt/bytes->hex (crypto/sign-canonical (:private issuer)
                                                              (account/dac-issue-signing-tuple {:network-uri net :network-genesis-cid "" :dac-id "vd-s2" :vault-id "v-s2" :holder-pubkey (:spki-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 200})))
          v-iss (vault/issue-vault-spend-dac
                 v-st
                 {:dac-id "vd-s2" :vault-id "v-s2" :holder-pubkey (:spki-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 200 :signer-pubkey (:spki-hex issuer) :signature v-iss-sig})
          g-vdac (grant/vault-dac->grant (cell-shadow/get-vault (:state v-iss) "v-s2")
                                         (get-in v-iss [:state :vault-spend-dacs "vd-s2"])
                                         v-st)
          ;; 4. Caretaker adapter
          ct (caretaker/create-caretaker {:id "ct-1" :target :relay :allowed-verbs ["blob-get"] :allowed-subnets ["bitecho.org/dev"] :max-calls 5 :expires-epoch 50})
          g-ct (grant/caretaker->grant ct {:issuer (:spki-hex issuer) :subject (:spki-hex holder) :network-uri net :genesis-cid gen-cid})
          ;; 5. Reader entitlement adapter
          ent (archive/sign-reader-entitlement {:pub-hex (:spki-hex holder) :private (:private holder) :alg :ed25519}
                                               {:subnet-id "bitecho.org/dev" :epoch-range [1 20] :nonce "n1" :expires-at-epoch 80})
          g-ent (grant/reader-entitlement->grant ent {:issuer (:spki-hex issuer) :network-uri net :genesis-cid gen-cid})
          ;; 6. Peer-RPC grant adapter
          g-prpc (grant/peer-rpc-grant->grant (:spki-hex holder) {:allow #{:ping} :expires-epoch 90} {:issuer (:spki-hex issuer) :network-uri net :genesis-cid gen-cid :subnet "peer-rpc"})
          ;; 7. App grant adapter (including one-shot :paid-mutation)
          g-app (grant/app-grant->grant {:app-origin "app://x" :cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" :scope :paid-mutation :granted-at-ms 10 :expires-at-ms 5000}
                                        {:issuer (:spki-hex issuer) :subject (:spki-hex holder) :network-uri net :genesis-cid gen-cid})]
      (is (:ok? v-iss))
      (is (= :admission (:grant/kind (:grant g-dac))))
      (is (= :spend (:grant/kind (:grant g-sdac))))
      (is (= :vault-spend (:grant/kind (:grant g-vdac))))
      (is (= :caretaker (:grant/kind (:grant g-ct))))
      (is (= :read (:grant/kind (:grant g-ent))))
      (is (= :peer-rpc (:grant/kind (:grant g-prpc))))
      (is (= :app-grant (:grant/kind (:grant g-app))))
      (is (= :one-shot (get-in g-app [:grant :grant/nonce-policy :mode]))))

    ;; d0161f8 Verified Security Regression Vectors:
    (let [issuer (env2-h/kp-from-seed 71)
          holder (env2-h/kp-from-seed 72)
          attacker (env2-h/kp-from-seed 73)
          ;; A. transport/rpc: empty #{}} allowed-ops MUST fail closed, and negative/zero :charge-amount MUST fail closed
          empty-ops-dac (spend-dac/issue-spend-dac (:spki-hex issuer) (:private issuer)
                                                   {:dac-id "dac-empty-ops" :holder (:spki-hex holder) :cap 1000 :issued-epoch 1 :expiry-epoch 100 :allowed-ops #{}})
          norm-dac (spend-dac/issue-spend-dac (:spki-hex issuer) (:private issuer)
                                              {:dac-id "dac-norm" :holder (:spki-hex holder) :cap 1000 :issued-epoch 1 :expiry-epoch 100 :allowed-ops #{:blob-get-chunk}})
          req-neg (rpc/make-rpc-req "r-neg" :blob-get-chunk {:cid "x"} norm-dac)
          [l' r-neg] (server-ctx/reduce-rpc-voucher-charge (server-ctx/init-payment-ledger) req-neg {:current-epoch 10 :trusted-dac-anchors #{(:spki-hex issuer)} :charge-amount -50})
          ;; B. spend_dac: revoke-spend-dac rejects nil signer key
          sd-st {:epoch 10 :spend-dacs {"dac-norm" norm-dac} :diagnostics {}}
          rev-nil (spend-dac/revoke-spend-dac sd-st (:spki-hex issuer) nil "dac-norm" 10)
          ;; C. light_node: exec-dac-revoke rejects mismatched revoker anchor against attached DAC
          st-ln (-> (hub-pers/init-light-state {:pubkey (:spki-hex holder)} {:subnet-id "devnet.bitecho.org"})
                    (assoc :dac {:dac-id "dac-target" :anchor-pubkey (:spki-hex issuer) :agent-pubkey (:spki-hex holder)}
                           :trusted-dac-anchors #{(:spki-hex issuer)}))
          bad-rev (hub-econ/create-dac-revocation (:private attacker) {:anchor-pubkey (:spki-hex attacker) :agent-pubkey (:spki-hex holder) :dac-id "dac-target" :revoked-epoch 10})
          rev-att (hub-dispatch/handle-command st-ln {"cmd" "dac-revoke" "revocation" bad-rev} (:private holder))
          ;; D. circles/vault: re-issuing existing or revoked dac-id fails closed (:vault-dac-already-exists)
          vst0 (:state (cell-shadow/direct-lock-cell
                        {:network-uri "devnet.bitecho.org" :vault-spend-dacs {} :ledger {(:spki-hex issuer) {:balance 500000 :seq 0 :deps []}} :diagnostics {}}
                        {:origin-kind :vault :origin-id "v1" :owner (:spki-hex issuer)
                         :meta {:payer (:spki-hex issuer)} :amount 100000 :asset-id :ECHO :epoch 1}))
          v-iss1-sig (basalt/bytes->hex (crypto/sign-canonical (:private issuer)
                                                               (account/dac-issue-signing-tuple {:network-uri "devnet.bitecho.org" :network-genesis-cid "" :dac-id "vd-1" :vault-id "v1" :holder-pubkey (:spki-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 50})))
          v-iss1 (vault/issue-vault-spend-dac vst0 {:dac-id "vd-1" :vault-id "v1" :holder-pubkey (:spki-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 50 :signer-pubkey (:spki-hex issuer) :signature v-iss1-sig})
          v-rev-sig (basalt/bytes->hex (crypto/sign-canonical (:private issuer)
                                                              (account/dac-revoke-signing-tuple {:network-uri "devnet.bitecho.org" :network-genesis-cid "" :dac-id "vd-1" :vault-id "v1"})))
          v-rev (vault/revoke-vault-spend-dac (:state v-iss1) {:dac-id "vd-1" :signer-pubkey (:spki-hex issuer) :signature v-rev-sig})
          v-reiss-sig (basalt/bytes->hex (crypto/sign-canonical (:private issuer)
                                                                (account/dac-issue-signing-tuple {:network-uri "devnet.bitecho.org" :network-genesis-cid "" :dac-id "vd-1" :vault-id "v1" :holder-pubkey (:spki-hex holder) :max-per-epoch-bps 500 :issued-epoch 2 :expires-epoch 90})))
          v-reiss (vault/issue-vault-spend-dac (:state v-rev) {:dac-id "vd-1" :vault-id "v1" :holder-pubkey (:spki-hex holder) :max-per-epoch-bps 500 :issued-epoch 2 :expires-epoch 90 :signer-pubkey (:spki-hex issuer) :signature v-reiss-sig})]
      (is (false? (rpc/valid-rpc-voucher? empty-ops-dac {:current-epoch 10 :trusted-dac-anchors #{(:spki-hex issuer)} :op :blob-get-chunk})))
      (is (false? (:ok? r-neg)))
      (is (empty? (:spent l')))
      (is (false? (:ok? rev-nil)))
      (is (= :missing-revocation-signature (:error rev-nil)))
      (is (false? (get-in rev-att [:response "ok"])))
      (is (true? (:ok? v-rev)))
      (is (false? (:ok? v-reiss)))
      (is (= :vault-dac-already-exists (:error v-reiss)))))

  (testing "state_machine preserves :principal-proof & :nonce on :vault-* events and relay tracks revoked DACs"
    (let [r-sm (sm/handle-event {:epoch 10 :diagnostics {} :vaults {"v1" {:vault-id "v1" :status :active :balance 1000}} :vault-spend-dacs {}}
                                {:type :vault-spend-dac-issue
                                 :vault-id "v1"
                                 :dac-id "d1"
                                 :holder-pubkey "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                 :principal-proof {:invalid true}
                                 :nonce "n1"
                                 :issued-epoch 10
                                 :expires-epoch 50})]
      ;; Missing/invalid proof must not silently drop into unauthorized without preserving field shape
      (is (map? r-sm)))
    ;; Relay echp1 caller speaking/reading in policy allowlist
    (let [dsa-prov (pqc/default-mldsa65-provider)
          kp (pqc/mldsa65-keygen dsa-prov)
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))
          rs (relay/init-relay-state {:subnet-policies {"bitecho.org/dev" {:speak-policy :allowlist :read-policy :allowlist :allowlist #{pid}}}})
          spk (relay/check-subnet-speak-admission rs "bitecho.org/dev" pid nil 10)
          rd (relay/check-subnet-read-admission rs "bitecho.org/dev" pid nil 10)]
      (is (true? (:admitted? spk)))
      (is (true? (:admitted? rd))))))

(deftest s2-r2-review-fixes-and-live-paths-test
  (testing "Vector P0 H1 & L1: principal/verify target-id binding, live data/sm quorum defense, and raw proof vectors"
    (let [alice (env2-h/kp-from-seed 81)
          bob (env2-h/kp-from-seed 82)
          charlie (env2-h/kp-from-seed 83)
          dave (env2-h/kp-from-seed 84)
          dsa-prov (pqc/default-mldsa65-provider)
          m-a (pqc/mldsa65-keygen dsa-prov)
          m-c (pqc/mldsa65-keygen dsa-prov)
          m-a-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key m-a)))
          m-c-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key m-c)))
          msg (fressian/utf8->bytes "h1-quorum-payload")
          bob-ptr-pf (:proof (principal/sign-principal-proof
                              {:signer-alg :ed25519 :signer-pk (:spki-hex bob) :signer-sk (:private bob) :context :pointer}
                              msg dsa-prov))
          alice-dsa-pf (:proof (principal/sign-principal-proof
                                {:signer-alg :mldsa65 :signer-pk (:public-key m-a) :signer-sk (:private-key m-a) :context :pointer}
                                msg dsa-prov))
          charlie-dsa-pf (:proof (principal/sign-principal-proof
                                  {:signer-alg :mldsa65 :signer-pk (:public-key m-c) :signer-sk (:private-key m-c) :context :pointer}
                                  msg dsa-prov))]
      ;; Vector H1 Repro #1: principal/verify rejects attacker proof claiming another principal-id
      (let [r-hijack (principal/verify (:pid alice) msg bob-ptr-pf {:context :pointer :dsa-provider dsa-prov})]
        (is (false? (:ok? r-hijack)))
        (is (= :principal-id-binding-mismatch (:error r-hijack))))
      ;; Vector H1: verify-threshold rejects {alice bob-proof, charlie bob-proof}
      (let [r-th-hijack (principal/verify-threshold #{(:pid alice) (:pid charlie)} msg
                                                    {(:pid alice) bob-ptr-pf (:pid charlie) bob-ptr-pf}
                                                    2 {:context :pointer :dsa-provider dsa-prov})]
        (is (false? (:ok? r-th-hijack)))
        (is (zero? (:verified-count r-th-hijack))))
      ;; Vector L1: raw proof vector with :signer-alg preserves whole proof map (does not strip to :sig)
      (let [r-vec (principal/verify-threshold #{m-a-id m-c-id} msg [alice-dsa-pf charlie-dsa-pf] 2
                                              {:context :pointer :pqc-only? true :allow-v0? false :dsa-provider dsa-prov})]
        (is (true? (:ok? r-vec)))
        (is (= 2 (:verified-count r-vec))))
      ;; Vector H1 Repro #3a: live core/data :quorum pointer proof fails closed on bob-proof hijack
      (let [tgt "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            q-bytes (crypto/canonical-signing-bytes ["bitecho-pointer-quorum-v1" "bitecho.org/dev" "q/item" 1 tgt])
            bob-q-pf (:proof (principal/sign-principal-proof
                              {:signer-alg :ed25519 :signer-pk (:spki-hex bob) :signer-sk (:private bob) :context :pointer}
                              q-bytes dsa-prov))
            alice-q-pf (:proof (principal/sign-principal-proof
                                {:signer-alg :ed25519 :signer-pk (:spki-hex alice) :signer-sk (:private alice) :context :pointer}
                                q-bytes dsa-prov))
            charlie-q-pf (:proof (principal/sign-principal-proof
                                  {:signer-alg :ed25519 :signer-pk (:spki-hex charlie) :signer-sk (:private charlie) :context :pointer}
                                  q-bytes dsa-prov))
            base-body {:pointer/authority (:spki-hex alice)
                       :pointer/subnet "bitecho.org/dev"
                       :pointer/path "q/item"
                       :pointer/seq 1
                       :pointer/target tgt}
            q-ctx {:subnet "bitecho.org/dev"
                   :path-acl [{:pattern "q/*"
                               :principal {:type :quorum :signers #{(:spki-hex alice) (:spki-hex charlie)} :threshold 2}
                               :proof-type :quorum}]}
            ptr-hijack (data/sign-pointer (:private alice)
                                          (assoc base-body :pointer/proof {:proof/type :quorum
                                                                           :signatures {(:spki-hex alice) bob-q-pf (:spki-hex charlie) bob-q-pf}}))
            ptr-ok (data/sign-pointer (:private alice)
                                      (assoc base-body :pointer/proof {:proof/type :quorum
                                                                       :signatures {(:spki-hex alice) alice-q-pf (:spki-hex charlie) charlie-q-pf}}))]
        (is (false? (:ok? (data/verify-pointer ptr-hijack q-ctx))))
        (is (true? (:ok? (data/verify-pointer ptr-ok q-ctx)))))
      ;; Vector H1 Repro #3b: live state_machine root multisig fails closed on bob-proof hijack
      (let [vals-coll [(:spki-hex alice) (:spki-hex charlie)]
            mesh-coll ["node1"]
            sm-bytes (sm/reconfigure-membership-signing-bytes "rcpt-h1" 10 vals-coll mesh-coll)
            bob-tx-pf (:proof (principal/sign-principal-proof
                               {:signer-alg :ed25519 :signer-pk (:spki-hex bob) :signer-sk (:private bob) :context :tx}
                               sm-bytes dsa-prov))
            alice-tx-pf (:proof (principal/sign-principal-proof
                                 {:signer-alg :ed25519 :signer-pk (:spki-hex alice) :signer-sk (:private alice) :context :tx}
                                 sm-bytes dsa-prov))
            charlie-tx-pf (:proof (principal/sign-principal-proof
                                   {:signer-alg :ed25519 :signer-pk (:spki-hex charlie) :signer-sk (:private charlie) :context :tx}
                                   sm-bytes dsa-prov))
            sm-st {:root-owner-multisig {:pubkeys #{(:pid alice) (:pid charlie)} :threshold 2}}
            rcpt-base {:receipt-id "rcpt-h1" :effective-epoch 10 :validators vals-coll :mesh-nodes mesh-coll}]
        (is (false? (sm/verify-reconfigure-membership?
                     sm-st
                     (assoc rcpt-base :root-signatures {(:pid alice) bob-tx-pf (:pid charlie) bob-tx-pf}))))
        (is (true? (sm/verify-reconfigure-membership?
                    sm-st
                    (assoc rcpt-base :root-signatures {(:pid alice) alice-tx-pf (:pid charlie) charlie-tx-pf})))))
      ;; Vector H1 Repro #2: forged :grant-v1 claiming :grant/issuer alice signed with bob's key
      (let [gen-cid "4444444444444444444444444444444444444444444444444444444444444444"
            raw-g {:bitecho/type :grant-v1
                   :grant/kind :spend
                   :grant/issuer (:pid alice)
                   :grant/subject (:pid dave)
                   :grant/network-uri "devnet.bitecho.org"
                   :grant/genesis-cid gen-cid
                   :grant/subnet "bitecho.org/dev"
                   :grant/ops #{:transfer}
                   :grant/path-glob nil
                   :grant/budget {:kind :cap-ech :cap 100 :spent 0}
                   :grant/not-before 0
                   :grant/expires 100
                   :grant/depth 0}
            gid (grant/grant-id raw-g)
            sb (:bytes (principal/signing-bytes "bitecho-grant-v1" "devnet.bitecho.org" raw-g))
            bob-g-pf (:proof (principal/sign-principal-proof
                              {:signer-alg :ed25519 :signer-pk (:spki-hex bob) :signer-sk (:private bob) :context :grant}
                              sb dsa-prov))
            forged-g (assoc raw-g :grant/id gid :grant/proof bob-g-pf)
            r-forged (grant/authorized? {:grant forged-g
                                         :request {:op :transfer :subnet "bitecho.org/dev" :actor (:pid dave) :amount 10}
                                         :policy {:current-epoch 10 :trust-anchors #{(:pid alice)}}})]
        (is (false? (:ok? r-forged)))
        (is (= :principal-id-binding-mismatch (:error r-forged))))))

  (testing "Nexus H1/Vector H2 (:legacy-adapter?), Vector H3 (map subject hop), Vector M1 (empty anchors/request), Nexus M1 (BigInt), Nexus M2 (nil glob & reserved prefixes), Nexus L1 (bad ints)"
    (let [issuer (env2-h/kp-from-seed 91)
          holder (env2-h/kp-from-seed 92)
          attacker (env2-h/kp-from-seed 93)
          net "devnet.bitecho.org"
          gen-cid "5555555555555555555555555555555555555555555555555555555555555555"
          pol {:network-uri net :genesis-cid gen-cid :trust-anchors #{(:pid issuer)} :current-epoch 10}
          max-i #?(:clj Long/MAX_VALUE :cljs 9007199254740991)]
      ;; Nexus H1 / Vector H2: forged :legacy-adapter? true without trusted :allow-legacy-adapter? fails closed
      (let [forged-legacy {:bitecho/type :grant-v1
                           :grant/id "forged-legacy"
                           :grant/kind :write
                           :grant/issuer (:pid issuer)
                           :grant/subject (:pid holder)
                           :grant/network-uri net
                           :grant/genesis-cid ""
                           :grant/subnet "bitecho.org/dev"
                           :grant/ops #{:pointer-put}
                           :grant/path-glob "config/*"
                           :grant/budget {:kind :none}
                           :grant/not-before 0
                           :grant/expires 100
                           :grant/depth 0
                           :legacy-adapter? true}
            sdac (spend-dac/issue-spend-dac (:spki-hex issuer) (:private issuer)
                                            {:dac-id "sd-h2" :holder (:spki-hex holder) :cap 500 :issued-epoch 1 :expiry-epoch 100 :allowed-ops #{:blob-get-chunk}})
            g-sdac (:grant (grant/spend-dac->grant sdac {:network-uri net :genesis-cid gen-cid}))
            sdac-req {:op :blob-get-chunk :subnet "global" :path "blobs/x" :actor (:spki-hex holder) :amount 10}]
        (is (false? (:ok? (grant/authorized? {:grant forged-legacy
                                              :request {:op :pointer-put :subnet "bitecho.org/dev" :path "config/devnet/active.edn" :actor (:pid holder)}
                                              :policy pol}))))
        (is (false? (:ok? (grant/authorized? {:grant g-sdac :request sdac-req :policy pol}))))
        (is (false? (:ok? (grant/authorized? {:grant g-sdac :request sdac-req :policy (assoc pol :allow-legacy-adapter? true)}))))
        (is (true? (:ok? (grant/evaluate-grant-policy {:grant g-sdac :request sdac-req :policy pol}))))
        (is (false? (:ok? (grant/evaluate-grant-policy {:grant (assoc g-sdac :grant/parent-cid "p1")
                                                        :request sdac-req
                                                        :policy pol}))))
        (is (false? (:ok? (grant/evaluate-grant-policy {:grant (assoc g-sdac :grant/ops #{})
                                                        :request sdac-req
                                                        :policy pol})))))
      ;; Vector H3: verify-attenuation-hop map-subject and composite-subject fail-closed checks
      (let [root-map (grant/sign-grant
                      (:private issuer)
                      {:bitecho/type :grant-v1
                       :grant/kind :spend
                       :grant/issuer (:pid issuer)
                       :grant/subject {:kind :pubkey :id (:pid holder)}
                       :grant/network-uri net
                       :grant/genesis-cid gen-cid
                       :grant/subnet "bitecho.org/dev"
                       :grant/ops #{:transfer}
                       :grant/path-glob nil
                       :grant/budget {:kind :cap-ech :cap 500 :spent 0}
                       :grant/not-before 1
                       :grant/expires 100})
            ok-child (grant/attenuate-grant root-map (:private holder) {:grant/subject (:pid attacker) :grant/budget {:kind :cap-ech :cap 100 :spent 0}})
            bad-child (grant/sign-grant
                       (:private attacker)
                       {:bitecho/type :grant-v1
                        :grant/kind :spend
                        :grant/issuer (:pid attacker)
                        :grant/subject (:pid attacker)
                        :grant/parent-cid (:grant/id root-map)
                        :grant/depth 1
                        :grant/network-uri net
                        :grant/genesis-cid gen-cid
                        :grant/subnet "bitecho.org/dev"
                        :grant/ops #{:transfer}
                        :grant/path-glob nil
                        :grant/budget {:kind :cap-ech :cap 100 :spent 0}
                        :grant/not-before 1
                        :grant/expires 100})
            root-thresh (grant/sign-grant
                         (:private issuer)
                         {:bitecho/type :grant-v1
                          :grant/kind :admission
                          :grant/issuer (:pid issuer)
                          :grant/subject {:kind :threshold :threshold 2 :members [(:pid issuer) (:pid holder)]}
                          :grant/network-uri net
                          :grant/genesis-cid gen-cid
                          :grant/subnet "bitecho.org/dev"
                          :grant/ops #{:subnet-join}
                          :grant/path-glob nil
                          :grant/budget {:kind :none}
                          :grant/not-before 1
                          :grant/expires 100})
            bad-thresh-child (grant/sign-grant
                              (:private attacker)
                              {:bitecho/type :grant-v1
                               :grant/kind :admission
                               :grant/issuer (:pid attacker)
                               :grant/subject (:pid attacker)
                               :grant/parent-cid (:grant/id root-thresh)
                               :grant/depth 1
                               :grant/network-uri net
                               :grant/genesis-cid gen-cid
                               :grant/subnet "bitecho.org/dev"
                               :grant/ops #{:subnet-join}
                               :grant/path-glob nil
                               :grant/budget {:kind :none}
                               :grant/not-before 1
                               :grant/expires 100})]
        (is (true? (:ok? ok-child)))
        (is (true? (:ok? (grant/verify-attenuation-chain (:grant ok-child) [root-map] pol))))
        (is (false? (:ok? (grant/verify-attenuation-chain bad-child [root-map] pol))))
        (is (= :grant-attenuation-signer-mismatch (:error (grant/verify-attenuation-chain bad-child [root-map] pol))))
        (is (false? (:ok? (grant/verify-attenuation-chain bad-thresh-child [root-thresh] pol)))))
      ;; Vector M1: explicit :trust-anchors #{} & empty/partial request map fail closed
      (let [g-path (grant/sign-grant
                    (:private issuer)
                    {:bitecho/type :grant-v1
                     :grant/kind :write
                     :grant/issuer (:pid issuer)
                     :grant/subject (:pid holder)
                     :grant/network-uri net
                     :grant/genesis-cid gen-cid
                     :grant/subnet "bitecho.org/dev"
                     :grant/ops #{:pointer-put}
                     :grant/path-glob "patches/*"
                     :grant/budget {:kind :none}
                     :grant/not-before 1
                     :grant/expires 100})]
        (is (false? (:ok? (grant/verify-attenuation-chain g-path [] {:trust-anchors #{}}))))
        (is (= :grant-untrusted-root (:error (grant/verify-attenuation-chain g-path [] {:trust-anchors #{}}))))
        (is (false? (:ok? (grant/authorized? {:grant g-path :request {} :policy pol}))))
        (is (false? (:ok? (grant/authorized? {:grant g-path
                                              :request {:op :pointer-put :subnet "bitecho.org/dev" :actor (:pid holder)}
                                              :policy pol})))))
      ;; Nexus M1: BigInt / MAX_SAFE_INTEGER overflow safety in authorized? (:cap-ech & :bps) + generative check
      (let [g-max (grant/sign-grant
                   (:private issuer)
                   {:bitecho/type :grant-v1
                    :grant/kind :spend
                    :grant/issuer (:pid issuer)
                    :grant/subject (:pid holder)
                    :grant/network-uri net
                    :grant/genesis-cid gen-cid
                    :grant/subnet "bitecho.org/dev"
                    :grant/ops #{:transfer}
                    :grant/path-glob nil
                    :grant/budget {:kind :cap-ech :cap max-i :spent 1}
                    :grant/not-before 1
                    :grant/expires 100})
            r-ovf (grant/authorized? {:grant g-max
                                      :request {:op :transfer :subnet "bitecho.org/dev" :actor (:pid holder) :amount max-i}
                                      :policy pol})
            r-att (grant/attenuate-grant g-max (:private holder) {:grant/subject (:pid attacker) :grant/budget {:kind :cap-ech :cap max-i :spent 0}})
            r-bps (grant/authorized?
                   {:grant (grant/sign-grant
                            (:private issuer)
                            {:bitecho/type :grant-v1
                             :grant/kind :vault-spend
                             :grant/issuer (:pid issuer)
                             :grant/subject (:pid holder)
                             :grant/network-uri net
                             :grant/genesis-cid gen-cid
                             :grant/subnet "bitecho.org/dev"
                             :grant/ops #{:vault-spend-dac-spend}
                             :grant/path-glob nil
                             :grant/budget {:kind :bps :vault-id "vault-s2-max" :max-per-epoch-bps 500 :vault-balance max-i :spent-by-epoch {10 1000}}
                             :grant/not-before 1
                             :grant/expires 100})
                    :request {:op :vault-spend-dac-spend :subnet "bitecho.org/dev" :actor (:pid holder) :amount 10}
                    :policy pol})
            prop-ovf (tc/quick-check
                      25
                      (prop/for-all [amt (gen/fmap #(- max-i %) (gen/choose 0 50))
                                     sp (gen/choose 1 50)]
                                    (let [g (assoc g-max :grant/budget {:kind :cap-ech :cap max-i :spent sp})
                                          g-signed (grant/sign-grant (:private issuer) g)
                                          res (grant/authorized?
                                               {:grant g-signed
                                                :request {:op :transfer :subnet "bitecho.org/dev" :actor (:pid holder) :amount amt}
                                                :policy pol})]
                                      (if (> sp (- max-i amt))
                                        (and (false? (:ok? res)) (= :grant-budget-exceeded (:error res)))
                                        (true? (:ok? res))))))]
        (is (false? (:ok? r-ovf)))
        (is (= :grant-budget-exceeded (:error r-ovf)))
        (is (false? (:ok? r-att)))
        (is (= :grant-attenuation-budget-escalation (:error r-att)))
        (is (true? (:ok? r-bps)))
        (is (:pass? prop-ovf) (pr-str prop-ovf)))
      ;; Nexus M2: :grant/path-glob nil bypass & wildcard/dir/* denial on reserved paths
      (let [bad-write (grant/sign-grant
                       (:private issuer)
                       {:bitecho/type :grant-v1
                        :grant/kind :write
                        :grant/issuer (:pid issuer)
                        :grant/subject (:pid holder)
                        :grant/network-uri net
                        :grant/genesis-cid gen-cid
                        :grant/subnet "bitecho.org/dev"
                        :grant/ops #{:pointer-put}
                        :grant/path-glob nil
                        :grant/budget {:kind :none}
                        :grant/not-before 1
                        :grant/expires 100})
            nil-glob-spend (grant/sign-grant
                            (:private issuer)
                            {:bitecho/type :grant-v1
                             :grant/kind :spend
                             :grant/issuer (:pid issuer)
                             :grant/subject (:pid holder)
                             :grant/network-uri net
                             :grant/genesis-cid gen-cid
                             :grant/subnet "bitecho.org/dev"
                             :grant/ops #{:transfer}
                             :grant/path-glob nil
                             :grant/budget {:kind :cap-ech :cap 100 :spent 0}
                             :grant/not-before 1
                             :grant/expires 100})
            star-write (grant/sign-grant
                        (:private issuer)
                        {:bitecho/type :grant-v1
                         :grant/kind :write
                         :grant/issuer (:pid issuer)
                         :grant/subject (:pid holder)
                         :grant/network-uri net
                         :grant/genesis-cid gen-cid
                         :grant/subnet "bitecho.org/dev"
                         :grant/ops #{:pointer-put}
                         :grant/path-glob "*"
                         :grant/budget {:kind :none}
                         :grant/not-before 1
                         :grant/expires 100})
            dir-star-write (grant/sign-grant
                            (:private issuer)
                            {:bitecho/type :grant-v1
                             :grant/kind :write
                             :grant/issuer (:pid issuer)
                             :grant/subject (:pid holder)
                             :grant/network-uri net
                             :grant/genesis-cid gen-cid
                             :grant/subnet "bitecho.org/dev"
                             :grant/ops #{:pointer-put}
                             :grant/path-glob "dir/*"
                             :grant/budget {:kind :none}
                             :grant/not-before 1
                             :grant/expires 100})]
        (is (false? (:ok? (grant/validate-grant-schema bad-write))))
        (is (false? (:ok? (grant/authorized? {:grant nil-glob-spend
                                              :request {:op :transfer :subnet "bitecho.org/dev" :path "config/devnet/active.edn" :actor (:pid holder) :amount 1}
                                              :policy pol}))))
        (is (false? (:ok? (grant/authorized? {:grant star-write
                                              :request {:op :pointer-put :subnet "bitecho.org/dev" :path "config/devnet/active.edn" :actor (:pid holder)}
                                              :policy pol}))))
        (is (false? (:ok? (grant/authorized? {:grant star-write
                                              :request {:op :pointer-put :subnet "bitecho.org/dev" :path "anchor/sub1" :actor (:pid holder)}
                                              :policy pol}))))
        (is (false? (:ok? (grant/authorized? {:grant dir-star-write
                                              :request {:op :pointer-put :subnet "bitecho.org/dev" :path "dir/root" :actor (:pid holder)}
                                              :policy pol}))))
        (is (true? (:ok? (grant/authorized? {:grant star-write
                                             :request {:op :pointer-put :subnet "bitecho.org/dev" :path "patches/ok.patch" :actor (:pid holder)}
                                             :policy pol})))))
      ;; Nexus L1: malformed non-integer / invalid types in legacy adapters fail closed (0 ClassCastException)
      (is (false? (:ok? (grant/dac-v1->grant {:expires-epoch "soon" :scopes ["read"]}))))
      (is (false? (:ok? (grant/spend-dac->grant {:cap 100 :spent :bad :expiry-epoch 50}))))
      (is (false? (:ok? (grant/vault-dac->grant {:balance 1000} {:max-per-epoch-bps :bad :expires-epoch 50}))))
      (is (false? (:ok? (grant/caretaker->grant {:caretaker/expires-epoch "bad" :caretaker/allowed-verbs #{:read}}))))
      (is (false? (:ok? (grant/reader-entitlement->grant {:epoch-range [:a :b]}))))
      (is (false? (:ok? (grant/peer-rpc-grant->grant (:pid holder) {:allow #{:ping} :expires-epoch "never"}))))
      (is (false? (:ok? (grant/app-grant->grant {:scope :read :expires-at-ms :bad})))))))

(defspec ^{:doc "BIP-065 Wave 1: grant/authorized? ALWAYS fails closed on :legacy-adapter? true (even with :allow-legacy-adapter? true), while grant/evaluate-grant-policy enforces revocation, expiry, op, actor, and cap-ech budget."}
  prop-bip065-w1-fail-closed-authorized-and-evaluate-grant-policy 40
  (let [issuer (env2-h/kp-from-seed 191)
        holder (env2-h/kp-from-seed 192)
        net "devnet.bitecho.org"
        gen-cid "6666666666666666666666666666666666666666666666666666666666666666"]
    (prop/for-all [amt (gen/choose 1 400)
                   ep (gen/choose 1 120)
                   revoked? gen/boolean]
                  (let [sdac (assoc (spend-dac/issue-spend-dac
                                     (:spki-hex issuer) (:private issuer)
                                     {:dac-id "sd-w1" :holder (:spki-hex holder) :cap 200
                                      :issued-epoch 1 :expiry-epoch 50 :allowed-ops #{:blob-get-chunk}})
                                    :revoked? revoked?)
                        g-sdac (:grant (grant/spend-dac->grant sdac {:network-uri net :genesis-cid gen-cid}))
                        req {:op :blob-get-chunk :subnet "global" :path "blobs/x" :actor (:spki-hex holder) :amount amt}
                        auth-res (grant/authorized?
                                  {:grant g-sdac
                                   :request req
                                   :policy {:allow-legacy-adapter? true
                                            :legacy-adapter-verified? true
                                            :trust-anchors #{(:pid issuer)}
                                            :current-epoch ep}})
                        pol-res (grant/evaluate-grant-policy
                                 {:grant g-sdac
                                  :request req
                                  :policy {:allow-issuer-equals-subject? true
                                           :ignore-not-before? true
                                           :current-epoch ep}})]
                    (and (false? (:ok? auth-res))
                         (= :grant-legacy-adapter-forbidden (:error auth-res))
                         (cond
                           revoked? (and (false? (:ok? pol-res)) (= :grant-revoked (:error pol-res)))
                           (>= ep 50) (and (false? (:ok? pol-res)) (= :grant-expired (:error pol-res)))
                           (> amt 200) (and (false? (:ok? pol-res)) (= :grant-budget-exceeded (:error pol-res)))
                           :else (true? (:ok? pol-res))))))))

;; =============================================================================
;; Graduated from p2a_grant_revocation_persistence_test.cljc
;; =============================================================================

(def ^:private net-uri "devnet.bitecho.org")

(def ^:private gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private subnet-id "bitecho.org/dev")

(defn- make-test-policy
  [issuer]
  (let [base {:subnet/id subnet-id
              :subnet/parent-id "global"
              :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist
                            :gate/trust-anchors #{(:pid issuer)}
                            :gate/governance {:governance/type :cold-key-or-quorum :cold-pubkey (:pid issuer)
                                              :signers #{(:pid issuer)} :threshold 1}}
              :subnet/path-acl [{:pattern "subnet/policy" :principal {:type :governance}}]
              :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
              :subnet/replication {:replication/blobs :eager-push :replication/pointers :leader-election}}]
    (assoc base :subnet/genesis-policy-cid (subnet/policy-cid base))))

(defn- make-test-grant
  [issuer holder ops]
  (let [res (grant/issue-peer-rpc-grant
             (:private issuer)
             {:grant/issuer (:pid issuer)
              :grant/subject (:pid holder)
              :grant/network-uri net-uri
              :grant/genesis-cid gen-cid
              :grant/subnet subnet-id
              :grant/ops ops
              :grant/path-glob "svc/demo/**"
              :grant/not-before 1
              :grant/expires 100
              :grant/budget {:kind :none}})]
    (assert (:ok? res) (str "issue-peer-rpc-grant failed: " res))
    (:grant res)))

(defn- make-signed-rev
  [signer-kp gid epoch reason]
  (let [res (grant/sign-grant-revocation
             (:private signer-kp)
             {:bitecho/type :grant-revocation-v1
              :grant/id gid
              :grant/issuer (:pid signer-kp)
              :grant/network-uri net-uri
              :grant/genesis-cid gen-cid
              :grant/subnet subnet-id
              :grant/revoked-at-epoch epoch
              :grant/reason reason})]
    (assert (:ok? res) (str "sign-grant-revocation failed: " res))
    (:revocation res)))

(deftest monotonicity-and-rule5-diagnostics-test
  (let [issuer (env2-h/kp-from-seed 11)
        holder (env2-h/kp-from-seed 22)
        stranger (env2-h/kp-from-seed 33)
        g (make-test-grant issuer holder #{:capability-invoke :datalog-query})
        gid (:grant/id g)
        opts {:finalized-epoch 50 :pinned-anchors #{(:pid issuer)} :network-uri net-uri :genesis-cid gen-cid}]
    (testing "apply-grant-revocation emits counted :fx/diagnose on :ignored-stale"
      (let [r20 (make-signed-rev issuer gid 20 :key-compromise)
            r10 (make-signed-rev issuer gid 10 :other)
            f1 (grant/apply-grant-revocation nil r20 opts)
            fstale (grant/apply-grant-revocation (:state f1) r10 opts)
            fx (first (:effects fstale))]
        (is (= :revoked (:status f1)))
        (is (= :ignored-stale (:status fstale)))
        (is (= (:state f1) (:state fstale)))
        (is (= 1 (count (:effects fstale))))
        (is (= :fx/diagnose (:fx/type fx)))
        (is (= :grant-revocation-ignored-stale (:code fx)))
        (is (= :grant-revocation-ignored-stale (:reason fx)))
        (is (= :info (:severity fx)))
        (is (= gid (:grant-id fx)))
        (is (= 10 (:epoch fx)))
        (is (= 20 (:existing-epoch fx)))))

    (testing "hydrate-grant-revocations derives :revoked-ids from :by-grant-id without drift"
      (let [r20 (make-signed-rev issuer gid 20 :key-compromise)]
        (is (= {:by-grant-id {} :revoked-ids #{}} (grant/hydrate-grant-revocations nil)))
        (is (= {:by-grant-id {} :revoked-ids #{}} (grant/hydrate-grant-revocations {})))
        (is (= {:by-grant-id {} :revoked-ids #{}}
               (grant/hydrate-grant-revocations {:revoked-ids #{"phantom-drifted-id"}})))
        (is (= {:by-grant-id {gid r20} :revoked-ids #{gid}}
               (grant/hydrate-grant-revocations {:by-grant-id {gid r20} :revoked-ids #{}})))))

    (testing "normalize-wire-grant-v1 handles JSON/string/snake_case keys for grant & revocation; peer_rpc delegates"
      (let [r20 (make-signed-rev issuer gid 20 :key-compromise)
            to-wire-proof (fn [p]
                            (into {}
                                  (map (fn [[k v]]
                                         [(str/replace (name k) "-" "_")
                                          (if (keyword? v) (name v) v)]))
                                  p))
            wire-rev {"bitecho/type" "grant-revocation-v1"
                      "grant/id" gid
                      "grant/issuer" (:pid issuer)
                      "grant/network_uri" net-uri
                      "grant/genesis_cid" gen-cid
                      "grant/subnet" subnet-id
                      "grant/revoked_at_epoch" 20
                      "grant/reason" "key-compromise"
                      "grant/proof" (to-wire-proof (:grant/proof r20))}
            norm-g (grant/normalize-wire-grant-v1 wire-rev)
            norm-p (peer-rpc/normalize-wire-grant-v1 wire-rev)]
        (is (= norm-g norm-p))
        (is (= :grant-revocation-v1 (:bitecho/type norm-g)))
        (is (= :key-compromise (:grant/reason norm-g)))
        (is (true? (:ok? (grant/verify-grant-revocation norm-g opts))))))

    (testing "Generative replay-grant-revocations monotonicity, duplicate, conflict, stale & forged invariants"
      (let [reasons [:key-compromise :policy-change :superseded :expired-early :operator-revoke :other]
            pre-revs (into {}
                           (for [ep [5 10 15 20 25]
                                 rsn reasons]
                             [[ep rsn] (make-signed-rev issuer gid ep rsn)]))
            forged-rev (make-signed-rev stranger gid 30 :key-compromise)
            step-gen (gen/one-of
                      [(gen/fmap (fn [[ep rsn]] {:kind :valid :ep ep :rev (get pre-revs [ep rsn])})
                                 (gen/tuple (gen/elements [5 10 15 20 25]) (gen/elements reasons)))
                       (gen/return {:kind :forged :rev forged-rev})])
            prop-res (tc/quick-check
                      40
                      (prop/for-all [steps (gen/vector step-gen 1 12)]
                                    (let [revs (mapv :rev steps)
                                          res (grant/replay-grant-revocations nil revs opts)
                                          valid-eps (keep #(when (= :valid (:kind %)) (:ep %)) steps)
                                          st (:state res)
                                          fxs (:effects res)]
                                      (and (= (:revoked-ids st) (set (keys (:by-grant-id st))))
                                           (if (seq valid-eps)
                                             (and (contains? (:revoked-ids st) gid)
                                                  (= (apply max valid-eps)
                                                     (get-in st [:by-grant-id gid :grant/revoked-at-epoch])))
                                             (empty? (:revoked-ids st)))
                                           (every? #(= :fx/diagnose (:fx/type %)) fxs)
                                           (let [forged-cnt (count (filter #(= :forged (:kind %)) steps))]
                                             (= forged-cnt
                                                (count (filter #(= :grant-revocation-unauthorized-issuer (:code %)) fxs))))))))]
        (is (true? (:result prop-res)) (str "quick-check failed: " prop-res))))))

(deftest persistence-roundtrip-and-legacy-hydration-test
  (let [issuer (env2-h/kp-from-seed 41)
        holder (env2-h/kp-from-seed 42)
        g (make-test-grant issuer holder #{:capability-invoke :datalog-query})
        gid (:grant/id g)
        r20 (make-signed-rev issuer gid 20 :operator-revoke)
        opts {:finalized-epoch 30 :pinned-anchors #{(:pid issuer)} :network-uri net-uri :genesis-cid gen-cid}
        base-st (hub-pers/init-light-state {:pubkey (:spki-hex holder)}
                                           {:trusted-dac-anchors #{(:pid issuer)}
                                            :network-uri net-uri
                                            :network-genesis-cid gen-cid})]
    (testing "init-light-state initializes :grant-revocations"
      (is (= {:by-grant-id {} :revoked-ids #{}} (:grant-revocations base-st))))

    (testing "encode-light-state -> decode-light-state -> hydrate-light-state-after-decode preserves :grant-revocations"
      (let [applied (grant/apply-grant-revocation (:grant-revocations base-st) r20 opts)
            st-with-rev (assoc base-st :grant-revocations (:state applied))
            encoded (hub-pers/encode-light-state st-with-rev)
            decoded (hub-pers/decode-light-state encoded)
            hydrated (hub-pers/hydrate-light-state-after-decode decoded)
            grev (:grant-revocations hydrated)]
        (is (= #{gid} (:revoked-ids grev)))
        (is (= (:revoked-ids grev) (set (keys (:by-grant-id grev)))))
        (is (= 20 (get-in grev [:by-grant-id gid :grant/revoked-at-epoch])))))

    (testing "Legacy snapshot lacking :grant-revocations hydrates cleanly and preserves :revoked-dacs"
      (let [legacy-st (-> base-st
                          (dissoc :grant-revocations)
                          (assoc :revoked-dacs #{"legacy-dac-1"}))
            encoded (hub-pers/encode-light-state legacy-st)
            decoded (hub-pers/decode-light-state encoded)
            hydrated (hub-pers/hydrate-light-state-after-decode decoded)]
        (is (= {:by-grant-id {} :revoked-ids #{}} (:grant-revocations hydrated)))
        (is (= #{"legacy-dac-1"} (:revoked-dacs hydrated)))))))

(deftest live-exec-dac-revoke-subnet-rpc-and-status-test
  (let [issuer (env2-h/kp-from-seed 51)
        holder (env2-h/kp-from-seed 52)
        stranger (env2-h/kp-from-seed 53)
        g (make-test-grant issuer holder #{:capability-invoke :datalog-query})
        gid (:grant/id g)
        r20 (make-signed-rev issuer gid 20 :key-compromise)
        r10 (make-signed-rev issuer gid 10 :other)
        r-forged (make-signed-rev stranger gid 25 :key-compromise)
        st0 (-> (hub-pers/init-light-state {:pubkey (:spki-hex holder)}
                                           {:trusted-dac-anchors #{(:pid issuer)}
                                            :network-uri net-uri
                                            :network-genesis-cid gen-cid})
                (assoc :epoch 30 :dac g))]
    (testing "exec-dac-revoke routes :grant-revocation-v1, mirrors :revoked-dacs, clears matching :dac, bumps diagnostics"
      (let [[st1 fx1] (hub-econ/exec-dac-revoke st0 {"revocation" r20})
            [st2 fx-stale] (hub-econ/exec-dac-revoke st1 {"revocation" r10})
            [st3 fx-forged] (hub-econ/exec-dac-revoke st2 {"revocation" r-forged})
            resp1 (:payload (first fx1))
            resp-stale (:payload (first fx-stale))
            resp-forged (:payload (first fx-forged))]
        (is (= {"ok" true "revoked" true "status" "revoked" "grant_id" gid}
               (select-keys resp1 ["ok" "revoked" "status" "grant_id"])))
        (is (nil? (:dac st1)))
        (is (contains? (get-in st1 [:grant-revocations :revoked-ids]) gid))
        (is (contains? (:revoked-dacs st1) gid))
        (is (= "ignored-stale" (get resp-stale "status")))
        (is (= 1 (get-in st2 [:diagnostics :grant-revocation-ignored-stale])))
        (is (false? (get resp-forged "ok")))
        (is (= 1 (get-in st3 [:diagnostics :grant-revocation-unauthorized-issuer])))
        (is (= 1 (get (:payload (first (second (hub-ops/exec-status st2 1000)))) "grant_revocations_count")))))

    (testing "exec-dac-revoke preserves legacy bitecho-dac-revoke-v1 compatibility"
      (let [leg-dac (hub-econ/create-dac (:private issuer)
                                         {:anchor-pubkey (:spki-hex issuer)
                                          :agent-pubkey (:spki-hex holder)
                                          :issued-epoch 1
                                          :expires-epoch 100
                                          :max-spend-per-epoch 100
                                          :scopes [:relay]})
            leg-rev (hub-econ/create-dac-revocation (:private issuer)
                                                    {:dac-id (:dac-id leg-dac)
                                                     :anchor-pubkey (:spki-hex issuer)
                                                     :agent-pubkey (:spki-hex holder)
                                                     :revoked-epoch 10})
            st-leg (assoc st0 :dac leg-dac)
            [st-out fx-out] (hub-econ/exec-dac-revoke st-leg {"revocation" leg-rev})
            resp (:payload (first fx-out))]
        (is (true? (get resp "ok")))
        (is (= (:dac-id leg-dac) (get resp "dac_id")))
        (is (nil? (:dac st-out)))
        (is (contains? (:revoked-dacs st-out) (:dac-id leg-dac)))))

    (let [svc (assoc (service-gw/make-native-datalog-service-spec {:price-ech 0 :settlement-mode :free :advertise? false})
                     :executor-id :exec/datalog :require-grant? true)
          [pipe0 _] (rpc-pipe/register-service
                     (rpc-pipe/init-pipeline-state {:provider-principal (:pid issuer) :signing-configured? true}) svc)
          call-req {:service-id service-gw/native-datalog-service-id :op :datalog-query :req-id "req-1"
                    :sender (:pid holder) :subnet subnet-id :path "svc/demo/run" :grant g :payload {:datalog {:where []}} :now-ms 1000}
          grant-pol {:current-epoch 30 :network-uri net-uri :genesis-cid gen-cid :trust-anchors #{(:pid issuer)}}
          revoked-fx? #(some (fn [e] (and (= :fx/diagnose (:fx/type e)) (= :rpc-unauthorized (:code e)) (= :grant-revoked (:grant-error e)))) %)]
      (testing "core/subnet :grant-revocation event arm + rpc/server_ctx + rpc/pipeline fail-closed"
        (let [init-res (subnet/init-subnet-instance (make-test-policy issuer))
              inst0 (assoc (:instance init-res) :network-uri net-uri :network-genesis-cid gen-cid)
              _ (is (true? (:ok? init-res)))
              _ (is (= {:by-grant-id {} :revoked-ids #{}} (:grant-revocations inst0)))
              make-ctx #(assoc (server-ctx/build-server-rpc-ctx {:config {:trusted-dac-anchors #{(:pid issuer)}}
                                                                 :subnet-read-fn (constantly %) :current-epoch-fn (constantly 30)})
                               :subnet subnet-id :grant-policy grant-pol)
              [_ fx-before] (rpc-pipe/admit-call pipe0 call-req (make-ctx inst0))
              sub-rev-res (subnet/reduce-subnet inst0 {:type :grant-revocation :revocation r20 :epoch 30})
              inst1 (:state sub-rev-res)
              inst2 (:state (subnet/reduce-subnet inst1 {:type :grant-revocation :revocation r10 :epoch 30}))
              sctx-after (make-ctx inst1)
              [_ fx-after] (rpc-pipe/admit-call pipe0 (assoc call-req :req-id "req-2") sctx-after)]
          (is (some #(= :fx/exec (:fx/type %)) fx-before))
          (is (true? (:applied? sub-rev-res)))
          (is (= :revoked (:status sub-rev-res)))
          (is (contains? (get-in inst1 [:grant-revocations :revoked-ids]) gid))
          (is (contains? (:revoked-dac-ids (subnet/pointer-verify-ctx inst1 (:pid holder) 1000)) gid))
          (is (= 1 (get-in inst2 [:diagnostics :grant-revocation-ignored-stale])))
          (is (contains? (:revoked-ids sctx-after) gid))
          (is (contains? (:revoked-dacs sctx-after) gid))
          (is (revoked-fx? fx-after))))

      (testing "Legacy :revoked-dacs unioned into rpc/pipeline authorization checks"
        (let [[_ fx] (rpc-pipe/admit-call pipe0 (assoc call-req :req-id "req-leg")
                                          {:subnet subnet-id :revoked-dacs #{gid} :grant-policy grant-pol})]
          (is (revoked-fx? fx)))))))

(defspec ^{:doc "C4: subnet/reduce-subnet :grant-revocation never trusts event-supplied :pinned-anchors."}
  prop-c4-subnet-grant-revocation-ignores-event-pinned-anchors 30
  (prop/for-all [rev-ep (gen/choose 1 50)
                 reason (gen/elements [:key-compromise :operator-revoke :other])]
                (let [issuer (env2-h/kp-from-seed 61)
                      holder (env2-h/kp-from-seed 62)
                      attacker (env2-h/kp-from-seed 63)
                      g (make-test-grant issuer holder #{:capability-invoke})
                      gid (:grant/id g)
                      forged-rev (make-signed-rev attacker gid rev-ep reason)
                      inst0 (assoc (:instance (subnet/init-subnet-instance (make-test-policy issuer)))
                                   :network-uri net-uri :network-genesis-cid gen-cid :epoch 60)
                      res (subnet/reduce-subnet inst0 {:type :grant-revocation
                                                       :revocation forged-rev
                                                       :pinned-anchors #{(:pid attacker)}
                                                       :finalized-epoch 60})]
                  (and (false? (:applied? res))
                       (= :grant-revocation-unauthorized-issuer (:error res))
                       (not (contains? (get-in res [:state :revoked-dac-ids]) gid))
                       (not (contains? (get-in res [:state :grant-revocations :revoked-ids]) gid))))))
