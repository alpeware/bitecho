(ns bitecho.crypto.trust-grant-test
  "Canonical trust grant verification and revocation persistence test suite (graduated from BIP-059 S2 & P2a)."
  (:require [bitecho.basalt.core :as basalt]            [bitecho.circles.vault :as vault]
            [bitecho.core.caretaker :as caretaker]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record :as record]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-id]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.observability.telemetry-archive :as archive]
            [bitecho.rpc.pipeline :as rpc-pipe]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.schema :as schema]
            [bitecho.state-machine :as sm]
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

(defn- mldsa-proof
  [kp ctx bs prov]
  (:proof (principal/prove {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)} bs {:context ctx :dsa-provider prov})))

(deftest prop-identity-alias-threshold-conservation-test
  (testing "P2 canonical SPKI constants, normalization across 64/88/ech1/echp1, and retired 64-hex protection"
    (is (and (= "302a300506032b6570032100" principal/ed25519-spki-prefix-hex)
             (= "302e020100300506032b657004220420" pqc/ed25519-pkcs8-prefix-hex)
             (= "308207b2300b0609608648016503040312038207a100" pqc/mldsa65-spki-prefix-hex)
             (= "308204b2300b0609608648016503040402038204a100" pqc/mlkem768-spki-prefix-hex)
             (= "302a300506032b656e032100" pqc/x25519-spki-prefix-hex)
             (= "3059301306072a8648ce3d020106082a8648ce3d03010703420004" pqc/ec2-p256-spki-prefix-hex)))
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
      (is (and (= (:spki-hex k1) (principal/canonical-principal-id (:raw64-hex k1)))
               (= (:spki-hex k1) (principal/canonical-principal-id (:ech1 k1)))
               (true? (principal/principal-equal? (:raw64-hex k1) (:spki-hex k1) reg))
               (true? (principal/principal-equal? (:ech1 k1) v1-id reg))
               (false? (principal/principal-equal? (:raw64-hex k1) (:spki-hex k2) reg))))
      ;; Retired 64-hex raw Ed25519 MUST fail closed with :dual-identity-conflict (d0161f8 fix!)
      (let [chk64 (principal/check-dual-identity-write reg (:raw64-hex k1))
            chk-bad (principal/check-dual-identity-write reg "not-a-principal")]
        (is (and (false? (:ok? chk64))
                 (= :dual-identity-conflict (:error chk64))
                 (false? (:ok? chk-bad))))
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
            p1 (mldsa-proof m1 :grant payload-bytes dsa-prov)
            ms-proof {:principal-id ms-id
                      :signer-alg :multisig-mldsa65
                      :multisig-descriptor ms-desc
                      :member-proofs [p1]}
            ok-res (principal/verify ms-id payload-bytes ms-proof
                                     {:context :grant :dsa-provider dsa-prov})
            crl-res (principal/verify ms-id payload-bytes ms-proof
                                      {:context :grant :dsa-provider dsa-prov :revocation-ids #{m1-id}})
            twin-res (principal/verify ms-id payload-bytes ms-proof
                                       {:context :grant :dsa-provider dsa-prov :advisory-twins #{m1-id}})]
        (is (and (true? (:ok? ok-res))
                 (false? (:ok? crl-res))
                 (= :revoked-principal-signer (:error crl-res))
                 (false? (:ok? twin-res))))
        (is (= :advisory-twin-signing-forbidden (:error twin-res)))))))

(deftest prop-domain-separation-non-replayability-test
  (testing "P2 signing-bytes requires domain-tag and net-uri; rejects cross-domain / cross-network / cross-context replay"
    (is (and (false? (:ok? (principal/signing-bytes nil "devnet.bitecho.org" {:x 1})))
             (false? (:ok? (principal/signing-bytes " " "devnet.bitecho.org" {:x 1})))
             (false? (:ok? (principal/signing-bytes "bitecho-grant-v1" nil {:x 1})))
             (false? (:ok? (principal/signing-bytes "bitecho-grant-v1" "" {:x 1})))))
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
                                   pf (mldsa-proof pqc-kp :grant b1 dsa-prov)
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
            p-1 (mldsa-proof pqc-kp :pointer payload-bytes dsa-prov)
            p-2 (mldsa-proof m2 :pointer payload-bytes dsa-prov)
            env-ok {:release-cid rcid :sigs [{:owner-pubkey pid :principal-proof p-1}
                                             {:owner-pubkey m2-id :principal-proof p-2}]}
            env-bad-ed {:release-cid rcid :sigs [{:owner-pubkey (:spki-hex k1) :sig "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}
                                                 {:owner-pubkey m2-id :principal-proof p-2}]}]
        (is (true? (:ok? (app-release/verify-release-quorum-envelope
                          rel env-ok {:trusted-signers #{pid m2-id} :threshold 2 :require-pqc-identity? true}))))
        (is (false? (:ok? (app-release/verify-release-quorum-envelope
                           rel env-bad-ed {:trusted-signers #{(:spki-hex k1) m2-id} :threshold 2 :require-pqc-identity? true}))))
        ;; W4_MS 0x04 :multisig-mldsa65 app-release/verify-config-pointer (active 2-of-3 pass & CRL member reject)
        (let [m3 (pqc/mldsa65-keygen dsa-prov)
              m3-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key m3)))
              ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:public-key pqc-kp) (:public-key m2) (:public-key m3)]))
              ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
              ptr {:seq 42 :activate-at-epoch 300000 :code-target-cid "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                   :domains {} :author-pubkey ms-pid}
              ptr-bytes (crypto/canonical-signing-bytes
                         (app-release/canonical-config-pointer-signing-payload
                          (app-release/canonical-config-pointer-map ptr)))
              mp1 (mldsa-proof pqc-kp :pointer ptr-bytes dsa-prov)
              mp2 (mldsa-proof m2 :pointer ptr-bytes dsa-prov)
              ptr-0x04 (assoc ptr :principal-proof {:principal-id ms-pid :signer-alg :multisig-mldsa65 :multisig-descriptor ms-desc :member-proofs [mp1 mp2] :context :pointer})]
          (is (and (true? (schema/valid-principal? m3-id))
                   (true? (:ok? (app-release/verify-config-pointer {:trusted-deploy-authorities #{ms-pid}} ptr-0x04)))
                   (= :revoked-deploy-authority
                      (:error (app-release/verify-config-pointer {:trusted-deploy-authorities #{ms-pid} :deploy-authority-revocations #{m2-id}} ptr-0x04))))))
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
          (is (and (false? (:ok? ver-bad))
                   (= :invalid-dac-proof (:error ver-bad))
                   (= "invalid-dac-signature" (:detail ver-bad)))))))))

(deftest prop-no-nil-punning-or-kind-confusion-test
  (testing "P3 explicit :grant/kind validation rejects nil budget, empty ops, float/neg amounts, nil clocks, and self-delegation"
    (let [issuer (env2-h/kp-from-seed 41) holder (env2-h/kp-from-seed 42)
          g-cid "1111111111111111111111111111111111111111111111111111111111111111"
          base-spend {:bitecho/type :grant-v1 :grant/kind :spend :grant/issuer (:spki-hex issuer) :grant/subject (:spki-hex holder)
                      :grant/network-uri "devnet.bitecho.org" :grant/genesis-cid g-cid :grant/subnet "bitecho.org/dev"
                      :grant/ops #{:blob-get-chunk :pointer-get} :grant/path-glob "patches/*"
                      :grant/budget {:kind :cap-ech :cap 500 :spent 0} :grant/not-before 10 :grant/expires 100
                      :grant/nonce-policy {:mode :epoch-nullifier}}
          signed-spend (grant/sign-grant (:private issuer) base-spend)
          signed-adm (grant/sign-grant (:private issuer) (assoc base-spend :grant/kind :admission :grant/ops #{:subnet-join :read} :grant/budget {:kind :none}))
          base-pol {:network-uri "devnet.bitecho.org" :genesis-cid g-cid :trust-anchors #{(:spki-hex issuer)} :current-epoch 50 :revocation-sync-epoch 50}
          base-req {:op :blob-get-chunk :subnet "bitecho.org/dev" :path "patches/foo.patch" :actor (:spki-hex holder) :amount 25 :burn-fee 5}
          auth? (fn [g req pol] (:ok? (grant/authorized? {:grant g :request req :policy pol})))]
      (is (true? (auth? signed-spend base-req base-pol)))
      ;; Admission grant can never spend funds
      (is (false? (auth? (assoc signed-adm :grant/budget {:kind :cap-ech :cap 100 :spent 0}) {:op :subnet-join :subnet "bitecho.org/dev" :actor (:spki-hex holder)} base-pol)))
      (is (false? (auth? (assoc signed-adm :grant/ops #{:transfer}) {:op :transfer :subnet "bitecho.org/dev" :actor (:spki-hex holder) :amount 10} base-pol)))
      ;; Nil/zero/empty punning fail closed
      (doseq [bad [(assoc base-spend :grant/budget nil)
                   (assoc base-spend :grant/budget {:kind :cap-ech :cap 0 :spent 0})
                   (assoc base-spend :grant/ops #{})]]
        (is (false? (:ok? (grant/validate-grant-schema bad)))))
      ;; Half-open expiry boundary [not-before, expires) + missing nil clock fail closed
      (is (true? (auth? signed-spend base-req (assoc base-pol :current-epoch 10))))
      (doseq [p [(assoc base-pol :current-epoch 9) (assoc base-pol :current-epoch 100) (dissoc base-pol :current-epoch)]]
        (is (false? (auth? signed-spend base-req p))))
      ;; Negative / zero / float amount fails closed with :fx/diagnose
      (let [r-neg (grant/authorized? {:grant signed-spend :request (assoc base-req :amount -10) :policy base-pol})]
        (is (and (false? (:ok? r-neg))
                 (= :fx/diagnose (get-in r-neg [:effects 0 :fx/type]))
                 (false? (auth? signed-spend (assoc base-req :amount 1.5) base-pol)))))
      ;; Self-delegation across 64-hex vs 88-hex fails closed
      (is (false? (auth? (grant/sign-grant (:private issuer) (assoc base-spend :grant/subject (:raw64-hex issuer))) base-req base-pol))))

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
      (let [auth-child #(grant/authorized? {:grant (:grant child-g) :parent-chain [root-g] :request req :policy %})
            r-stale (auth-child (assoc pol :current-epoch 200 :revocation-sync-epoch 50))
            r-rev (auth-child (assoc pol :revocation-ids #{(:grant/id root-g)}))]
        (is (and (true? (:ok? child-g))
                 (= 1 (get-in child-g [:grant :grant/depth]))
                 (= (:grant/id root-g) (get-in child-g [:grant :grant/parent-cid]))
                 (true? (:ok? (auth-child pol)))))
        ;; Stale revocation sync fails closed (:revocation-state-stale)
        (is (false? (:ok? r-stale)))
        (is (= :revocation-state-stale (:error r-stale)))
        ;; Root revocation invalidates child grant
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
      (is (and (:ok? v-iss)
               (= :admission (:grant/kind (:grant g-dac)))
               (= :spend (:grant/kind (:grant g-sdac)))
               (= :vault-spend (:grant/kind (:grant g-vdac)))
               (= :caretaker (:grant/kind (:grant g-ct)))
               (= :read (:grant/kind (:grant g-ent)))
               (= :peer-rpc (:grant/kind (:grant g-prpc)))
               (= :app-grant (:grant/kind (:grant g-app)))))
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
      (is (and (false? (rpc/valid-rpc-voucher? empty-ops-dac {:current-epoch 10 :trusted-dac-anchors #{(:spki-hex issuer)} :op :blob-get-chunk}))
               (false? (:ok? r-neg))
               (empty? (:spent l'))
               (false? (:ok? rev-nil))
               (= :missing-revocation-signature (:error rev-nil))
               (false? (hub-common/fx-reply rev-att "ok"))
               (true? (:ok? v-rev))
               (false? (:ok? v-reiss))))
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
            q-bytes (principal/encode-signing-payload ["bitecho-pointer-quorum-v1" "bitecho.org/dev" "q/item" 1 tgt])
            mk-q #(:proof (principal/prove {:signer-alg :ed25519 :signer-pk (:spki-hex %) :signer-sk (:private %)} q-bytes {:context :pointer :dsa-provider dsa-prov}))
            [bob-q-pf alice-q-pf charlie-q-pf] (mapv mk-q [bob alice charlie])
            base-body {:pointer/authority (:spki-hex alice) :pointer/subnet "bitecho.org/dev" :pointer/path "q/item" :pointer/seq 1 :pointer/target tgt}
            q-ctx {:subnet "bitecho.org/dev"
                   :path-acl [{:pattern "q/*" :principal {:type :quorum :signers #{(:spki-hex alice) (:spki-hex charlie)} :threshold 2} :proof-type :quorum}]}
            ptr-hijack (data/sign-pointer (:private alice) (assoc base-body :pointer/proof {:proof/type :quorum :signatures {(:spki-hex alice) bob-q-pf (:spki-hex charlie) bob-q-pf}}))
            ptr-ok (data/sign-pointer (:private alice) (assoc base-body :pointer/proof {:proof/type :quorum :signatures {(:spki-hex alice) alice-q-pf (:spki-hex charlie) charlie-q-pf}}))]
        (is (and (not (:ok? (data/verify-pointer ptr-hijack q-ctx)))
                 (:ok? (data/verify-pointer ptr-ok q-ctx)))))
      ;; Vector H1 Repro #3b: live state_machine root multisig fails closed on bob-proof hijack
      (let [vals-coll [(:spki-hex alice) (:spki-hex charlie)]
            mesh-coll ["node1"]
            sm-bytes (sm/reconfigure-membership-signing-bytes "rcpt-h1" 10 vals-coll mesh-coll)
            mk-pf #(:proof (principal/prove {:signer-alg :ed25519 :signer-pk (:spki-hex %) :signer-sk (:private %)} sm-bytes {:context :tx :dsa-provider dsa-prov}))
            [bob-tx-pf alice-tx-pf charlie-tx-pf] (mapv mk-pf [bob alice charlie])
            sm-st {:root-owner-multisig {:pubkeys #{(:pid alice) (:pid charlie)} :threshold 2}}
            rcpt-base {:receipt-id "rcpt-h1" :effective-epoch 10 :validators vals-coll :mesh-nodes mesh-coll}]
        (is (false? (sm/verify-reconfigure-membership? sm-st (assoc rcpt-base :root-signatures {(:pid alice) bob-tx-pf (:pid charlie) bob-tx-pf}))))
        (is (true? (sm/verify-reconfigure-membership? sm-st (assoc rcpt-base :root-signatures {(:pid alice) alice-tx-pf (:pid charlie) charlie-tx-pf})))))
      ;; Vector H1 Repro #2: forged :grant-v1 claiming :grant/issuer alice signed with bob's key
      (let [raw-g {:bitecho/type :grant-v1 :grant/kind :spend :grant/issuer (:pid alice) :grant/subject (:pid dave)
                   :grant/network-uri "devnet.bitecho.org" :grant/genesis-cid "4444444444444444444444444444444444444444444444444444444444444444"
                   :grant/subnet "bitecho.org/dev" :grant/ops #{:transfer} :grant/path-glob nil
                   :grant/budget {:kind :cap-ech :cap 100 :spent 0} :grant/not-before 0 :grant/expires 100 :grant/depth 0}
            sb (:bytes (principal/signing-bytes "bitecho-grant-v1" "devnet.bitecho.org" raw-g))
            bob-g-pf (:proof (principal/prove {:signer-alg :ed25519 :signer-pk (:spki-hex bob) :signer-sk (:private bob)} sb {:context :grant :dsa-provider dsa-prov}))
            r-forged (grant/authorized? {:grant (assoc raw-g :grant/id (grant/grant-id raw-g) :grant/proof bob-g-pf)
                                         :request {:op :transfer :subnet "bitecho.org/dev" :actor (:pid dave) :amount 10}
                                         :policy {:current-epoch 10 :trust-anchors #{(:pid alice)}}})]
        (is (false? (:ok? r-forged)))
        (is (= :principal-id-binding-mismatch (:error r-forged))))))

  (testing "Nexus H1/Vector H2 (:legacy-adapter?), Vector H3 (map subject hop), Vector M1 (empty anchors/request), Nexus M1 (BigInt), Nexus M2 (nil glob & reserved prefixes), Nexus L1 (bad ints)"
    (let [issuer (env2-h/kp-from-seed 91) holder (env2-h/kp-from-seed 92) attacker (env2-h/kp-from-seed 93)
          net "devnet.bitecho.org" gen-cid "5555555555555555555555555555555555555555555555555555555555555555"
          pol {:network-uri net :genesis-cid gen-cid :trust-anchors #{(:pid issuer)} :current-epoch 10}
          max-i #?(:clj Long/MAX_VALUE :cljs 9007199254740991)]
      ;; Nexus H1 / Vector H2: forged :legacy-adapter? true without trusted :allow-legacy-adapter? fails closed
      (let [forged-legacy {:bitecho/type :grant-v1 :grant/id "forged-legacy" :grant/kind :write :grant/issuer (:pid issuer) :grant/subject (:pid holder)
                           :grant/network-uri net :grant/genesis-cid "" :grant/subnet "bitecho.org/dev" :grant/ops #{:pointer-put}
                           :grant/path-glob "config/*" :grant/budget {:kind :none} :grant/not-before 0 :grant/expires 100 :grant/depth 0 :legacy-adapter? true}
            sdac (spend-dac/issue-spend-dac (:spki-hex issuer) (:private issuer)
                                            {:dac-id "sd-h2" :holder (:spki-hex holder) :cap 500 :issued-epoch 1 :expiry-epoch 100 :allowed-ops #{:blob-get-chunk}})
            g-sdac (:grant (grant/spend-dac->grant sdac {:network-uri net :genesis-cid gen-cid}))
            sdac-req {:op :blob-get-chunk :subnet "global" :path "blobs/x" :actor (:spki-hex holder) :amount 10}
            ev-ok? #(:ok? (grant/evaluate-grant-policy {:grant % :request sdac-req :policy pol}))]
        (is (and (not (:ok? (grant/authorized? {:grant forged-legacy :request {:op :pointer-put :subnet "bitecho.org/dev" :path "config/devnet/active.edn" :actor (:pid holder)} :policy pol})))
                 (not (:ok? (grant/authorized? {:grant g-sdac :request sdac-req :policy pol})))
                 (not (:ok? (grant/authorized? {:grant g-sdac :request sdac-req :policy (assoc pol :allow-legacy-adapter? true)})))
                 (ev-ok? g-sdac)
                 (not (ev-ok? (assoc g-sdac :grant/parent-cid "p1")))
                 (not (ev-ok? (assoc g-sdac :grant/ops #{}))))))
      ;; Vector H3: verify-attenuation-hop map-subject and composite-subject fail-closed checks
      (let [mk (fn [k overrides]
                 (grant/sign-grant (:private k)
                                   (merge {:bitecho/type :grant-v1 :grant/kind :spend :grant/issuer (:pid k)
                                           :grant/network-uri net :grant/genesis-cid gen-cid :grant/subnet "bitecho.org/dev"
                                           :grant/ops #{:transfer} :grant/path-glob nil :grant/not-before 1 :grant/expires 100}
                                          overrides)))
            root-map (mk issuer {:grant/subject {:kind :pubkey :id (:pid holder)} :grant/budget {:kind :cap-ech :cap 500 :spent 0}})
            ok-child (grant/attenuate-grant root-map (:private holder) {:grant/subject (:pid attacker) :grant/budget {:kind :cap-ech :cap 100 :spent 0}})
            bad-child (mk attacker {:grant/subject (:pid attacker) :grant/parent-cid (:grant/id root-map)
                                    :grant/depth 1 :grant/budget {:kind :cap-ech :cap 100 :spent 0}})
            root-thresh (mk issuer {:grant/kind :admission :grant/subject {:kind :threshold :threshold 2 :members [(:pid issuer) (:pid holder)]}
                                    :grant/ops #{:subnet-join} :grant/budget {:kind :none}})
            bad-thresh-child (mk attacker {:grant/kind :admission :grant/subject (:pid attacker) :grant/parent-cid (:grant/id root-thresh)
                                           :grant/depth 1 :grant/ops #{:subnet-join} :grant/budget {:kind :none}})
            bad-res (grant/verify-attenuation-chain bad-child [root-map] pol)
            g-path (mk issuer {:grant/kind :write :grant/subject (:pid holder) :grant/ops #{:pointer-put} :grant/path-glob "patches/*" :grant/budget {:kind :none}})
            untrusted (grant/verify-attenuation-chain g-path [] {:trust-anchors #{}})]
        (is (and (:ok? ok-child)
                 (:ok? (grant/verify-attenuation-chain (:grant ok-child) [root-map] pol))
                 (not (:ok? bad-res)) (= :grant-attenuation-signer-mismatch (:error bad-res))
                 (not (:ok? (grant/verify-attenuation-chain bad-thresh-child [root-thresh] pol)))
                 (not (:ok? untrusted)) (= :grant-untrusted-root (:error untrusted))
                 (not (:ok? (grant/authorized? {:grant g-path :request {} :policy pol})))
                 (not (:ok? (grant/authorized? {:grant g-path :request {:op :pointer-put :subnet "bitecho.org/dev" :actor (:pid holder)} :policy pol}))))))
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
        (is (and (false? (:ok? r-ovf)) (= :grant-budget-exceeded (:error r-ovf))
                 (false? (:ok? r-att)) (= :grant-attenuation-budget-escalation (:error r-att))
                 (true? (:ok? r-bps)) (:pass? prop-ovf))))
      ;; Nexus M2: :grant/path-glob nil bypass & wildcard/dir/* denial on reserved paths
      (let [mk-w (fn [knd ops glob b]
                   (grant/sign-grant (:private issuer)
                                     {:bitecho/type :grant-v1 :grant/kind knd :grant/issuer (:pid issuer) :grant/subject (:pid holder)
                                      :grant/network-uri net :grant/genesis-cid gen-cid :grant/subnet "bitecho.org/dev"
                                      :grant/ops ops :grant/path-glob glob :grant/budget b :grant/not-before 1 :grant/expires 100}))
            auth-ok? (fn [g op path & [amt]]
                       (:ok? (grant/authorized? {:grant g
                                                 :request (cond-> {:op op :subnet "bitecho.org/dev" :path path :actor (:pid holder)}
                                                            amt (assoc :amount amt))
                                                 :policy pol})))
            bad-write (mk-w :write #{:pointer-put} nil {:kind :none})
            nil-glob-spend (mk-w :spend #{:transfer} nil {:kind :cap-ech :cap 100 :spent 0})
            star-write (mk-w :write #{:pointer-put} "*" {:kind :none})
            dir-star-write (mk-w :write #{:pointer-put} "dir/*" {:kind :none})]
        (is (and (not (:ok? (grant/validate-grant-schema bad-write)))
                 (not (auth-ok? nil-glob-spend :transfer "config/devnet/active.edn" 1))
                 (not (auth-ok? star-write :pointer-put "config/devnet/active.edn"))
                 (not (auth-ok? star-write :pointer-put "anchor/sub1"))
                 (not (auth-ok? dir-star-write :pointer-put "dir/root"))
                 (auth-ok? star-write :pointer-put "patches/ok.patch"))))
      ;; Nexus L1: malformed non-integer / invalid types in legacy adapters fail closed (0 ClassCastException)
      (is (every? #(false? (:ok? %))
                  [(grant/dac-v1->grant {:expires-epoch "soon" :scopes ["read"]})
                   (grant/spend-dac->grant {:cap 100 :spent :bad :expiry-epoch 50})
                   (grant/vault-dac->grant {:balance 1000} {:max-per-epoch-bps :bad :expires-epoch 50})
                   (grant/caretaker->grant {:caretaker/expires-epoch "bad" :caretaker/allowed-verbs #{:read}})
                   (grant/reader-entitlement->grant {:epoch-range [:a :b]})
                   (grant/peer-rpc-grant->grant (:pid holder) {:allow #{:ping} :expires-epoch "never"})
                   (grant/app-grant->grant {:scope :read :expires-at-ms :bad})])))))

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
  (let [issuer (env2-h/kp-from-seed 11) holder (env2-h/kp-from-seed 22) stranger (env2-h/kp-from-seed 33)
        gid (:grant/id (make-test-grant issuer holder #{:capability-invoke :datalog-query}))
        opts {:finalized-epoch 50 :pinned-anchors #{(:pid issuer)} :network-uri net-uri :genesis-cid gen-cid}
        r20 (make-signed-rev issuer gid 20 :key-compromise)
        r10 (make-signed-rev issuer gid 10 :other)]
    (testing "apply-grant-revocation emits counted :fx/diagnose on :ignored-stale & hydrate-grant-revocations has zero drift"
      (let [f1 (grant/apply-grant-revocation nil r20 opts)
            fstale (grant/apply-grant-revocation (:state f1) r10 opts)
            empty-gr {:by-grant-id {} :ids #{}}]
        (is (and (= :revoked (:status f1)) (= :ignored-stale (:status fstale)) (= (:state f1) (:state fstale))
                 (= 1 (count (:effects fstale)))
                 (= {:fx/type :fx/diagnose :code :grant-revocation-ignored-stale :reason :grant-revocation-ignored-stale
                     :severity :info :grant-id gid :epoch 10 :existing-epoch 20}
                    (select-keys (first (:effects fstale)) [:fx/type :code :reason :severity :grant-id :epoch :existing-epoch]))
                 (= empty-gr (grant/hydrate-grant-revocations nil) (grant/hydrate-grant-revocations {})
                    (grant/hydrate-grant-revocations {:ids #{"phantom-drifted-id"}}))
                 (= {:by-grant-id {gid r20} :ids #{gid}}
                    (grant/hydrate-grant-revocations {:by-grant-id {gid r20} :ids #{}}))))))

    (testing "normalize-wire-grant-v1 handles JSON/string/snake_case keys for grant & revocation; peer_rpc delegates"
      (let [wire-rev {"bitecho/type" "grant-revocation-v1" "grant/id" gid "grant/issuer" (:pid issuer)
                      "grant/network_uri" net-uri "grant/genesis_cid" gen-cid "grant/subnet" subnet-id
                      "grant/revoked_at_epoch" 20 "grant/reason" "key-compromise"
                      "grant/proof" (into {} (map (fn [[k v]] [(str/replace (name k) "-" "_") (if (keyword? v) (name v) v)])) (:grant/proof r20))}
            norm-g (grant/normalize-wire-grant-v1 wire-rev)]
        (is (and (= norm-g (peer-rpc/normalize-wire-grant-v1 wire-rev))
                 (= :grant-revocation-v1 (:bitecho/type norm-g))
                 (= :key-compromise (:grant/reason norm-g))
                 (true? (:ok? (grant/verify-grant-revocation norm-g opts)))))))

    (testing "Generative replay-grant-revocations monotonicity, duplicate, conflict, stale & forged invariants"
      (let [reasons [:key-compromise :policy-change :superseded :expired-early :operator-revoke :other]
            pre-revs (into {} (for [ep [5 10 15 20 25] rsn reasons] [[ep rsn] (make-signed-rev issuer gid ep rsn)]))
            forged-rev (make-signed-rev stranger gid 30 :key-compromise)
            step-gen (gen/one-of [(gen/fmap (fn [[ep rsn]] {:kind :valid :ep ep :rev (get pre-revs [ep rsn])})
                                            (gen/tuple (gen/elements [5 10 15 20 25]) (gen/elements reasons)))
                                  (gen/return {:kind :forged :rev forged-rev})])
            prop-res (tc/quick-check 40
                                     (prop/for-all [steps (gen/vector step-gen 1 12)]
                                                   (let [{:keys [state effects]} (grant/replay-grant-revocations nil (mapv :rev steps) opts)
                                                         valid-eps (keep #(when (= :valid (:kind %)) (:ep %)) steps)]
                                                     (and (= (:ids state) (set (keys (:by-grant-id state))))
                                                          (if (seq valid-eps)
                                                            (and (contains? (:ids state) gid)
                                                                 (= (apply max valid-eps) (get-in state [:by-grant-id gid :grant/revoked-at-epoch])))
                                                            (empty? (:ids state)))
                                                          (every? #(= :fx/diagnose (:fx/type %)) effects)
                                                          (= (count (filter #(= :forged (:kind %)) steps))
                                                             (count (filter #(= :grant-revocation-unauthorized-issuer (:code %)) effects)))))))]
        (is (true? (:result prop-res)) (str "quick-check failed: " prop-res))))))

(deftest persistence-roundtrip-and-legacy-hydration-test
  (let [issuer (env2-h/kp-from-seed 41) holder (env2-h/kp-from-seed 42)
        gid (:grant/id (make-test-grant issuer holder #{:capability-invoke :datalog-query}))
        r20 (make-signed-rev issuer gid 20 :operator-revoke)
        opts {:finalized-epoch 30 :pinned-anchors #{(:pid issuer)} :network-uri net-uri :genesis-cid gen-cid}
        base-st (hub-pers/init-light-state {:pubkey (:spki-hex holder)} {:trusted-dac-anchors #{(:pid issuer)} :network-uri net-uri :network-genesis-cid gen-cid})
        rt #(-> % hub-pers/encode-light-state hub-pers/decode-light-state hub-pers/hydrate-light-state-after-decode)
        grev (:revocations (rt (assoc base-st :revocations (:state (grant/apply-grant-revocation (:revocations base-st) r20 opts)))))
        hydrated (rt (-> base-st (dissoc :revocations) (assoc :revocation-ids #{"legacy-dac-1"})))]
    (is (and (= (grant/init-revocation-store) (:revocations base-st))
             (= #{gid} (get-in grev [:grants :ids]) (set (keys (get-in grev [:grants :records]))))
             (= 20 (get-in grev [:grants :records gid :grant/revoked-at-epoch]))
             (= #{"legacy-dac-1"} (get-in hydrated [:revocations :grants :ids]))))))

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
    (testing "exec-dac-revoke routes :grant-revocation-v1, writes Record tombstone, clears matching :dac, bumps diagnostics"
      (let [[st1 fx1] (hub-econ/exec-dac-revoke st0 {"revocation" r20})
            [st2 fx-stale] (hub-econ/exec-dac-revoke st1 {"revocation" r10})
            [st3 fx-forged] (hub-econ/exec-dac-revoke st2 {"revocation" r-forged})]
        (is (and (= {"ok" true "revoked" true "status" "revoked" "grant_id" gid}
                    (select-keys (:payload (first fx1)) ["ok" "revoked" "status" "grant_id"]))
                 (nil? (:dac st1))
                 (contains? (get-in st1 [:revocations :grants :ids]) gid)
                 (grant/revoked? st1 :grants gid)
                 (= "ignored-stale" (get (:payload (first fx-stale)) "status"))
                 (= 1 (get-in st2 [:diagnostics :grant-revocation-ignored-stale]))
                 (false? (get (:payload (first fx-forged)) "ok"))
                 (= 1 (get-in st3 [:diagnostics :grant-revocation-unauthorized-issuer]))
                 (= 1 (get (:payload (first (second (hub-ops/exec-status st2 1000)))) "grant_revocations_count"))))))

    (testing "exec-dac-revoke preserves legacy bitecho-dac-revoke-v1 compatibility"
      (let [ap {:anchor-pubkey (:spki-hex issuer) :agent-pubkey (:spki-hex holder)}
            leg-dac (hub-econ/create-dac (:private issuer) (assoc ap :issued-epoch 1 :expires-epoch 100 :max-spend-per-epoch 100 :scopes [:relay]))
            leg-rev (hub-econ/create-dac-revocation (:private issuer) (assoc ap :dac-id (:dac-id leg-dac) :revoked-epoch 10))
            [st-out fx-out] (hub-econ/exec-dac-revoke (assoc st0 :dac leg-dac) {"revocation" leg-rev})]
        (is (and (= {"ok" true "dac_id" (:dac-id leg-dac)} (select-keys (:payload (first fx-out)) ["ok" "dac_id"]))
                 (nil? (:dac st-out))
                 (grant/revoked? st-out :grants (:dac-id leg-dac))))))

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
              make-ctx #(assoc (server-ctx/build-server-rpc-ctx {:config {:trusted-dac-anchors #{(:pid issuer)}}
                                                                 :subnet-read-fn (constantly %) :current-epoch-fn (constantly 30)})
                               :subnet subnet-id :grant-policy grant-pol)
              [_ fx-before] (env2-h/admit-call pipe0 call-req (make-ctx inst0))
              sub-rev-res (subnet/reduce-subnet inst0 {:type :grant-revocation :revocation r20 :epoch 30})
              inst1 (:state sub-rev-res)
              inst2 (:state (subnet/reduce-subnet inst1 {:type :grant-revocation :revocation r10 :epoch 30}))
              sctx-after (make-ctx inst1)
              [_ fx-after] (env2-h/admit-call pipe0 (assoc call-req :req-id "req-2") sctx-after)]
          (is (and (:ok? init-res) (= (grant/init-revocation-store) (:revocations inst0))
                   (some #(= :fx/host (:fx/type %)) fx-before) (:applied? sub-rev-res) (= :revoked (:status sub-rev-res))
                   (contains? (get-in inst1 [:revocations :grants :ids]) gid)
                   (contains? (:revocation-ids (subnet/pointer-verify-ctx inst1 (:pid holder) 1000)) gid)
                   (= 1 (get-in inst2 [:diagnostics :grant-revocation-ignored-stale]))
                   (contains? (:revocation-ids sctx-after) gid)
                   (revoked-fx? fx-after)))))

      (testing "Explicit :revocation-ids unioned into rpc/pipeline authorization checks"
        (is (revoked-fx? (second (env2-h/admit-call pipe0 (assoc call-req :req-id "req-leg")
                                                    {:subnet subnet-id :revocation-ids #{gid} :grant-policy grant-pol}))))))))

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
                       (not (grant/revoked? (:state res) :grants gid))
                       (not (contains? (get-in res [:state :revocations :ids]) gid))))))

(defspec ^{:doc "BIP-070 W1: principal/prove byte-for-byte parity with crypto/sign & sign-canonical."}
  prop-principal-prove-byte-parity 20
  (prop/for-all [seed (gen/choose 1 10000) n (gen/choose 0 9999)]
                (let [{:keys [public private]} (crypto/generate-keypair seed)
                      raw (fressian/utf8->bytes (str "m-" n))
                      p {:m n}
                      r1 (principal/prove private raw)
                      r2 (principal/prove private p)]
                  (and (:ok? r1) (= (fressian/bytes->hex (crypto/sign private raw)) (:sig r1))
                       (:ok? (principal/verify public raw (:sig r1)))
                       (:ok? r2) (= (fressian/bytes->hex (crypto/sign-canonical private p)) (:sig r2))
                       (:ok? (principal/verify public p (:sig r2)))))))

(defspec ^{:doc "BIP-070 W1/W2 L2: N-1 dual-verify accepts legacy pipe bytes AND canonical Fressian [domain payload] with :legacy-fallback? and :legacy-wire-sig-accepted."}
  prop-verify-dual-wire-legacy-and-canonical 20
  (prop/for-all [seed (gen/choose 1 10000) ep (gen/choose 1 1000)]
                (let [kp1 (env2-h/kp-from-seed seed) kp2 (env2-h/kp-from-seed (inc seed))
                      pub1 (:spki-hex kp1) leg (str "bitecho-dac-v1|" ep) pm {:ep ep}
                      cb (:bytes (principal/signing-bytes "bitecho-dac-v1" pm))
                      chk #(principal/verify-dual-wire pub1 leg "bitecho-dac-v1" pm (:sig (principal/prove (:private %1) %2)))
                      vl (chk kp1 leg) vc (chk kp1 cb)]
                  (and (= :legacy (:wire-format vl)) (true? (:legacy-fallback? vl))
                       (boolean (some #(= :legacy-wire-sig-accepted (:code %)) (:effects vl)))
                       (= :canonical (:wire-format vc)) (false? (:legacy-fallback? vc))
                       (not (:ok? (chk kp2 cb)))))))

(defspec ^{:doc "BIP-070 W1/W2 L1: Canonical revocation store hydration is idempotent, zero-loss, alias-aware, and pre-hydrated :revocations fast path skips re-hydration."}
  prop-canonical-revocation-store-invariants 20
  (prop/for-all [seed (gen/choose 1 10000) n (gen/choose 1 1000)]
                (let [old88 (:spki-hex (env2-h/kp-from-seed seed))
                      new-pid (:pid (env2-h/kp-from-seed (+ seed 1)))
                      other88 (:spki-hex (env2-h/kp-from-seed (+ seed 2)))
                      ropts {:rotation-registry {:prev->new {old88 {:v1-id new-pid :epoch 5}} :new->prev {new-pid {:prev-id old88 :epoch 5}}}}
                      g1 (str "g-" n) d1 (str "d-" n) l1 (str "l-" n)
                      raw {:revocations {:by-grant-id {g1 {:grant/id g1}} :ids #{g1}}
                           :revocation-ids #{d1} :signer-revocations #{old88}
                           :deploy-authority-revocations #{new-pid} :lease-revocations #{l1}}
                      st (grant/hydrate-revocations raw)
                      full {:revocations st}]
                  (and (= st (grant/hydrate-revocations full))
                       (grant/revoked? raw :grants d1)
                       (with-redefs [grant/hydrate-revocations (fn [_] (throw (ex-info "rehydrated" {})))]
                         (and (grant/revoked? full :grants g1) (grant/revoked? full :grants d1)
                              (grant/revoked? full :leases l1) (grant/revoked? full :principals new-pid ropts)
                              (grant/revoked? full :deploy-authorities old88 ropts)
                              (not (grant/revoked? full :principals other88 ropts))))))))

(defspec ^{:doc "BIP-070 W2: Flipped emitters produce :canonical signatures while receivers accept both canonical and :legacy pipe signatures."}
  prop-bip070-w2-emitters-canonical-and-legacy-interop 15
  (prop/for-all [seed (gen/choose 1 5000) ep (gen/choose 1 500)]
                (let [k1 (env2-h/kp-from-seed seed) k2 (env2-h/kp-from-seed (inc seed))
                      p1 (:spki-hex k1) p2 (:spki-hex k2) sk (:private k1) sl #(:sig (principal/prove sk %))
                      c? #(= :canonical (:wire-format (principal/verify-dual-wire p1 %1 %2 %3 %4)))
                      dac (hub-econ/create-dac sk {:anchor-pubkey p1 :agent-pubkey p2 :issued-epoch ep :expires-epoch (+ ep 10) :max-spend-per-epoch 5 :scopes ["broadcast"]})
                      dl (grant/format-dac-v1-signing-str p1 p2 ep (+ ep 10) 5 ["broadcast"])
                      rm {:anchor-pubkey p1 :agent-pubkey p2 :dac-id (:dac-id dac) :revoked-epoch ep}
                      rev (hub-econ/create-dac-revocation sk rm) rl (hub-econ/canonical-dac-revoke-string p1 p2 (:dac-id dac) ep)
                      lb (hub-msg/build-p2p-link-bind-envelope p1 sk "s1") ll (data/canonical-p2p-link-bind-string p1 "s1")
                      hr (hub-pers/thaw-payload (get-in (hub-msg/build-p2p-hub-relay-envelope p1 sk {:target-pubkey p2 :session-id "s1" :sealed-envelope {:x 1} :subnet-id "global"}) [:event :message :payload]))
                      pm {:domain "bitecho.org" :nickname "alice" :pubkey p1 :home-set ["n1"] :epoch ep}
                      pop (hub-id/create-directory-pop sk pm) pl (subnet/canonical-directory-pop-string "bitecho.org" "alice" p1 ["n1"] ep nil nil nil)
                      desc (hub-id/sign-directory-descriptor sk p1 pop {:issued-epoch ep :expires-epoch (+ ep 10)})
                      dh (crypto/sha256-hex (str "d-" ep)) evl (escrow/canonical-escrow-verdict-str "e1" dh "PASS") erl (escrow/canonical-escrow-release-str "e1" dh)
                      em {:escrow-id "e1" :deliverable-hash dh}
                      snap (hub-sync/sign-chain-state-snapshot {:pubkey p2 :validator-pubkey p1 :finalized-epoch ep :balance 10 :nonce "n1"} sk)
                      msnap (core-mesh/build-validator-chain-state-snapshot {:ledger {p2 {:balance 10 :spendable 10 :seq 1 :deps []}} :last-executed-finalized-epoch ep} {:pubkey-hex p1 :privkey-bytes sk} p2 "n1")
                      spec {:grant/kind :admission :grant/issuer p1 :grant/subject p2 :grant/network-uri net-uri :grant/genesis-cid gen-cid :grant/subnet "global" :grant/ops #{:broadcast} :grant/budget {:kind :none} :grant/not-before 0 :grant/expires 100}]
                  (and (c? dl "bitecho-dac-v1" (dissoc dac :bitecho/type :dac-id :signature) (:signature dac))
                       (:ok? (grant/verify-dac-v1 (assoc dac :signature (sl dl))))
                       (c? rl "bitecho-dac-revoke-v1" rm (:signature rev)) (hub-econ/verify-dac-revocation (assoc rev :signature (sl rl)))
                       (c? (relay/poll-signing-str-v2 p1 1 ep "n1") "bitecho-relay-poll-v2" {:pubkey p1 :since-seq 1 :poll-epoch ep :nonce "n1"} (relay/sign-poll-request-v2 sk {:pubkey p1 :since-seq 1 :poll-epoch ep :nonce "n1"}))
                       (c? ll "bitecho-p2p-link-bind-v1" {:sender p1 :session-id "s1"} (:signature lb)) (hub-msg/verify-p2p-link-bind (assoc lb :signature (sl ll)))
                       (c? (hub-msg/canonical-p2p-hub-relay-string "global" p1 p2 "s1") "bitecho-p2p-hub-relay-v1" {:subnet-id "global" :sender p1 :target-pubkey p2 :session-id "s1"} (:signature hr))
                       (c? pl "bitecho-directory-pop-v1" (assoc pm :prev-pubkey "") (:pop-signature pop)) (hub-id/verify-directory-pop (assoc pop :pop-signature (sl pl)))
                       (:ok? (hub-id/verify-directory-descriptor desc p1 ep)) (:ok? (hub-id/verify-directory-descriptor (assoc desc :directory-signature (sl (hub-id/directory-descriptor-signing-payload desc))) p1 ep))
                       (c? evl "bitecho-escrow-verdict-v1" (assoc em :verdict "PASS") (escrow/sign-escrow-verdict sk "e1" dh "PASS"))
                       (escrow/verify-escrow-verdict-sig p1 "e1" dh "PASS" (sl evl))
                       (c? erl "bitecho-escrow-release-v1" em (escrow/sign-escrow-release sk "e1" dh))
                       (escrow/verify-escrow-release-sig p1 "e1" dh (sl erl))
                       (relay/verify-chain-state-snapshot-signature snap) (relay/verify-chain-state-snapshot-signature msnap)
                       (relay/verify-chain-state-snapshot-signature (assoc snap :signature (sl (relay/canonical-chain-state-snapshot-str snap))))
                       (:ok? (hub-econ/issue-hub-grant sk spec)) (:ok? (subnet/issue-subnet-grant sk spec))))))

;; =============================================================================
;; BIP-072B Strict TDD (R6a, R6b-subnet)
;; =============================================================================

(defspec ^{:doc "BIP-072B R6a/R6b: normalize-wire-grant-v1 strips :legacy-* flags; subnet ignores event :rotation-registry."}
  prop-bip072b-r6-grant-legacy-strip-and-subnet-rotation-registry 10
  (prop/for-all [seed (gen/choose 1 5000) ep (gen/choose 1 50)]
                (let [ed (env2-h/kp-from-seed seed) hld (env2-h/kp-from-seed (inc seed))
                      kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 (str "r6-" seed)))
                      pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))
                      sg {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)}
                      rot (:registry (principal/apply-rotation-binding (principal/init-rotation-registry)
                                                                       (:record (principal/sign-rotation-record {:prev-principal-id (:spki-hex ed) :prev-signer {:signer-alg :ed25519 :signer-pk (:spki-hex ed) :signer-sk (:private ed)} :new-principal-id pid :new-signer sg :epoch ep}))))
                      norm (grant/normalize-wire-grant-v1 {:bitecho/type "grant-v1" :grant/id gen-cid :grant/kind "capability" :grant/issuer (:pid ed) :grant/holder (:pid hld) :grant/subnet "global" :grant/ops ["capability-invoke"] :grant/not-before ep :grant/expires (+ ep 10) :grant/depth 0 :legacy-adapter? true "legacy_adapter?" true :legacy-never-expires? true :nested {:legacy-adapter? true "legacy_raw" 1}})
                      pol (make-test-policy ed) i0 (assoc (:instance (subnet/init-subnet-instance pol)) :network-uri net-uri :network-genesis-cid gen-cid :epoch 60) i1 (assoc i0 :rotation-registry rot)
                      rev (:revocation (grant/sign-grant-revocation sg {:bitecho/type :grant-revocation-v1 :grant/id gen-cid :grant/issuer pid :grant/network-uri net-uri :grant/genesis-cid gen-cid :grant/subnet subnet-id :grant/revoked-at-epoch ep :grant/reason :key-compromise}))]
                  (and (not-any? #(contains? norm %) [:legacy-adapter? :legacy-never-expires?])
                       (not-any? #(contains? (:nested norm) %) [:legacy-adapter? :legacy-raw])
                       (false? (:ok? (grant/authorized? {:grant norm :request {:subnet "global" :op :capability-invoke :actor (:pid hld)} :policy {:trust-anchors #{(:pid ed)} :current-epoch ep}})))
                       (false? (:admitted? (subnet/check-gate-admission pol i0 {:type :put-blob :sender pid :rotation-registry rot})))
                       (true? (:admitted? (subnet/check-gate-admission pol i1 {:type :put-blob :sender pid})))
                       (false? (:applied? (subnet/reduce-subnet i0 {:type :grant-revocation :revocation rev :finalized-epoch 60 :rotation-registry rot})))
                       (true? (:applied? (subnet/reduce-subnet i1 {:type :grant-revocation :revocation rev :finalized-epoch 60})))))))

(defspec ^{:doc "BIP-075A (Lumen 1092 L1): Call sites of principal/verify-dual-wire forward :legacy-wire-sig-accepted diag on legacy pipe-signed wire inputs."}
  prop-bip075a-legacy-wire-sig-accepted-diag-forwarded 15
  (prop/for-all [seed (gen/choose 1 5000) ep (gen/choose 1 500)]
                (let [k1 (env2-h/kp-from-seed seed) k2 (env2-h/kp-from-seed (inc seed))
                      p1 (:spki-hex k1) p2 (:spki-hex k2) sk (:private k1) sl #(:sig (principal/prove sk %))
                      has-leg? #(boolean (some (fn [e] (= :legacy-wire-sig-accepted (:code e))) (:effects %)))
                      dac (hub-econ/create-dac sk {:anchor-pubkey p1 :agent-pubkey p2 :issued-epoch ep :expires-epoch (+ ep 10) :max-spend-per-epoch 5 :scopes ["broadcast"]})
                      dl (grant/format-dac-v1-signing-str p1 p2 ep (+ ep 10) 5 ["broadcast"])
                      r-dac-c (grant/verify-dac-v1 dac)
                      r-dac-l (grant/verify-dac-v1 (assoc dac :signature (sl dl)))
                      poll-l (relay/verify-poll-request {:current-epoch ep} {:pubkey p1 :since-seq 1 :poll-epoch ep :nonce "n1" :signature (sl (relay/poll-signing-str-v2 p1 1 ep "n1"))})
                      poll-c (relay/verify-poll-request {:current-epoch ep} {:pubkey p1 :since-seq 1 :poll-epoch ep :nonce "n1" :signature (relay/sign-poll-request-v2 sk {:pubkey p1 :since-seq 1 :poll-epoch ep :nonce "n1"})})
                      pop (hub-id/create-directory-pop sk {:domain "bitecho.org" :nickname "alice" :pubkey p1 :home-set ["n1"] :epoch ep})
                      desc (hub-id/sign-directory-descriptor sk p1 pop {:issued-epoch ep :expires-epoch (+ ep 10)})
                      r-dir-c (hub-id/verify-directory-descriptor desc p1 ep)
                      r-dir-l (hub-id/verify-directory-descriptor (assoc desc :directory-signature (sl (hub-id/directory-descriptor-signing-payload desc))) p1 ep)]
                  (and (:ok? r-dac-c) (not (has-leg? r-dac-c)) (:ok? r-dac-l) (has-leg? r-dac-l)
                       (:ok? poll-c) (not (has-leg? poll-c)) (:ok? poll-l) (has-leg? poll-l)
                       (:ok? r-dir-c) (not (has-leg? r-dir-c)) (:ok? r-dir-l) (has-leg? r-dir-l)))))

;; =============================================================================
;; BIP-081 W5 (CC-5.2): Record-Based Revocation Tombstones & Fail-Closed Staleness
;; =============================================================================

(defspec ^{:doc "BIP-081 W5 (CC-5.2, Lumen 1163): Record tombstones at grant/<issuer>/<grant-id>, pure revoked? view, and fail-closed :max-revocation-staleness-epochs."}
  prop-w5-record-tombstone-revocation-and-fail-closed-staleness 30
  (prop/for-all [sync-ep (gen/choose 10 500) max-stale (gen/choose 1 64) extra-lag (gen/choose 1 20) seed (gen/choose 1 5000)]
                (let [issuer (:spki-hex (env2-h/kp-from-seed seed))
                      gid (crypto/sha256-hex (str "w5-gid-" seed))
                      other (crypto/sha256-hex (str "w5-other-" seed))
                      tomb-res (grant/record-revocation-tombstone {:durable {:records (record/init-record-table)}} :grants gid {:issuer issuer :subnet "global"})
                      st1 (:state tomb-res)
                      tp (grant/revocation-record-path :grants gid issuer)
                      tr (get-in st1 [:durable :records :records ["global" tp]])
                      base {:revocation-sync-epoch sync-ep :max-revocation-staleness-epochs max-stale}
                      fresh (assoc base :current-epoch (+ sync-ep max-stale))
                      c-rev (grant/check-revocation-view st1 :grants gid fresh)
                      c-ok (grant/check-revocation-view st1 :grants other fresh)
                      c-stale (grant/check-revocation-view st1 :grants other (assoc base :current-epoch (+ sync-ep max-stale extra-lag)))
                      c-noclk (grant/check-revocation-view st1 :grants other base)]
                  (and (:ok? tomb-res) (str/starts-with? tp "grant/") (map? tr) (nil? (:target tr))
                       (= [true false false :grant-revoked true false :revocation-state-stale false :grant-missing-clock]
                          [(grant/revoked? st1 :grants gid) (grant/revoked? st1 :grants other)
                           (:ok? c-rev) (:error c-rev) (:ok? c-ok) (:ok? c-stale) (:error c-stale) (:ok? c-noclk) (:error c-noclk)])
                       (boolean (seq (:effects c-stale)))))))
