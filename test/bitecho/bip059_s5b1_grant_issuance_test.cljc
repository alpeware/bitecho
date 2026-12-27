(ns bitecho.bip059-s5b1-grant-issuance-test
  "BIP-059-S5b-1 Wave A Strict-TDD Suite:
   - Signed `:grant-revocation-v1` schema, closed `:grant/reason`, future epoch bound,
     pinned-config-only anchors, `:grant/id`-to-issuer binding, cross-network/genesis/subnet
     isolation, EDN `pr-str`/`edn/read-string` roundtrips for Ed25519/ML-DSA-65/Hybrid, and
     monotonic idempotent `apply-grant-revocation` reducer.
   - Pure Wave A non-vault root grant builders (`issue-grant`, `issue-admission-grant`,
     `issue-peer-rpc-grant`, `issue-app-grant`, `issue-caretaker-grant`, `issue-read-grant`)
     with explicit `:vault-spend` hard-hold rejection (`:grant-vault-issuance-held`), legacy
     adapter chaining ban, and `clojure.test.check` authority-`<=` + MAX_SAFE_INTEGER checks."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private net-uri "devnet.bitecho.org")
(def ^:private other-net-uri "mainnet.bitecho.org")
(def ^:private gen-cid (apply str (repeat 64 "a")))
(def ^:private other-gen-cid (apply str (repeat 64 "b")))
(def ^:private subnet-id "bitecho.org/dev")
(def ^:private max-safe-int 9007199254740991)

(defn- kp-from-seed
  [b]
  (let [seed #?(:clj (let [bs (byte-array 32)]
                       (dotimes [i 32] (aset bs i (unchecked-byte (mod (+ b (* i 17)) 256))))
                       bs)
                :cljs (let [bs (js/Uint8Array. 32)]
                        (dotimes [i 32] (aset bs i (mod (+ b (* i 17)) 256)))
                        bs))
        kp (crypto/generate-keypair seed)
        spki-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        pid (principal/canonical-principal-id (:principal-id (principal/derive-principal-id :ed25519 spki-hex)))]
    {:public (:public kp)
     :private (:private kp)
     :spki-hex spki-hex
     :pid pid}))

(defn- mldsa-signer
  [prov]
  (let [kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:pid pid
     :signer {:signer-alg :mldsa65
              :signer-pk (:public-key kp)
              :signer-sk (:private-key kp)}}))

(defn- hybrid-signer
  [prov seed-b]
  (let [ed (kp-from-seed seed-b)
        dsa (pqc/mldsa65-keygen prov)
        pk {:ed25519-pk (:public ed) :mldsa65-pk (:public-key dsa)}
        sk {:ed25519-sk (:private ed) :mldsa65-sk (:private-key dsa)}
        pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 pk))]
    {:pid pid
     :signer {:signer-alg :hybrid-ed25519-mldsa65
              :signer-pk pk
              :signer-sk sk}}))

(defn- edn-roundtrip
  [x]
  (edn/read-string (pr-str x)))

(deftest grant-revocation-ed25519-mldsa65-hybrid-roundtrip-test
  (let [prov (pqc/default-mldsa65-provider)
        ed-issuer (kp-from-seed 13)
        holder (kp-from-seed 21)
        dsa (mldsa-signer prov)
        hyb (hybrid-signer prov 37)]
    (testing "Ed25519 revocation signs, roundtrips EDN, verifies, and denies authorized?"
      (let [iss-res (grant/issue-admission-grant
                     (:private ed-issuer)
                     {:grant/issuer (:pid ed-issuer)
                      :grant/subject (:pid holder)
                      :grant/network-uri net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/ops #{:speak}
                      :grant/not-before 1
                      :grant/expires 200})
            _ (is (true? (:ok? iss-res)))
            g (:grant iss-res)
            rev-res (grant/sign-grant-revocation
                     (:private ed-issuer)
                     {:bitecho/type :grant-revocation-v1
                      :grant/id (:grant/id g)
                      :grant/issuer (:pid ed-issuer)
                      :grant/network-uri net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/revoked-at-epoch 10
                      :grant/reason :policy-change})
            _ (is (true? (:ok? rev-res)))
            rev (edn-roundtrip (:revocation rev-res))
            v-res (grant/verify-grant-revocation
                   rev
                   {:target-grant g
                    :finalized-epoch 10
                    :network-uri net-uri
                    :genesis-cid gen-cid
                    :subnet subnet-id})
            fold1 (grant/apply-grant-revocation
                   nil
                   rev
                   {:target-grant g :finalized-epoch 10 :network-uri net-uri :genesis-cid gen-cid})
            auth-after (grant/authorized?
                        {:grant g
                         :request {:op :speak :subnet subnet-id :actor (:pid holder)}
                         :policy {:current-epoch 10
                                  :network-uri net-uri
                                  :genesis-cid gen-cid
                                  :revoked-ids (:revoked-ids (:state fold1))}})]
        (is (string? (get-in rev [:grant/proof :signer-pk])))
        (is (string? (get-in rev [:grant/proof :sig])))
        (is (true? (:ok? v-res)))
        (is (true? (:ok? fold1)))
        (is (= :revoked (:status fold1)))
        (is (false? (:ok? auth-after)))
        (is (= :grant-revoked (:error auth-after)))))

    (testing "ML-DSA-65 grant & revocation hex-normalize proofs for lossless EDN roundtrip"
      (let [iss-res (grant/issue-read-grant
                     (:signer dsa)
                     {:grant/issuer (:pid dsa)
                      :grant/subject (:pid holder)
                      :grant/network-uri net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/path-glob "archival/*"
                      :grant/ops #{:archival-decrypt}
                      :grant/not-before 1
                      :grant/expires 200}
                     prov)
            _ (is (true? (:ok? iss-res)))
            g (edn-roundtrip (:grant iss-res))
            rev-res (grant/sign-grant-revocation
                     (:signer dsa)
                     {:bitecho/type :grant-revocation-v1
                      :grant/id (:grant/id g)
                      :grant/issuer (:pid dsa)
                      :grant/network-uri net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/revoked-at-epoch 12
                      :grant/reason :key-compromise}
                     prov)
            _ (is (true? (:ok? rev-res)))
            rev (edn-roundtrip (:revocation rev-res))]
        (is (string? (get-in g [:grant/proof :signer-pk])))
        (is (string? (get-in g [:grant/proof :sig])))
        (is (string? (get-in rev [:grant/proof :signer-pk])))
        (is (string? (get-in rev [:grant/proof :sig])))
        (is (true? (:ok? (grant/verify-grant-signature g {:require-pqc-identity? true}))))
        (is (true? (:ok? (grant/verify-grant-revocation rev {:target-grant g
                                                             :finalized-epoch 12
                                                             :require-pqc-identity? true}))))))

    (testing "Hybrid Ed25519+ML-DSA-65 grant & revocation hex-normalize nested proof maps"
      (let [iss-res (grant/issue-peer-rpc-grant
                     (:signer hyb)
                     {:grant/issuer (:pid hyb)
                      :grant/subject (:pid holder)
                      :grant/network-uri net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/ops #{:status}
                      :grant/budget {:kind :none}
                      :grant/not-before 1
                      :grant/expires 200}
                     prov)
            _ (is (true? (:ok? iss-res)))
            g (edn-roundtrip (:grant iss-res))
            rev-res (grant/sign-grant-revocation
                     (:signer hyb)
                     {:bitecho/type :grant-revocation-v1
                      :grant/id (:grant/id g)
                      :grant/issuer (:pid hyb)
                      :grant/network-uri net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/revoked-at-epoch 15
                      :grant/reason :superseded}
                     prov)
            _ (is (true? (:ok? rev-res)))
            rev (edn-roundtrip (:revocation rev-res))]
        (is (string? (get-in g [:grant/proof :signer-pk :ed25519-pk])))
        (is (string? (get-in g [:grant/proof :signer-pk :mldsa65-pk])))
        (is (string? (get-in rev [:grant/proof :sig :ed25519-sig])))
        (is (string? (get-in rev [:grant/proof :sig :mldsa65-sig])))
        (is (true? (:ok? (grant/verify-grant-signature g {:require-pqc-identity? true}))))
        (is (true? (:ok? (grant/verify-grant-revocation rev {:target-grant g
                                                             :finalized-epoch 15
                                                             :require-pqc-identity? true}))))))))

(deftest grant-revocation-security-and-monotonicity-test
  (let [issuer (kp-from-seed 41)
        holder (kp-from-seed 43)
        anchor (kp-from-seed 47)
        stranger (kp-from-seed 53)
        g (:grant (grant/issue-admission-grant
                   (:private issuer)
                   {:grant/issuer (:pid issuer)
                    :grant/subject (:pid holder)
                    :grant/network-uri net-uri
                    :grant/genesis-cid gen-cid
                    :grant/subnet subnet-id
                    :grant/ops #{:speak}
                    :grant/not-before 1
                    :grant/expires 500}))
        other-g (:grant (grant/issue-admission-grant
                         (:private issuer)
                         {:grant/issuer (:pid issuer)
                          :grant/subject (:pid holder)
                          :grant/network-uri net-uri
                          :grant/genesis-cid gen-cid
                          :grant/subnet subnet-id
                          :grant/ops #{:read-meta}
                          :grant/not-before 1
                          :grant/expires 500}))
        base-rev {:bitecho/type :grant-revocation-v1
                  :grant/id (:grant/id g)
                  :grant/issuer (:pid issuer)
                  :grant/network-uri net-uri
                  :grant/genesis-cid gen-cid
                  :grant/subnet subnet-id
                  :grant/revoked-at-epoch 20
                  :grant/reason :operator-revoke}
        signed-rev (:revocation (grant/sign-grant-revocation (:private issuer) base-rev))]

    (testing "Closed schema, closed reason enum, and no embedded anchor smuggling"
      (is (= :grant-revocation-invalid-reason
             (:error (grant/make-grant-revocation {:grant-id (:grant/id g)
                                                   :issuer (:pid issuer)
                                                   :network-uri net-uri
                                                   :genesis-cid gen-cid
                                                   :subnet subnet-id
                                                   :revoked-at-epoch 10
                                                   :reason :made-up-reason}))))
      (is (= :grant-revocation-unknown-field
             (:error (grant/validate-revocation-schema (assoc signed-rev :pinned-anchors #{(:pid stranger)}))))))

    (testing "Future epoch bound and required finalized-epoch clock"
      (is (= :grant-revocation-missing-clock
             (:error (grant/verify-grant-revocation signed-rev {:target-grant g}))))
      (let [at-limit (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 74)))
            over-limit (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 75)))]
        (is (true? (:ok? (grant/verify-grant-revocation at-limit {:target-grant g :finalized-epoch 10}))))
        (is (= :grant-revocation-future-epoch
               (:error (grant/verify-grant-revocation over-limit {:target-grant g :finalized-epoch 10}))))))

    (testing "Pinned-config-only anchor succeeds; subject/stranger/forged-id/cross-net fail closed"
      (let [anchor-rev (:revocation (grant/sign-grant-revocation (:private anchor) (assoc base-rev :grant/issuer (:pid anchor))))
            holder-rev (:revocation (grant/sign-grant-revocation (:private holder) (assoc base-rev :grant/issuer (:pid holder))))
            stranger-rev (:revocation (grant/sign-grant-revocation (:private stranger) (assoc base-rev :grant/issuer (:pid stranger))))
            bad-net (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/network-uri other-net-uri)))
            bad-gen (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/genesis-cid other-gen-cid)))
            bad-sub (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/subnet "bitecho.org/other")))]
        (is (true? (:ok? (grant/verify-grant-revocation anchor-rev
                                                        {:target-grant g
                                                         :finalized-epoch 20
                                                         :pinned-anchors #{(:pid anchor)}}))))
        (is (= :grant-revocation-unauthorized-issuer
               (:error (grant/verify-grant-revocation anchor-rev {:target-grant g :finalized-epoch 20}))))
        (is (= :grant-revocation-unauthorized-issuer
               (:error (grant/verify-grant-revocation holder-rev {:target-grant g :finalized-epoch 20}))))
        (is (= :grant-revocation-unauthorized-issuer
               (:error (grant/verify-grant-revocation stranger-rev {:target-grant g :finalized-epoch 20}))))
        (is (= :grant-revocation-id-mismatch
               (:error (grant/verify-grant-revocation signed-rev {:target-grant other-g :finalized-epoch 20}))))
        (is (= :grant-revocation-network-mismatch
               (:error (grant/verify-grant-revocation bad-net {:target-grant g :finalized-epoch 20}))))
        (is (= :grant-revocation-genesis-mismatch
               (:error (grant/verify-grant-revocation bad-gen {:target-grant g :finalized-epoch 20}))))
        (is (= :grant-revocation-subnet-mismatch
               (:error (grant/verify-grant-revocation bad-sub {:target-grant g :finalized-epoch 20}))))
        (is (false? (:ok? (grant/verify-grant-revocation (assoc signed-rev :grant/reason :expired-early)
                                                         {:target-grant g :finalized-epoch 20}))))))

    (testing "Monotonic idempotent apply-grant-revocation reducer & stale sync clock denial"
      (let [opts {:target-grant g :finalized-epoch 30}
            f1 (grant/apply-grant-revocation nil signed-rev opts)
            fdup (grant/apply-grant-revocation (:state f1) signed-rev opts)
            older (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 10 :grant/reason :other)))
            fstale (grant/apply-grant-revocation (:state f1) older opts)
            newer (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 25 :grant/reason :key-compromise)))
            fupd (grant/apply-grant-revocation (:state f1) newer opts)
            same-ep-conflict (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 20 :grant/reason :key-compromise)))
            fconf (grant/apply-grant-revocation (:state f1) same-ep-conflict opts)
            raw-mismatch (grant/issue-admission-grant (:private stranger) (assoc g :grant/issuer (:pid issuer) :grant/ops #{:speak}))
            extra-proof-key (update g :grant/proof assoc :unexpected-field "boom")
            stale-auth (grant/authorized?
                        {:grant g
                         :request {:op :speak :subnet subnet-id :actor (:pid holder)}
                         :policy {:current-epoch 100 :revocation-sync-epoch 35 :network-uri net-uri :genesis-cid gen-cid
                                  :trust-anchors #{(:pid issuer)}}})]
        (is (= :revoked (:status f1)))
        (is (= :duplicate (:status fdup)))
        (is (= (:state f1) (:state fdup)))
        (is (= :ignored-stale (:status fstale)))
        (is (= 20 (get-in fstale [:state :by-grant-id (:grant/id g) :grant/revoked-at-epoch])))
        (is (= :updated (:status fupd)))
        (is (= 25 (get-in fupd [:state :by-grant-id (:grant/id g) :grant/revoked-at-epoch])))
        (is (= :ignored-same-epoch-conflict (:status fconf)))
        (is (= (:state f1) (:state fconf)))
        (is (= :grant-revocation-same-epoch-conflict (:code (first (:effects fconf)))))
        (is (= :grant-issuer-signer-mismatch (:error raw-mismatch)))
        (is (false? (:ok? (grant/verify-grant-signature extra-proof-key))))
        (is (= :revocation-state-stale (:error stale-auth)))))))

(deftest wave-a-builders-and-hard-holds-test
  (let [issuer (kp-from-seed 61)
        holder (kp-from-seed 67)
        stranger (kp-from-seed 71)
        prov (pqc/default-mldsa65-provider)
        dsa (mldsa-signer prov)
        base {:grant/issuer (:pid issuer)
              :grant/subject (:pid holder)
              :grant/network-uri net-uri
              :grant/genesis-cid gen-cid
              :grant/subnet subnet-id
              :grant/not-before 1
              :grant/expires 100}]
    (testing "Vault-DAC issuance is strictly held; legacy adapters & parent-cid roots rejected; nil budget rejected"
      (is (= :grant-vault-issuance-held
             (:error (grant/issue-grant (:private issuer)
                                        (assoc base :grant/kind :vault-spend
                                               :grant/ops #{:vault-spend-dac-spend}
                                               :grant/budget {:kind :bps :max-per-epoch-bps 100})))))
      (is (= :grant-legacy-adapter-forbidden
             (:error (grant/issue-grant (:private issuer)
                                        (assoc base :grant/kind :admission :grant/ops #{:speak}
                                               :grant/budget {:kind :none} :legacy-adapter? true)))))
      (is (= :grant-root-cannot-have-parent
             (:error (grant/issue-grant (:private issuer)
                                        (assoc base :grant/kind :admission :grant/ops #{:speak}
                                               :grant/budget {:kind :none} :grant/parent-cid gen-cid)))))
      (is (= :grant-missing-budget
             (:error (grant/issue-app-grant (:private issuer)
                                            (assoc base :grant/ops #{:app-read})))))
      (is (= :grant-missing-budget
             (:error (grant/issue-caretaker-grant (:private issuer)
                                                  (assoc base :grant/ops #{:sync})))))
      (is (= :grant-issuer-signer-mismatch
             (:error (grant/issue-admission-grant (:signer dsa)
                                                  (assoc base :grant/issuer (:pid stranger) :grant/ops #{:speak})
                                                  prov)))))

    (testing "All 5 Wave A typed builders emit valid non-vault root grants"
      (doseq [[res expected-kind op]
              [[(grant/issue-admission-grant (:private issuer) (assoc base :grant/ops #{:speak})) :admission :speak]
               [(grant/issue-read-grant (:private issuer) (assoc base :grant/path-glob "archival/*" :grant/ops #{:archival-decrypt})) :read :archival-decrypt]
               [(grant/issue-peer-rpc-grant (:private issuer) (assoc base :grant/ops #{:status} :grant/budget {:kind :none})) :peer-rpc :status]
               [(grant/issue-app-grant (:private issuer) (assoc base :grant/ops #{:app-read} :grant/budget {:kind :none})) :app-grant :app-read]
               [(grant/issue-caretaker-grant (:private issuer) (assoc base :grant/ops #{:sync} :grant/budget {:kind :cap-ech :cap 500 :spent 0})) :caretaker :sync]]]
        (is (true? (:ok? res)))
        (is (= expected-kind (get-in res [:grant :grant/kind])))
        (is (true? (:ok? (grant/verify-grant-signature (:grant res)))))
        (is (true? (:ok? (grant/authorized?
                          {:grant (:grant res)
                           :request (cond-> {:op op :subnet subnet-id :actor (:pid holder)}
                                      (= expected-kind :read) (assoc :path "archival/ep1"))
                           :policy {:current-epoch 10 :network-uri net-uri :genesis-cid gen-cid
                                    :trust-anchors #{(:pid issuer)}}}))))))))

(deftest prop-wave-a-authority-narrowing-and-max-safe-int-test
  (let [issuer (kp-from-seed 73)
        holder (kp-from-seed 79)
        delegate (kp-from-seed 83)]
    (testing "test.check: attenuated Wave A child never exceeds parent authority window"
      (let [res (tc/quick-check
                 30
                 (prop/for-all [kind (gen/elements [:admission :read :peer-rpc :app-grant :caretaker :write])
                                p-nb (gen/choose 1 20)
                                p-dur (gen/choose 10 80)
                                c-off-nb (gen/choose 0 5)
                                c-off-exp (gen/choose 0 5)
                                cur-ep (gen/choose 0 110)]
                               (let [p-exp (+ p-nb p-dur)
                                     c-nb (+ p-nb c-off-nb)
                                     c-exp (- p-exp c-off-exp)
                                     op (case kind :read :pointer-get :write :pointer-put :speak)
                                     pglob (when (#{:read :write} kind) "data/*")
                                     parent-res (grant/issue-grant
                                                 (:private issuer)
                                                 (cond-> {:grant/kind kind
                                                          :grant/issuer (:pid issuer)
                                                          :grant/subject (:pid holder)
                                                          :grant/network-uri net-uri
                                                          :grant/genesis-cid gen-cid
                                                          :grant/subnet subnet-id
                                                          :grant/ops #{op}
                                                          :grant/budget {:kind :none}
                                                          :grant/not-before p-nb
                                                          :grant/expires p-exp}
                                                   pglob (assoc :grant/path-glob pglob)))]
                                 (if (or (not (:ok? parent-res)) (<= c-exp c-nb))
                                   true
                                   (let [parent (:grant parent-res)
                                         att (grant/attenuate-grant
                                              parent
                                              (:private holder)
                                              {:grant/subject (:pid delegate)
                                               :grant/not-before c-nb
                                               :grant/expires c-exp})]
                                     (if-not (:ok? att)
                                       false
                                       (let [pol {:current-epoch cur-ep :network-uri net-uri :genesis-cid gen-cid}
                                             child-ok? (true? (:ok? (grant/authorized?
                                                                     {:grant (:grant att)
                                                                      :parent-chain [parent]
                                                                      :request (cond-> {:op op :subnet subnet-id :actor (:pid delegate)}
                                                                                 pglob (assoc :path "data/item"))
                                                                      :policy pol})))
                                             parent-ok? (true? (:ok? (grant/authorized?
                                                                      {:grant parent
                                                                       :request (cond-> {:op op :subnet subnet-id :actor (:pid holder)}
                                                                                  pglob (assoc :path "data/item"))
                                                                       :policy pol})))]
                                         (or (not child-ok?) parent-ok?))))))))]
        (is (:pass? res) (pr-str res))))

    (testing "test.check: MAX_SAFE_INTEGER caretaker budget boundary has zero float64 rounding flake"
      (let [res (tc/quick-check
                 25
                 (prop/for-all [amt (gen/fmap #(- max-safe-int %) (gen/choose 0 50))
                                sp (gen/choose 1 50)]
                               (let [g-res (grant/issue-caretaker-grant
                                            (:private issuer)
                                            {:grant/issuer (:pid issuer)
                                             :grant/subject (:pid holder)
                                             :grant/network-uri net-uri
                                             :grant/genesis-cid gen-cid
                                             :grant/subnet subnet-id
                                             :grant/ops #{:sync}
                                             :grant/budget {:kind :cap-ech :cap max-safe-int :spent sp}
                                             :grant/not-before 1
                                             :grant/expires 100})
                                     auth (grant/authorized?
                                           {:grant (:grant g-res)
                                            :request {:op :sync :subnet subnet-id :actor (:pid holder) :amount amt}
                                            :policy {:current-epoch 10 :network-uri net-uri :genesis-cid gen-cid
                                                     :trust-anchors #{(:pid issuer)}}})]
                                 (if (> sp (- max-safe-int amt))
                                   (and (false? (:ok? auth)) (= :grant-budget-exceeded (:error auth)))
                                   (true? (:ok? auth))))))]
        (is (:pass? res) (pr-str res))))))

#?(:clj
   (deftest grant-cljc-purity-and-sci-split-test
     (testing "core/grant.cljc remains pure Sans-IO with zero atoms/wall-clock/diagnostics/SCI requires"
       (let [src (slurp (io/file "src/bitecho/core/grant.cljc"))]
         (is (not (re-find #"\(atom\b" src)))
         (is (not (re-find #"System/currentTimeMillis|js/Date\.now" src)))
         (is (not (re-find #"update-in .* :diagnostics" src)))
         (is (not (re-find #"sci\.core|edamame\.core|bitecho\.economy\.puzzle" src)))))))

(deftest gate-hh2a-grant-vault-spend-hardening-and-flags-test
  (let [prov (pqc/default-mldsa65-provider)
        issuer (kp-from-seed 61)
        holder (kp-from-seed 67)
        dsa1 (mldsa-signer prov)
        dsa2 (mldsa-signer prov)
        base-vault-spec {:grant/kind :vault-spend
                         :grant/issuer (:pid issuer)
                         :grant/subject (:pid holder)
                         :grant/network-uri net-uri
                         :grant/genesis-cid gen-cid
                         :grant/subnet subnet-id
                         :grant/ops #{:vault-spend-dac-spend}
                         :grant/budget {:kind :bps :vault-id "vault-hh2a-1" :max-per-epoch-bps 500
                                        :vault-balance 100000 :spent-by-epoch {10 0}}
                         :grant/not-before 1
                         :grant/expires 100}]
    (testing "Item 3b: normalize-proof-hex deep-normalizes byte arrays inside :multisig-descriptor and :member-proofs"
      (let [raw-bytes (crypto/sha256 (:public issuer))
            nested-proof {:signer-alg :multisig-mldsa65
                          :multisig-descriptor {:version 1 :threshold 2 :members [(:pid dsa1) (:pid dsa2)] :raw-hash raw-bytes}
                          :member-proofs [{:principal-id (:pid dsa1) :signer-alg :mldsa65 :signer-pk raw-bytes :sig raw-bytes}]}
            norm (grant/normalize-proof-hex nested-proof)
            printed (pr-str norm)]
        (is (not (str/includes? printed "#object")) (str "EDN must not contain #object: " printed))
        (is (= norm (edn-roundtrip norm)))
        (is (string? (get-in norm [:multisig-descriptor :raw-hash])))
        (is (string? (get-in norm [:member-proofs 0 :sig])))))

    (testing "Item 4a: issue-grant holds :vault-spend by default and unlocks ONLY on {:enable-vault-dac-issuance? true}"
      (doseq [bad-opts [nil {} {:enable-vault-dac-issuance? false} {:enable-vault-dac-issuance? "true"}]]
        (let [r (grant/issue-grant (:private issuer) base-vault-spec prov bad-opts)]
          (is (false? (:ok? r)))
          (is (= :grant-vault-issuance-held (:error r)))))
      (let [r-ok (grant/issue-grant (:private issuer) base-vault-spec prov {:enable-vault-dac-issuance? true})]
        (is (true? (:ok? r-ok)) (pr-str r-ok))
        (is (= :vault-spend (get-in r-ok [:grant :grant/kind])))))

    (testing "Item 4b: validate-grant-schema requires non-blank string :vault-id on :vault-spend"
      (let [res (tc/quick-check
                 20
                 (prop/for-all [bad-vid (gen/elements [nil "" "   " 123 :v1])]
                               (let [spec (assoc-in base-vault-spec [:grant/budget :vault-id] bad-vid)
                                     r (grant/issue-grant (:private issuer) spec prov {:enable-vault-dac-issuance? true})]
                                 (and (false? (:ok? r)) (= :grant-missing-vault-id (:error r))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Item 4c: authorized? prefers live :vault-balance and :spent-by-epoch from policy over static budget"
      (let [g (:grant (grant/issue-grant (:private issuer) base-vault-spec prov {:enable-vault-dac-issuance? true}))
            res (tc/quick-check
                 25
                 (prop/for-all [live-bal (gen/choose 0 20000)
                                live-spent (gen/choose 0 2000)
                                amt (gen/choose 1 2000)]
                               (let [pol {:current-epoch 10 :network-uri net-uri :genesis-cid gen-cid
                                          :trust-anchors #{(:pid issuer)}
                                          :vault-balance live-bal
                                          :spent-by-epoch {10 live-spent}}
                                     auth (grant/authorized?
                                           {:grant g
                                            :request {:op :vault-spend-dac-spend :subnet subnet-id :actor (:pid holder) :amount amt}
                                            :policy pol})
                                     expected-cap (grant/safe-mul-quot-10000 (+ live-bal live-spent) 500)]
                                 (if (> (+ live-spent amt) expected-cap)
                                   (and (false? (:ok? auth)) (= :grant-vault-bps-exceeded (:error auth)))
                                   (true? (:ok? auth))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Item 5: Rule 6 flag-registry, CLI, security-flags echo & /statusz default-OFF observability"
      (let [reg-map (into {} (map (juxt :flag identity) flags/flag-registry))
            entry (get reg-map "--enable-vault-dac-issuance")
            wire-off (flags/security-flags->wire (flags/build-security-flags-echo {}))
            wire-on (flags/security-flags->wire (flags/build-security-flags-echo {:enable-vault-dac-issuance? true}))
            sz-off (server-shared/build-full-node-statusz-payload {:cfg {} :rt {} :live-st {} :now-ms 1000})
            sz-on (server-shared/build-full-node-statusz-payload {:cfg {:enable-vault-dac-issuance? true} :rt {} :live-st {} :now-ms 1000})]
        (is (some? entry))
        (is (= false (:default entry)))
        (is (true? (:security-relevant? entry)))
        (is (contains? (set cli/known-command-flags) "--enable-vault-dac-issuance"))
        (is (false? (get wire-off "vault_dac_issuance_enabled")))
        (is (true? (get wire-on "vault_dac_issuance_enabled")))
        (is (false? (get-in sz-off [:security_flags "vault_dac_issuance_enabled"])))
        (is (true? (get-in sz-on [:security_flags "vault_dac_issuance_enabled"])))
        (let [cli-off (server-shared/parse-window1-pqc-cli-flags ["infra-node" "cfg.edn" "--require-pqc"])
              cli-on (server-shared/parse-window1-pqc-cli-flags ["infra-node" "cfg.edn" "--require-pqc" "--enable-vault-dac-issuance"])
              sz-cli-off (server-shared/build-full-node-statusz-payload {:cfg cli-off :rt {} :live-st {} :now-ms 1000})
              sz-cli-on (server-shared/build-full-node-statusz-payload {:cfg cli-on :rt {} :live-st {} :now-ms 1000})]
          (is (not (:enable-vault-dac-issuance? cli-off)))
          (is (true? (:enable-vault-dac-issuance? cli-on)))
          (is (false? (get-in sz-cli-off [:security_flags "vault_dac_issuance_enabled"])))
          (is (true? (get-in sz-cli-on [:security_flags "vault_dac_issuance_enabled"]))))
        #?(:clj
           (do
             (is (str/includes? (slurp (io/file "skill/SKILL.md")) "--enable-vault-dac-issuance"))
             (is (str/includes? (slurp (io/file "docs/bips/BIP-059.md")) "Gate HH-2b"))
             (is (str/includes? (slurp (io/file "scripts/run-infra-node.sh")) "BITECHO_ENABLE_VAULT_DAC_ISSUANCE:-false"))
             (is (str/includes? (slurp (io/file "scripts/run-validator-node.sh")) "BITECHO_ENABLE_VAULT_DAC_ISSUANCE:-false"))))))))
