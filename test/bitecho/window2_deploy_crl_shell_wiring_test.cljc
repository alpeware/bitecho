(ns bitecho.window2-deploy-crl-shell-wiring-test
  "Strict-TDD tests for Window 2 Activation Packet Items (1)+(2)+(3):
   - (1) CRL shell-wiring production `:fetch-crl` / `:persist-updater-policy` effects,
         persisted policy round-trip & monotonic merge across restart, CLI/config flag parsing.
   - (2) M3 fix: `:enforce-deploy-quorum?` gates `allow-v0? false` (no classical 2-of-3) +
         bounded `:deploy-grace-until-epoch` deadline (fail-closed past deadline or missing epoch).
   - (3) H2 fix: quorum-survival guard (`:crl-would-brick-quorum`) + bounded monotonic floor
         jump cap (`:crl-floor-jump-exceeds-cap`, blocking `Long/MAX_VALUE` bricking)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as light-cli]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- det-bytes-32 [label]
  (crypto/sha256 (fressian/utf8->bytes (str "w2-wiring-test:" label))))

(defn- make-mldsa65-signer [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (det-bytes-32 label))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(defn- make-ed25519-signer [label]
  (let [kp (crypto/generate-keypair)
        pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        der (principal/derive-principal-id :ed25519 (:public kp))]
    {:label label
     :pub (:public kp)
     :priv (:private kp)
     :pub-hex pub-hex
     :v1-ed-pid (:principal-id der)}))

(defn- make-0x04-multisig [threshold members]
  (let [desc (:descriptor (principal/build-mldsa65-multisig-descriptor threshold (mapv :pk members)))
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:descriptor desc
     :principal-id pid}))

(defn- sign-0x03 [signer msg-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :mldsa65
            :signer-pk (:pk signer)
            :signer-sk (:sk signer)
            :context :pointer}
           msg-bytes
           (pqc/default-mldsa65-provider))))

(defn- sign-0x04 [ms signing-members msg-bytes]
  {:principal-id (:principal-id ms)
   :signer-alg :multisig-mldsa65
   :multisig-descriptor (:descriptor ms)
   :member-proofs (mapv #(sign-0x03 % msg-bytes) signing-members)})

(defn- sign-v1-ed [ed msg-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :ed25519
            :signer-pk (:pub ed)
            :signer-sk (:priv ed)
            :context :pointer}
           msg-bytes
           (pqc/default-mldsa65-provider))))

(defn- make-base-ptr [author seq-num]
  {:network "devnet"
   :seq seq-num
   :activate-at-epoch (+ 250000 seq-num)
   :code-target-cid (str/lower-case (basalt/bytes->hex (det-bytes-32 (str "cid-" seq-num))))
   :target-version (str "0.24." seq-num)
   :light-node-cid (str/lower-case (basalt/bytes->hex (det-bytes-32 (str "ln-" seq-num))))
   :domains {}
   :policy-theta {}
   :author-pubkey author})

(defn- pointer-signing-bytes [ptr]
  (crypto/canonical-signing-bytes (deploy/canonical-config-pointer-signing-payload ptr)))

(defn- sign-ptr-0x04 [ms signing-members ptr]
  (let [canon (deploy/canonical-config-pointer-map ptr)
        pbytes (pointer-signing-bytes canon)]
    (assoc ptr
           :config-hash (deploy/sha256-hex canon)
           :principal-proof (sign-0x04 ms signing-members pbytes))))

(defn- sign-crl-0x04 [ms signing-members crl]
  (let [pbytes (crypto/canonical-signing-bytes (deploy/canonical-crl-signing-payload crl))]
    (assoc crl :principal-proof (sign-0x04 ms signing-members pbytes))))

(deftest test-m3-enforce-quorum-blocks-classical-and-bounded-grace-deadline
  (let [s1 (make-mldsa65-signer "m3-s1")
        s2 (make-mldsa65-signer "m3-s2")
        s3 (make-mldsa65-signer "m3-s3")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])
        ed1 (make-ed25519-signer "m3-ed1")
        ed2 (make-ed25519-signer "m3-ed2")]

    (testing "M3: :enforce-deploy-quorum? true without :require-pqc-identity? REJECTS two classical Ed25519 proofs"
      (let [st-enforce {:trusted-deploy-authorities #{(:v1-ed-pid ed1) (:v1-ed-pid ed2) (:principal-id ms04)}
                        :pointer-url "https://bitecho.org/config/devnet/active.edn"
                        :enforce-deploy-quorum? true
                        :require-pqc-identity? false
                        :active-config-seq 0}
            base-p (make-base-ptr (:v1-ed-pid ed1) 10)
            pbytes (pointer-signing-bytes base-p)
            classical-2of2 (assoc base-p :principal-proofs {(:v1-ed-pid ed1) (sign-v1-ed ed1 pbytes)
                                                            (:v1-ed-pid ed2) (sign-v1-ed ed2 pbytes)})
            pqc-2of3 (sign-ptr-0x04 ms04 [s1 s2] (make-base-ptr (:principal-id ms04) 10))]
        (is (false? (:ok? (deploy/verify-config-pointer st-enforce classical-2of2))))
        (is (= :insufficient-deploy-quorum (:error (deploy/verify-config-pointer st-enforce classical-2of2))))
        (is (true? (:ok? (deploy/verify-config-pointer st-enforce pqc-2of3))))))

    (testing "M3: bounded :deploy-grace-until-epoch allows legacy Ed25519 <= deadline, fails closed > deadline or when epoch missing"
      (let [st-grace (deploy/init-light-updater-state
                      {:node-id "m3-grace-node"
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :trusted-deploy-authorities #{(:pub-hex ed1) (:principal-id ms04)}
                       :deploy-grace-until-epoch 260000})
            ed-ptr (deploy/sign-config-pointer (:priv ed1) (make-base-ptr (:pub-hex ed1) 11))
            pqc-ptr (sign-ptr-0x04 ms04 [s1 s2] (make-base-ptr (:principal-id ms04) 12))]
        ;; Inside grace window (epoch 260000 <= 260000): legacy Ed25519 accepted
        (is (true? (:ok? (deploy/verify-config-pointer st-grace ed-ptr {:current-epoch 260000}))))
        ;; Past grace deadline (epoch 260001 > 260000): legacy Ed25519 REJECTED fail-closed, PQC 2-of-3 ACCEPTED
        (is (false? (:ok? (deploy/verify-config-pointer st-grace ed-ptr {:current-epoch 260001}))))
        (is (true? (:ok? (deploy/verify-config-pointer st-grace pqc-ptr {:current-epoch 260001}))))
        ;; Missing current epoch when grace deadline is configured: fails closed!
        (is (false? (:ok? (deploy/verify-config-pointer st-grace ed-ptr))))
        ;; HIGH-2: unsynced epoch 0 (or negative) treated as unknown -> fails closed!
        (is (false? (:ok? (deploy/verify-config-pointer st-grace ed-ptr {:current-epoch 0}))))
        (is (false? (:ok? (deploy/verify-config-pointer st-grace ed-ptr {:current-epoch -1}))))
        ;; Live reducer path (:pointer-seen) with unsynced epoch 0 rejects legacy Ed25519
        (let [[st-ep0 effs-ep0] (deploy/reduce-light-update-tick
                                 st-grace {:type :pointer-seen :pointer ed-ptr :epoch 0})]
          (is (= 1 (get-in st-ep0 [:diagnostics :causes :light-update-pointer-rejected])))
          (is (some #(= :light-update-pointer-rejected (:reason %)) effs-ep0)))
        ;; Live reducer path (:pointer-seen) past grace deadline rejects legacy Ed25519 with counted diagnose
        (let [[st-rej effs-rej] (deploy/reduce-light-update-tick
                                 st-grace {:type :pointer-seen :pointer ed-ptr :epoch 260001})]
          (is (= 1 (get-in st-rej [:diagnostics :causes :light-update-pointer-rejected])))
          (is (some #(= :light-update-pointer-rejected (:reason %)) effs-rej)))
        ;; Axiom r2 LOW-1: malformed/invalid :deploy-grace-until-epoch fails CLOSED (never silently ignored)
        (let [huge-int #?(:clj 99999999999999999999999999999N :cljs 9007199254740993)
              st-bad-str (deploy/init-light-updater-state
                          {:node-id "m3-bad-grace-str"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :trusted-deploy-authorities #{(:pub-hex ed1)}
                           :deploy-grace-until-epoch "260000"})
              st-bad-big (deploy/init-light-updater-state
                          {:node-id "m3-bad-grace-big"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :trusted-deploy-authorities #{(:pub-hex ed1)}
                           :deploy-grace-until-epoch huge-int})]
          (is (false? (deploy/deploy-allow-v0? st-bad-str 250000)))
          (is (false? (deploy/deploy-allow-v0? st-bad-big 250000)))
          (is (false? (:ok? (deploy/verify-config-pointer st-bad-str ed-ptr {:current-epoch 250000}))))
          (is (false? (:ok? (deploy/verify-config-pointer st-bad-big ed-ptr {:current-epoch 250000})))))))))

(deftest test-h2-quorum-survival-and-floor-brick-guards
  (let [s1 (make-mldsa65-signer "h2-s1")
        s2 (make-mldsa65-signer "h2-s2")
        s3 (make-mldsa65-signer "h2-s3")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])
        st0 (deploy/init-light-updater-state
             {:node-id "h2-node"
              :pointer-url "https://bitecho.org/config/devnet/active.edn"
              :trusted-deploy-authorities #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
              :require-pqc-identity? true
              :active-config-seq 100})]

    (testing "H2: CRL revoking all trusted authorities or dropping 0x04 members below threshold -> :crl-would-brick-quorum"
      (let [crl-revoke-all (sign-crl-0x04 ms04 [s1 s2]
                                          {:crl-seq 1
                                           :author-pubkey (:principal-id ms04)
                                           :revoked #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                                           :min-config-seq 105
                                           :effective-epoch 250000})
            crl-brick-members (sign-crl-0x04 ms04 [s1 s2]
                                             {:crl-seq 1
                                              :author-pubkey (:principal-id ms04)
                                              :revoked #{(:principal-id s1) (:principal-id s2)}
                                              :min-config-seq 105
                                              :effective-epoch 250000})
            res-all (deploy/apply-deploy-authority-crl st0 crl-revoke-all {:current-epoch 250000})
            res-mem (deploy/apply-deploy-authority-crl st0 crl-brick-members {:current-epoch 250000})]
        (is (= :crl-would-brick-quorum (:error res-all)))
        (is (= :crl-would-brick-quorum (:error res-mem)))))

    (testing "MED-1 & LOW-1: dual-anchor survival guard excludes non-PQC legacy hex keys; negative base-seq clamped"
      (let [ed1 (make-ed25519-signer "h2-med1-ed")
            st-dual (deploy/init-light-updater-state
                     {:node-id "h2-dual"
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :trusted-deploy-authorities #{(:pub-hex ed1) (:principal-id s1) (:principal-id s2)}
                      :require-pqc-identity? true
                      :active-config-seq -500})
            ;; Revoking 1 of 2 PQC keys leaves only 1 PQC + 1 legacy Ed25519 -> MUST reject :crl-would-brick-quorum
            crl-brick-pqc (let [base {:crl-seq 1
                                      :author-pubkey (:principal-id s1)
                                      :revoked #{(:principal-id s2)}
                                      :min-config-seq 10
                                      :effective-epoch 250000}
                                pbytes (crypto/canonical-signing-bytes (deploy/canonical-crl-signing-payload base))]
                            (assoc base :principal-proofs {(:principal-id s1) (sign-0x03 s1 pbytes)
                                                           (:principal-id s2) (sign-0x03 s2 pbytes)}))
            res-dual (deploy/apply-deploy-authority-crl st-dual crl-brick-pqc {:current-epoch 250000})
            ;; HIGH-2: epoch 0 on CRL with positive effective-epoch -> :missing-current-epoch
            crl-ok (sign-crl-0x04 ms04 [s1 s2]
                                  {:crl-seq 1
                                   :author-pubkey (:principal-id ms04)
                                   :revoked #{(:principal-id s3)}
                                   :min-config-seq 250
                                   :effective-epoch 250000})
            res-ep0 (deploy/apply-deploy-authority-crl st0 crl-ok {:current-epoch 0})]
        (is (= :crl-would-brick-quorum (:error res-dual)))
        (is (= :missing-current-epoch (:error res-ep0)))))

    (testing "Axiom r2 MED-1: alg-aware H2 survival guard rejects revoking PQC when 0x01 Ed25519 echp1 is in trusted, allows revoking ed-pid"
      (let [ed1 (make-ed25519-signer "h2-ax-edpid")
            st-edpid (deploy/init-light-updater-state
                      {:node-id "h2-edpid"
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :trusted-deploy-authorities #{(:v1-ed-pid ed1) (:principal-id s1) (:principal-id s2)}
                       :require-pqc-identity? true})
            crl-revoke-s2 (let [base {:crl-seq 1
                                      :author-pubkey (:principal-id s1)
                                      :revoked #{(:principal-id s2)}
                                      :min-config-seq 10
                                      :effective-epoch 250000}
                                pbytes (crypto/canonical-signing-bytes (deploy/canonical-crl-signing-payload base))]
                            (assoc base :principal-proofs {(:principal-id s1) (sign-0x03 s1 pbytes)
                                                           (:principal-id s2) (sign-0x03 s2 pbytes)}))
            crl-revoke-edpid (let [base {:crl-seq 1
                                         :author-pubkey (:principal-id s1)
                                         :revoked #{(:v1-ed-pid ed1)}
                                         :min-config-seq 10
                                         :effective-epoch 250000}
                                   pbytes (crypto/canonical-signing-bytes (deploy/canonical-crl-signing-payload base))]
                               (assoc base :principal-proofs {(:principal-id s1) (sign-0x03 s1 pbytes)
                                                              (:principal-id s2) (sign-0x03 s2 pbytes)}))
            st-with-algs (deploy/init-light-updater-state
                          {:node-id "h2-edpid-algs"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :trusted-deploy-authorities #{(:v1-ed-pid ed1) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                           :trusted-deploy-authority-algs {(:v1-ed-pid ed1) :ed25519
                                                           (:principal-id s1) :mldsa65
                                                           (:principal-id s2) :mldsa65
                                                           (:principal-id s3) :mldsa65}
                           :require-pqc-identity? true})
            res-brick (deploy/apply-deploy-authority-crl st-edpid crl-revoke-s2 {:current-epoch 250000})
            res-revoke-ed (deploy/apply-deploy-authority-crl st-edpid crl-revoke-edpid {:current-epoch 250000})
            res-algs-ok (deploy/apply-deploy-authority-crl st-with-algs crl-revoke-s2 {:current-epoch 250000})]
        (is (= :crl-would-brick-quorum (:error res-brick)))
        (is (true? (:ok? res-revoke-ed)))
        (is (contains? (get-in res-revoke-ed [:state :revoked-deploy-authorities]) (:v1-ed-pid ed1)))
        (is (true? (:ok? res-algs-ok)))
        (is (contains? (get-in res-algs-ok [:state :revoked-deploy-authorities]) (:principal-id s2)))))

    (testing "Axiom r3 MED-1: 0x04 multisig descriptor padded with 0x01 Ed25519 echp1 rejects revoking PQC signer, allows revoking ed-pid"
      (let [ed-pad (make-ed25519-signer "h2-r4-edpad")
            padded-desc {:version 1
                         :threshold 2
                         :members [(:principal-id s1) (:principal-id s2) (:v1-ed-pid ed-pad)]}
            padded-ms {:descriptor padded-desc
                       :principal-id (:principal-id (principal/derive-principal-id :multisig-mldsa65 padded-desc))}
            st-padded (deploy/init-light-updater-state
                       {:node-id "h2-padded-ms"
                        :pointer-url "https://bitecho.org/config/devnet/active.edn"
                        :trusted-deploy-authorities #{(:principal-id padded-ms)}
                        :require-pqc-identity? true})
            crl-revoke-s2 (sign-crl-0x04 padded-ms [s1 s2]
                                         {:crl-seq 1
                                          :author-pubkey (:principal-id padded-ms)
                                          :revoked #{(:principal-id s2)}
                                          :min-config-seq 10
                                          :effective-epoch 250000})
            crl-revoke-ed (sign-crl-0x04 padded-ms [s1 s2]
                                         {:crl-seq 1
                                          :author-pubkey (:principal-id padded-ms)
                                          :revoked #{(:v1-ed-pid ed-pad)}
                                          :min-config-seq 10
                                          :effective-epoch 250000})
            res-brick (deploy/apply-deploy-authority-crl st-padded crl-revoke-s2 {:current-epoch 250000})
            res-ok (deploy/apply-deploy-authority-crl st-padded crl-revoke-ed {:current-epoch 250000})]
        (is (= :crl-would-brick-quorum (:error res-brick)))
        (is (true? (:ok? res-ok)))
        (is (contains? (get-in res-ok [:state :revoked-deploy-authorities]) (:v1-ed-pid ed-pad)))))

    (testing "H2: CRL attempting Long/MAX_VALUE or jump > cap -> :crl-floor-jump-exceeds-cap; valid CRL succeeds"
      (let [huge-floor #?(:clj Long/MAX_VALUE :cljs 9007199254740991)
            crl-max-floor (sign-crl-0x04 ms04 [s1 s2]
                                         {:crl-seq 1
                                          :author-pubkey (:principal-id ms04)
                                          :revoked #{(:principal-id s3)}
                                          :min-config-seq huge-floor
                                          :effective-epoch 250000})
            crl-ok (sign-crl-0x04 ms04 [s1 s2]
                                  {:crl-seq 1
                                   :author-pubkey (:principal-id ms04)
                                   :revoked #{(:principal-id s3)}
                                   :min-config-seq 250
                                   :effective-epoch 250000})
            res-max (deploy/apply-deploy-authority-crl st0 crl-max-floor {:current-epoch 250000})
            res-ok (deploy/apply-deploy-authority-crl st0 crl-ok {:current-epoch 250000})]
        (is (= :crl-floor-jump-exceeds-cap (:error res-max)))
        (is (true? (:ok? res-ok)))
        (is (= 250 (get-in res-ok [:state :min-config-seq-floor])))
        (is (contains? (get-in res-ok [:state :revoked-deploy-authorities]) (:principal-id s3)))))))

(deftest test-crl-poll-effect-persistence-roundtrip-and-cli-flags
  (let [s1 (make-mldsa65-signer "wire-s1")
        s2 (make-mldsa65-signer "wire-s2")
        s3 (make-mldsa65-signer "wire-s3")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])]

    (testing "Item (1) & HIGH-1: :poll-tick sequences :fetch-crl BEFORE :fetch-pointer (no stale-gen clobber), :apply-crl emits :persist-updater-policy + :fetch-pointer, :crl-fetch-failed diagnoses & continues"
      (let [st0 (deploy/init-light-updater-state
                 {:node-id "wire-node"
                  :pointer-url "https://bitecho.org/config/devnet/active.edn"
                  :crl-url "https://bitecho.org/config/devnet/deploy-crl.edn"
                  :trusted-deploy-authorities #{(:principal-id ms04)}
                  :require-pqc-identity? true})
            [_ poll-effs] (deploy/reduce-light-update-tick st0 {:type :poll-tick :epoch 250000})
            crl1 (sign-crl-0x04 ms04 [s1 s2]
                                {:crl-seq 3
                                 :author-pubkey (:principal-id ms04)
                                 :revoked #{(:principal-id s3)}
                                 :min-config-seq 150
                                 :effective-epoch 250000})
            [st1 crl-effs] (deploy/reduce-light-update-tick st0 {:type :apply-crl :crl crl1 :epoch 250000 :from-poll? true})
            [st-fail fail-effs] (deploy/reduce-light-update-tick st0 {:type :crl-fetch-failed :reason :http-404 :url "https://bitecho.org/config/devnet/deploy-crl.edn" :epoch 250000 :from-poll? true})
            persist-eff (first (filter #(= :persist-updater-policy (:effect %)) crl-effs))
            parsed (deploy/parse-persisted-updater-policy (:policy persist-eff))
            ;; Simulate restart with lower CLI floor (50) and empty CLI revoked -> persisted policy wins monotonically!
            st-restarted (deploy/init-light-updater-state
                          {:node-id "wire-node"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :crl-url "https://bitecho.org/config/devnet/deploy-crl.edn"
                           :trusted-deploy-authorities #{(:principal-id ms04)}
                           :min-config-seq-floor 50
                           :revoked-deploy-authorities #{}
                           :persisted-policy parsed})]
        ;; HIGH-1: when :crl-url is set, :poll-tick emits ONLY :fetch-crl (NOT :fetch-pointer yet!)
        (is (= 1 (count poll-effs)))
        (is (not-any? #(= :fetch-pointer (:effect %)) poll-effs))
        (is (some #(and (= :fetch-crl (:effect %))
                        (true? (:from-poll? %))
                        (= "https://bitecho.org/config/devnet/deploy-crl.edn" (:crl-url %)))
                  poll-effs))
        ;; After :apply-crl {:from-poll? true}, emits :persist-updater-policy AND :fetch-pointer at same gen
        (is (some #(= :fetch-pointer (:effect %)) crl-effs))
        ;; On :crl-fetch-failed {:from-poll? true}, records counted diagnose AND emits :fetch-pointer
        (is (= 1 (get-in st-fail [:diagnostics :causes :light-update-crl-fetch-failed])))
        (is (some #(= :light-update-crl-fetch-failed (:reason %)) fail-effs))
        (is (some #(= :fetch-pointer (:effect %)) fail-effs))
        (is (some? persist-eff))
        (is (= "bitecho.updater-policy/v1" (get-in persist-eff [:policy :schema])))
        (is (= 3 (:crl-seq st1)))
        (is (= 3 (:crl-seq st-restarted)))
        (is (= 150 (:min-config-seq-floor st-restarted)))
        (is (contains? (:revoked-deploy-authorities st-restarted) (:principal-id s3)))
        ;; Corrupted persisted policy fails closed cleanly (no throw)
        (is (nil? (deploy/parse-persisted-updater-policy "corrupted")))
        (is (nil? (deploy/parse-persisted-updater-policy {:crl-seq "bad"})))
        ;; Axiom r2 LOW-2: wrong :schema rejected; partial corruption salvages valid fields + diagnoses
        (is (nil? (deploy/parse-persisted-updater-policy {:schema "wrong/v99" :crl-seq 3 :min-config-seq-floor 150})))
        (let [partial-pol (deploy/parse-persisted-updater-policy
                           {:schema "bitecho.updater-policy/v1"
                            :crl-seq "bad"
                            :min-config-seq-floor 150
                            :revoked-deploy-authorities [(:principal-id s3)]})
              st-salvaged (deploy/init-light-updater-state
                           {:node-id "wire-salvage"
                            :pointer-url "https://bitecho.org/config/devnet/active.edn"
                            :trusted-deploy-authorities #{(:principal-id ms04)}
                            :persisted-policy partial-pol})]
          (is (= 150 (:min-config-seq-floor partial-pol)))
          (is (= #{(:principal-id s3)} (:revoked-deploy-authorities partial-pol)))
          (is (= [:crl-seq] (:corrupt-fields partial-pol)))
          (is (= 150 (:min-config-seq-floor st-salvaged)))
          (is (contains? (:revoked-deploy-authorities st-salvaged) (:principal-id s3)))
          (is (= 1 (get-in st-salvaged [:diagnostics :causes :persisted-updater-policy-corrupt]))))))

    (testing "Item (1) & Rule 6: CLI flag parsing & known-command-flags inventory for deploy CRL/quorum flags"
      (let [parsed (light-args/parse-light-node-args
                    ["serve"
                     "--auto-update-pointer" "https://bitecho.org/config/devnet/active.edn"
                     "--deploy-crl-url" "https://bitecho.org/config/devnet/deploy-crl.edn"
                     "--revoked-deploy-authorities" (str (:principal-id s3))
                     "--min-config-seq-floor" "200"
                     "--enforce-deploy-quorum"
                     "--deploy-channel" "active"
                     "--deploy-grace-until-epoch" "260000"
                     "--max-config-seq-floor-jump" "50000"]
                    (constantly nil))
            known (set light-cli/known-command-flags)]
        (is (= "https://bitecho.org/config/devnet/deploy-crl.edn" (:deploy-crl-url parsed)))
        (is (= #{(:principal-id s3)} (:revoked-deploy-authorities parsed)))
        (is (= 200 (:min-config-seq-floor parsed)))
        (is (true? (:enforce-deploy-quorum? parsed)))
        (is (= :active (:deploy-channel parsed)))
        (is (= 260000 (:deploy-grace-until-epoch parsed)))
        (is (= 50000 (:max-config-seq-floor-jump parsed)))
        (doseq [fl ["--deploy-crl-url" "--revoked-deploy-authorities" "--min-config-seq-floor"
                    "--enforce-deploy-quorum" "--deploy-channel" "--deploy-grace-until-epoch"
                    "--max-config-seq-floor-jump"]]
          (is (contains? known fl) (str "Missing from known-command-flags: " fl)))))))

(defspec ^{:doc "Property: H2 guards prevent quorum bricking and unbounded floor jumps; persisted policy never regresses across restarts."}
  prop-h2-guards-and-persisted-policy-monotonicity 15
  (let [s1 (make-mldsa65-signer "p-h2-1")
        s2 (make-mldsa65-signer "p-h2-2")
        s3 (make-mldsa65-signer "p-h2-3")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])]
    (prop/for-all [base-seq (gen/choose 10 500)
                   jump (gen/choose 0 5000)
                   cap (gen/choose 100 2000)
                   revoke-count (gen/choose 0 3)]
                  (let [st0 (deploy/init-light-updater-state
                             {:node-id "prop-h2"
                              :pointer-url "https://bitecho.org/config/devnet/active.edn"
                              :trusted-deploy-authorities #{(:principal-id ms04)}
                              :require-pqc-identity? true
                              :active-config-seq base-seq
                              :max-config-seq-floor-jump cap})
                        rev-set (set (take revoke-count [(:principal-id s3) (:principal-id s2) (:principal-id s1)]))
                        req-floor (+ base-seq jump)
                        crl (sign-crl-0x04 ms04 [s1 s2]
                                           {:crl-seq 1
                                            :author-pubkey (:principal-id ms04)
                                            :revoked rev-set
                                            :min-config-seq req-floor
                                            :effective-epoch 250000})
                        res (deploy/apply-deploy-authority-crl st0 crl {:current-epoch 250000})]
                    (cond
                      ;; Revoking >= 2 of 3 members bricks the 2-of-3 quorum
                      (>= revoke-count 2)
                      (= :crl-would-brick-quorum (:error res))

                      ;; Jump exceeding cap is rejected
                      (> jump cap)
                      (= :crl-floor-jump-exceeds-cap (:error res))

                      ;; Otherwise accepted, and persisted policy round-trips monotonically across restart
                      :else
                      (let [st1 (:state res)
                            pol (deploy/parse-persisted-updater-policy
                                 (deploy/extract-persisted-updater-policy st1))
                            st-restarted (deploy/init-light-updater-state
                                          {:node-id "prop-h2"
                                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                                           :trusted-deploy-authorities #{(:principal-id ms04)}
                                           :min-config-seq-floor 0
                                           :persisted-policy pol})]
                        (and (true? (:ok? res))
                             (= (:crl-seq st1) (:crl-seq st-restarted))
                             (= (:min-config-seq-floor st1) (:min-config-seq-floor st-restarted))
                             (= (:revoked-deploy-authorities st1) (:revoked-deploy-authorities st-restarted)))))))))
