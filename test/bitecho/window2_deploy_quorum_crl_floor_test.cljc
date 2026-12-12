(ns bitecho.window2-deploy-quorum-crl-floor-test
  "Strict TDD generative & unit tests for Step 3 Window 2 deploy-authority defaults (Rules 1, 2, 4, 5):
   1. Channel-aware k-of-n quorum: active/root requires 2-of-3 (0x04 :multisig-mldsa65 or >=2 distinct
      PQC signers); canary allows 1-of-N with strict CRL + monotonic floor.
   2. Strict CRL (`apply-deploy-authority-crl` + `:apply-crl` in `reduce-light-update-tick`):
      monotonic `:crl-seq`, irreversible revocation, rejects revoked author OR revoked 0x04 member.
   3. Monotonic `:min-config-seq-floor`: enforced even when `{:check-seq? false}` in auto-updater.
   4. Dual-anchor `--trusted-deploy-authorities` grace window -> CRL revocation + floor cutover."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- det-bytes-32
  [label]
  (crypto/sha256 (fressian/utf8->bytes label)))

(defn- make-mldsa65-signer
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (det-bytes-32 (str "w2-deploy-" label)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(defn- make-ed25519-signer
  [label]
  (let [kp (crypto/generate-keypair)]
    {:label label
     :priv (:private kp)
     :pub (:public kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(defn- make-0x04-multisig
  [threshold signers]
  (let [desc (:descriptor (principal/build-mldsa65-multisig-descriptor threshold (mapv :pk signers)))
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:threshold threshold
     :signers signers
     :descriptor desc
     :principal-id pid}))

(defn- sign-0x03
  [signer payload-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :mldsa65
            :signer-pk (:pk signer)
            :signer-sk (:sk signer)
            :context :pointer}
           payload-bytes
           (pqc/default-mldsa65-provider))))

(defn- sign-0x04
  [ms chosen-signers payload-bytes]
  {:principal-id (:principal-id ms)
   :signer-alg :multisig-mldsa65
   :multisig-descriptor (:descriptor ms)
   :member-proofs (mapv #(sign-0x03 % payload-bytes) chosen-signers)
   :context :pointer})

(defn- pointer-signing-bytes
  [ptr]
  (crypto/canonical-signing-bytes
   (deploy/canonical-config-pointer-signing-payload
    (deploy/canonical-config-pointer-map ptr))))

(defn- make-base-ptr
  [author seq-n]
  {:seq seq-n
   :activate-at-epoch (+ 250000 seq-n)
   :code-target-cid (str/lower-case (basalt/bytes->hex (det-bytes-32 (str "cid-" seq-n))))
   :light-node-cid (str/lower-case (basalt/bytes->hex (det-bytes-32 (str "ln-" seq-n))))
   :target-version (str "0.24." seq-n)
   :domains {}
   :author-pubkey author})

(defn- sign-ptr-ed
  [ed ptr]
  (let [canon (deploy/canonical-config-pointer-map ptr)
        payload (deploy/canonical-config-pointer-signing-payload canon)
        sig (str/lower-case (basalt/bytes->hex (crypto/sign-canonical (:priv ed) payload)))]
    (assoc ptr :signature sig)))

(defn- sign-ptr-0x03
  [signer ptr]
  (assoc ptr :principal-proof (sign-0x03 signer (pointer-signing-bytes ptr))))

(defn- sign-ptr-0x04
  [ms chosen-signers ptr]
  (assoc ptr :principal-proof (sign-0x04 ms chosen-signers (pointer-signing-bytes ptr))))

(defn- sign-crl-0x04
  [ms chosen-signers crl]
  (let [bytes (crypto/canonical-signing-bytes (deploy/canonical-crl-signing-payload crl))]
    (assoc crl :principal-proof (sign-0x04 ms chosen-signers bytes))))

(deftest test-channel-aware-k-of-n-active-2of3-and-canary-1ofn
  (let [s1 (make-mldsa65-signer "s1")
        s2 (make-mldsa65-signer "s2")
        s3 (make-mldsa65-signer "s3")
        ms04-2of3 (make-0x04-multisig 2 [s1 s2 s3])
        ms04-1of1 (make-0x04-multisig 1 [s1])
        ed1 (make-ed25519-signer "ed1")
        active-state {:trusted-deploy-authorities #{(:principal-id ms04-2of3) (:principal-id ms04-1of1)
                                                    (:principal-id s1) (:principal-id s2) (:pub-hex ed1)}
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :require-pqc-identity? true
                      :active-config-seq 0}
        canary-state (assoc active-state :pointer-url "https://bitecho.org/config/devnet/canary.edn")]

    (testing "active.edn under :require-pqc-identity? requires 2-of-3: accepts 0x04 2-of-3 & 2-signer map, rejects 0x03, 1-of-1 0x04, and Ed25519"
      (let [ptr-04-ok (sign-ptr-0x04 ms04-2of3 [s1 s2] (make-base-ptr (:principal-id ms04-2of3) 10))
            ptr-04-1of1 (sign-ptr-0x04 ms04-1of1 [s1] (make-base-ptr (:principal-id ms04-1of1) 11))
            ptr-03 (sign-ptr-0x03 s1 (make-base-ptr (:principal-id s1) 12))
            ptr-ed (sign-ptr-ed ed1 (make-base-ptr (:pub-hex ed1) 13))
            base-multi (make-base-ptr (:principal-id s1) 14)
            multi-bytes (pointer-signing-bytes base-multi)
            ptr-multi-2 (assoc base-multi :principal-proofs {(:principal-id s1) (sign-0x03 s1 multi-bytes)
                                                             (:principal-id s2) (sign-0x03 s2 multi-bytes)})]
        (is (true? (:ok? (deploy/verify-config-pointer active-state ptr-04-ok))))
        (is (true? (:ok? (deploy/verify-config-pointer active-state ptr-multi-2))))
        (is (= :insufficient-deploy-quorum (:error (deploy/verify-config-pointer active-state ptr-04-1of1))))
        (is (= :insufficient-deploy-quorum (:error (deploy/verify-config-pointer active-state ptr-03))))
        (is (false? (:ok? (deploy/verify-config-pointer active-state ptr-ed))))))

    (testing "canary.edn under :require-pqc-identity? allows 1-of-N (0x03) while still rejecting Ed25519"
      (let [ptr-03 (sign-ptr-0x03 s1 (make-base-ptr (:principal-id s1) 20))
            ptr-ed (sign-ptr-ed ed1 (make-base-ptr (:pub-hex ed1) 21))]
        (is (true? (:ok? (deploy/verify-config-pointer canary-state ptr-03))))
        (is (false? (:ok? (deploy/verify-config-pointer canary-state ptr-ed))))))))

(deftest test-strict-crl-monotonic-floor-and-dual-anchor-cutover
  (let [s1 (make-mldsa65-signer "cut-s1")
        s2 (make-mldsa65-signer "cut-s2")
        s3 (make-mldsa65-signer "cut-s3")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])
        legacy-ed (make-ed25519-signer "cut-legacy-ed")
        st0 (deploy/init-light-updater-state
             {:node-id "vec-canary"
              :pointer-url "https://bitecho.org/config/devnet/active.edn"
              :trusted-deploy-authorities #{(:pub-hex legacy-ed) (:principal-id ms04) (:principal-id s1)}
              :current-version "0.23.28"
              :current-cid (str/lower-case (basalt/bytes->hex (det-bytes-32 "cur")))})]

    (testing "Dual-anchor grace window accepts both legacy Ed25519 and new 0x04 2-of-3 before CRL cutover"
      (let [ptr-ed (sign-ptr-ed legacy-ed (make-base-ptr (:pub-hex legacy-ed) 50))
            ptr-04 (sign-ptr-0x04 ms04 [s1 s2] (make-base-ptr (:principal-id ms04) 51))]
        (is (true? (:ok? (deploy/verify-config-pointer st0 ptr-ed {:check-seq? false}))))
        (is (true? (:ok? (deploy/verify-config-pointer st0 ptr-04 {:check-seq? false}))))))

    (testing "Applying signed CRL revokes legacy-ed & s1 and ratchets monotonic floor; stale CRL fails closed"
      (let [crl1 (sign-crl-0x04 ms04 [s2 s3]
                                {:crl-seq 1
                                 :author-pubkey (:principal-id ms04)
                                 :revoked #{(:pub-hex legacy-ed) (:principal-id s1)}
                                 :min-config-seq 100
                                 :effective-epoch 250000})
            [st1 effs1] (deploy/reduce-light-update-tick st0 {:type :apply-crl :crl crl1 :epoch 250000})
            ;; Stale CRL (seq <= 1) must be rejected with counted diagnose
            [st-stale effs-stale] (deploy/reduce-light-update-tick st1 {:type :apply-crl :crl crl1 :epoch 250001})
            ;; Legacy Ed25519 now revoked -> rejected even in grace mode
            ptr-ed-revoked (sign-ptr-ed legacy-ed (make-base-ptr (:pub-hex legacy-ed) 105))
            ;; 0x04 pointer signed by [s1 s2] where s1 is revoked -> rejected!
            ptr-04-revoked-member (sign-ptr-0x04 ms04 [s1 s2] (make-base-ptr (:principal-id ms04) 105))
            ;; 0x04 pointer signed by unrevoked [s2 s3] but seq 99 < floor 100 -> rejected even with {:check-seq? false}!
            ptr-04-below-floor (sign-ptr-0x04 ms04 [s2 s3] (make-base-ptr (:principal-id ms04) 99))
            ;; 0x04 pointer signed by unrevoked [s2 s3] and seq 100 >= floor 100 -> ACCEPTED!
            ptr-04-ok (sign-ptr-0x04 ms04 [s2 s3] (make-base-ptr (:principal-id ms04) 100))]
        (is (= 1 (:crl-seq st1)))
        (is (= 100 (:min-config-seq-floor st1)))
        (is (contains? (:revoked-deploy-authorities st1) (:pub-hex legacy-ed)))
        (is (contains? (:revoked-deploy-authorities st1) (:principal-id s1)))
        (is (seq effs1))
        (is (some #(= :stale-crl-seq (:cause %)) effs-stale))
        (is (= 1 (get-in st-stale [:diagnostics :causes :light-update-crl-rejected])))
        (is (= :revoked-deploy-authority (:error (deploy/verify-config-pointer st1 ptr-ed-revoked {:check-seq? false}))))
        (is (= :revoked-deploy-authority (:error (deploy/verify-config-pointer st1 ptr-04-revoked-member {:check-seq? false}))))
        (is (= :below-config-seq-floor (:error (deploy/verify-config-pointer st1 ptr-04-below-floor {:check-seq? false}))))
        (is (true? (:ok? (deploy/verify-config-pointer st1 ptr-04-ok {:check-seq? false}))))))

    (testing "CRITICAL-1: single legacy Ed25519 key CANNOT apply a CRL during dual-anchor grace window"
      (let [bad-crl {:crl-seq 1
                     :author-pubkey (:pub-hex legacy-ed)
                     :revoked #{(:principal-id ms04)}
                     :min-config-seq 999999999
                     :effective-epoch 250000}
            ed-sig (str/lower-case (basalt/bytes->hex (crypto/sign-canonical (:priv legacy-ed)
                                                                             (deploy/canonical-crl-signing-payload bad-crl))))
            res (deploy/apply-deploy-authority-crl st0 (assoc bad-crl :signature ed-sig))]
        (is (false? (:ok? res)))))

    (testing "CRITICAL-2 & LOW-2: nested 0x04 inside :principal-proofs is rejected (no CRL or 2-of-3 bypass), and canary URL matches path segment"
      (let [ms04-1of1 (make-0x04-multisig 1 [s1])
            st-strict {:trusted-deploy-authorities #{(:principal-id ms04-1of1) (:principal-id s1)}
                       :pointer-url "https://canary-host.example/config/devnet/active.edn"
                       :require-pqc-identity? true
                       :active-config-seq 0}
            base-p (make-base-ptr (:principal-id s1) 200)
            pbytes (pointer-signing-bytes base-p)
            nested-bypass (assoc base-p :principal-proofs {(:principal-id ms04-1of1) (sign-0x04 ms04-1of1 [s1] pbytes)
                                                           (:principal-id s1) (sign-0x03 s1 pbytes)})
            res (deploy/verify-config-pointer st-strict nested-bypass)]
        (is (= :active (deploy/deploy-channel-for-state st-strict)))
        (is (= :nested-multisig-not-allowed (:error res)))))

    (testing "Axiom M4/M2/M1/L3 (r3): malformed inputs fail closed (no throw), query/fragment cannot downgrade channel, both-sources floor/revoked combine safely, spoofed nested multisig rejected"
      (let [st-strict {:trusted-deploy-authorities #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :require-pqc-identity? true
                       :active-config-seq 0
                       :epoch 250000}
            ;; M4: malformed CRL numeric fields fail closed with :malformed-crl (no ClassCastException)
            res-bad-crl-seq (deploy/apply-deploy-authority-crl st-strict {:crl-seq "x" :author-pubkey (:principal-id ms04)})
            res-bad-crl-floor (deploy/apply-deploy-authority-crl st-strict {:crl-seq 1 :min-config-seq "bad" :author-pubkey (:principal-id ms04)})
            res-bad-crl-ep (deploy/apply-deploy-authority-crl st-strict {:crl-seq 1 :effective-epoch "bad" :author-pubkey (:principal-id ms04)})
            ;; M4: malformed pointer :seq and malformed 0x04 :multisig-descriptor :threshold fail closed (no throw)
            res-bad-ptr-seq (deploy/verify-config-pointer st-strict (assoc (make-base-ptr (:principal-id ms04) 10) :seq "x"))
            bad-0x04-ptr (assoc (make-base-ptr (:principal-id ms04) 10)
                                :principal-proof {:signer-alg :multisig-mldsa65
                                                  :multisig-descriptor {:threshold "x"}
                                                  :member-proofs []})
            res-bad-0x04 (deploy/verify-config-pointer st-strict bad-0x04-ptr)
            [st-tick-bad effs-tick-bad] (deploy/reduce-light-update-tick
                                         (deploy/init-light-updater-state
                                          {:node-id "r3-m4"
                                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                                           :trusted-deploy-authorities #{(:principal-id ms04)}
                                           :require-pqc-identity? true})
                                         {:type :pointer-seen :pointer bad-0x04-ptr :epoch 250000})
            ;; M4: future-dated CRL :effective-epoch > current epoch fails closed
            future-crl (sign-crl-0x04 ms04 [s1 s2]
                                      {:crl-seq 1
                                       :author-pubkey (:principal-id ms04)
                                       :revoked #{(:principal-id s3)}
                                       :min-config-seq 10
                                       :effective-epoch 250010})
            res-future-crl (deploy/apply-deploy-authority-crl st-strict future-crl)
            ;; M2: query and fragment containing /canary do NOT downgrade :active to :canary
            ch-query (deploy/deploy-channel-for-state {:pointer-url "https://x.example/active.edn?next=/canary"})
            ch-frag (deploy/deploy-channel-for-state {:pointer-url "https://x.example/active.edn#/canary/"})
            ch-canary-query (deploy/deploy-channel-for-state {:pointer-url "https://x.example/config/devnet/canary.edn?v=2"})
            ;; M1 residual: top-level floor 50 + config floor 100 -> max=100 (cannot rollback to 60);
            ;; top-level revoked #{} + config revoked #{s1} -> s1 stays revoked!
            st-both (assoc st-strict
                           :min-config-seq-floor 50
                           :revoked-deploy-authorities #{}
                           :config {:min-config-seq-floor 100
                                    :revoked-deploy-authorities #{(:principal-id s1)}})
            crl-60 (sign-crl-0x04 ms04 [s2 s3]
                                  {:crl-seq 1
                                   :author-pubkey (:principal-id ms04)
                                   :revoked #{}
                                   :min-config-seq 60
                                   :effective-epoch 250000})
            res-both-crl (deploy/apply-deploy-authority-crl st-both crl-60)
            ptr-rev-s1 (sign-ptr-0x04 ms04 [s1 s2] (make-base-ptr (:principal-id ms04) 150))
            res-both-rev (deploy/verify-config-pointer st-both ptr-rev-s1)
            ;; L3: spoofed :signer-alg :mldsa65 on a 0x04 map inside :principal-proofs is rejected outright
            base-p (make-base-ptr (:principal-id s1) 200)
            pbytes (pointer-signing-bytes base-p)
            spoofed-nested (assoc base-p :principal-proofs
                                  {(:principal-id s1) (sign-0x03 s1 pbytes)
                                   (:principal-id s2) (sign-0x03 s2 pbytes)
                                   (:principal-id ms04) (assoc (sign-0x04 ms04 [s1 s2] pbytes)
                                                               :signer-alg :mldsa65)})
            res-spoofed (deploy/verify-config-pointer st-strict spoofed-nested)]
        (is (= :malformed-crl (:error res-bad-crl-seq)))
        (is (= :malformed-crl (:error res-bad-crl-floor)))
        (is (= :malformed-crl (:error res-bad-crl-ep)))
        (is (= :malformed-config-pointer (:error res-bad-ptr-seq)))
        (is (= :malformed-config-pointer (:error res-bad-0x04)))
        (is (some #(= :malformed-config-pointer (:cause %)) effs-tick-bad))
        (is (= 1 (get-in st-tick-bad [:diagnostics :causes :light-update-pointer-rejected])))
        (is (= :crl-not-yet-effective (:error res-future-crl)))
        (is (= :active ch-query))
        (is (= :active ch-frag))
        (is (= :canary ch-canary-query))
        (is (true? (:ok? res-both-crl)))
        (is (= 100 (get-in res-both-crl [:state :min-config-seq-floor])))
        (is (= :revoked-deploy-authority (:error res-both-rev)))
        (is (= :nested-multisig-not-allowed (:error res-spoofed)))))

    (testing "Axiom r4: huge out-of-range ints, mixed-key pointer maps, map :revoked, reducer-path future CRL, and exact canary path segments"
      (let [huge-int #?(:clj 99999999999999999999999999999N :cljs 9007199254740993)
            st-strict {:trusted-deploy-authorities #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :require-pqc-identity? true
                       :active-config-seq 0
                       :epoch 250000}
            ;; Huge ints in CRL fields -> :malformed-crl (no IllegalArgumentException)
            res-huge-crl-seq (deploy/apply-deploy-authority-crl st-strict {:crl-seq huge-int :author-pubkey (:principal-id ms04)})
            res-huge-crl-floor (deploy/apply-deploy-authority-crl st-strict {:crl-seq 1 :min-config-seq huge-int :author-pubkey (:principal-id ms04)})
            res-huge-crl-ep (deploy/apply-deploy-authority-crl st-strict {:crl-seq 1 :effective-epoch huge-int :author-pubkey (:principal-id ms04)})
            res-map-revoked (deploy/apply-deploy-authority-crl st-strict {:crl-seq 1 :revoked {:a 1} :author-pubkey (:principal-id ms04)})
            ;; Huge ints & mixed-key maps in pointer -> :malformed-config-pointer (no throw)
            res-huge-ptr-seq (deploy/verify-config-pointer st-strict (assoc (make-base-ptr (:principal-id ms04) 10) :seq huge-int))
            res-huge-ptr-ep (deploy/verify-config-pointer st-strict (assoc (make-base-ptr (:principal-id ms04) 10) :activate-at-epoch huge-int))
            res-huge-ms-th (deploy/verify-config-pointer
                            st-strict
                            (assoc (make-base-ptr (:principal-id ms04) 10)
                                   :principal-proof {:signer-alg :multisig-mldsa65
                                                     :multisig-descriptor {:threshold huge-int}
                                                     :member-proofs []}))
            res-mixed-domains (deploy/verify-config-pointer
                               st-strict
                               (assoc (make-base-ptr (:principal-id ms04) 10) :domains {:a 1 "b" 2}))
            res-mixed-theta (deploy/verify-config-pointer
                             st-strict
                             (assoc (make-base-ptr (:principal-id ms04) 10) :policy-theta {[:a] 1 :b 2}))
            ;; Huge state threshold/floor + non-coll revoked do not throw
            st-huge-cfg (assoc st-strict :active-quorum-threshold huge-int :min-config-seq-floor huge-int :revoked-deploy-authorities 5)
            th-safe (deploy/required-deploy-threshold st-huge-cfg)
            ;; Future-effective CRL through reduce-light-update-tick :apply-crl (live reducer path!)
            init-st (deploy/init-light-updater-state
                     {:node-id "r4-future-crl"
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :trusted-deploy-authorities #{(:principal-id ms04)}
                      :require-pqc-identity? true})
            future-crl (sign-crl-0x04 ms04 [s1 s2]
                                      {:crl-seq 1
                                       :author-pubkey (:principal-id ms04)
                                       :revoked #{(:principal-id s3)}
                                       :min-config-seq 99
                                       :effective-epoch 999999999})
            [st-after-fut effs-after-fut] (deploy/reduce-light-update-tick
                                           init-st {:type :apply-crl :crl future-crl :epoch 250000})
            ;; Exact canary path segment boundaries (case-sensitive, no .evil suffix, no protocol-relative host)
            ch-evil (deploy/deploy-channel-for-state {:pointer-url "https://x.example/canary.edn.evil"})
            ch-upper (deploy/deploy-channel-for-state {:pointer-url "https://x.example/CANARY.edn"})
            ch-proto-rel (deploy/deploy-channel-for-state {:pointer-url "//canary/active.edn"})
            ch-canary-exact (deploy/deploy-channel-for-state {:pointer-url "https://x.example/config/devnet/canary.edn"})
            ch-canary-dir (deploy/deploy-channel-for-state {:pointer-url "https://x.example/canary/manifest.edn"})]
        (is (= :malformed-crl (:error res-huge-crl-seq)))
        (is (= :malformed-crl (:error res-huge-crl-floor)))
        (is (= :malformed-crl (:error res-huge-crl-ep)))
        (is (= :malformed-crl (:error res-map-revoked)))
        (is (= :malformed-config-pointer (:error res-huge-ptr-seq)))
        (is (= :malformed-config-pointer (:error res-huge-ptr-ep)))
        (is (= :malformed-config-pointer (:error res-huge-ms-th)))
        (is (= :malformed-config-pointer (:error res-mixed-domains)))
        (is (= :malformed-config-pointer (:error res-mixed-theta)))
        (is (= 2 th-safe))
        (is (some #(= :crl-not-yet-effective (:cause %)) effs-after-fut))
        (is (= 0 (:crl-seq st-after-fut)))
        (is (= 0 (:min-config-seq-floor st-after-fut)))
        (is (empty? (:revoked-deploy-authorities st-after-fut)))
        (is (= :active ch-evil))
        (is (= :active ch-upper))
        (is (= :active ch-proto-rel))
        (is (= :canary ch-canary-exact))
        (is (= :canary ch-canary-dir))))

    (testing "Axiom r5 (1M): missing or huge/malformed :epoch on :apply-crl fails closed without throw or future-CRL bypass"
      (let [huge-int #?(:clj 99999999999999999999999999999N :cljs 9007199254740993)
            init-st (deploy/init-light-updater-state
                     {:node-id "r5-epoch"
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :trusted-deploy-authorities #{(:principal-id ms04)}
                      :require-pqc-identity? true})
            future-crl (sign-crl-0x04 ms04 [s1 s2]
                                      {:crl-seq 1
                                       :author-pubkey (:principal-id ms04)
                                       :revoked #{(:principal-id s3)}
                                       :min-config-seq 99
                                       :effective-epoch 999999999})
            ;; Missing :epoch on event -> fails closed (:missing-current-epoch), NEVER applies future CRL
            [st-missing effs-missing] (deploy/reduce-light-update-tick
                                       init-st {:type :apply-crl :crl future-crl})
            ;; Huge :epoch on event -> fails closed (no IllegalArgumentException!), NEVER applies future CRL
            [st-huge effs-huge] (deploy/reduce-light-update-tick
                                 init-st {:type :apply-crl :crl future-crl :epoch huge-int})
            ;; Direct call with missing :epoch / :current-epoch and :effective-epoch > 0 -> :missing-current-epoch
            res-direct-missing (deploy/apply-deploy-authority-crl init-st future-crl)]
        (is (some #(= :missing-current-epoch (:cause %)) effs-missing))
        (is (= 0 (:crl-seq st-missing)))
        (is (empty? (:revoked-deploy-authorities st-missing)))
        (is (some #(= :missing-current-epoch (:cause %)) effs-huge))
        (is (= 0 (:crl-seq st-huge)))
        (is (empty? (:revoked-deploy-authorities st-huge)))
        (is (= :missing-current-epoch (:error res-direct-missing)))))))

(defspec ^{:doc "Property: CRL revocations are irreversible, monotonic floor ratchets upward, and sub-floor or revoked-member pointers always fail closed."}
  prop-deploy-crl-floor-monotonicity-and-quorum 12
  (let [s1 (make-mldsa65-signer "prop-s1")
        s2 (make-mldsa65-signer "prop-s2")
        s3 (make-mldsa65-signer "prop-s3")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])]
    (prop/for-all [floor1 (gen/choose 10 200)
                   floor2 (gen/choose 1 300)
                   ptr-seq (gen/choose 1 350)
                   revoke-s1? gen/boolean]
                  (let [st0 (deploy/init-light-updater-state
                             {:node-id "prop-node"
                              :pointer-url "https://bitecho.org/config/devnet/active.edn"
                              :trusted-deploy-authorities #{(:principal-id ms04)}
                              :require-pqc-identity? true})
                        crl1 (sign-crl-0x04 ms04 [s2 s3]
                                            {:crl-seq 1
                                             :author-pubkey (:principal-id ms04)
                                             :revoked (if revoke-s1? #{(:principal-id s1)} #{})
                                             :min-config-seq floor1
                                             :effective-epoch 100})
                        crl2 (sign-crl-0x04 ms04 [s2 s3]
                                            {:crl-seq 2
                                             :author-pubkey (:principal-id ms04)
                                             :revoked #{}
                                             :min-config-seq floor2
                                             :effective-epoch 101})
                        st1 (first (deploy/reduce-light-update-tick st0 {:type :apply-crl :crl crl1 :epoch 100}))
                        st2 (first (deploy/reduce-light-update-tick st1 {:type :apply-crl :crl crl2 :epoch 101}))
                        expected-floor (max floor1 floor2)
                        ptr-s1s2 (sign-ptr-0x04 ms04 [s1 s2] (make-base-ptr (:principal-id ms04) ptr-seq))
                        ptr-s2s3 (sign-ptr-0x04 ms04 [s2 s3] (make-base-ptr (:principal-id ms04) ptr-seq))
                        v1 (deploy/verify-config-pointer st2 ptr-s1s2 {:check-seq? false})
                        v2 (deploy/verify-config-pointer st2 ptr-s2s3 {:check-seq? false})]
                    (and (= expected-floor (:min-config-seq-floor st2))
                         (or (not revoke-s1?)
                             (and (contains? (:revoked-deploy-authorities st2) (:principal-id s1))
                                  (not (:ok? v1))))
                         (if (< ptr-seq expected-floor)
                           (= :below-config-seq-floor (:error v2))
                           (true? (:ok? v2))))))))

(defn- hexify-edn-bytes
  [x]
  (cond
    (fressian/bytes? x) (fressian/bytes->hex x)
    (map? x) (into {} (map (fn [[k v]] [k (hexify-edn-bytes v)]) x))
    (vector? x) (mapv hexify-edn-bytes x)
    (set? x) (into #{} (map hexify-edn-bytes) x)
    :else x))

(deftest test-edn-hex-roundtrip-pointers-and-crl
  (testing "EDN pr-str -> edn/read-string round-trip with hex-encoded :signer-pk and :sig verifies on canary, active, and CRL"
    (let [s1 (make-mldsa65-signer "edn-s1")
          s2 (make-mldsa65-signer "edn-s2")
          s3 (make-mldsa65-signer "edn-s3")
          ms04 (make-0x04-multisig 2 [s1 s2 s3])
          ed1 (make-ed25519-signer "edn-ed1")
          pid-ed (:principal-id (principal/derive-principal-id :ed25519 (:pub ed1)))
          pid-hyb (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65
                                                                {:ed25519-pk (:pub ed1)
                                                                 :mldsa65-pk (:pk s1)}))
          trusted #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) pid-ed pid-hyb}
          canary-grace-state {:trusted-deploy-authorities trusted
                              :pointer-url "https://bitecho.org/config/devnet/canary.edn"
                              :require-pqc-identity? false
                              :active-config-seq 0}
          canary-pqc-state (assoc canary-grace-state :require-pqc-identity? true)
          active-pqc-state (assoc canary-pqc-state :pointer-url "https://bitecho.org/config/devnet/active.edn")
          ;; 0x01 Ed25519 principal-proof (canary grace)
          base-ed (make-base-ptr pid-ed 10)
          p-ed (:proof (principal/sign-principal-proof {:signer-alg :ed25519
                                                        :signer-pk (:pub ed1)
                                                        :signer-sk (:priv ed1)
                                                        :context :pointer}
                                                       (pointer-signing-bytes base-ed)))
          ptr-ed-rt (edn/read-string (pr-str (hexify-edn-bytes (assoc base-ed :principal-proof p-ed))))
          ;; 0x02 Hybrid principal-proof (canary PQC)
          base-hyb (make-base-ptr pid-hyb 11)
          p-hyb (:proof (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65
                                                         :signer-pk {:ed25519-pk (:pub ed1) :mldsa65-pk (:pk s1)}
                                                         :signer-sk {:ed25519-sk (:priv ed1) :mldsa65-sk (:sk s1)}
                                                         :context :pointer}
                                                        (pointer-signing-bytes base-hyb)))
          ptr-hyb-rt (edn/read-string (pr-str (hexify-edn-bytes (assoc base-hyb :principal-proof p-hyb))))
          ;; 0x03 ML-DSA-65 principal-proof (canary PQC)
          ptr-03-rt (edn/read-string (pr-str (hexify-edn-bytes (sign-ptr-0x03 s1 (make-base-ptr (:principal-id s1) 12)))))
          ;; 0x04 2-of-3 multisig principal-proof (canary & active PQC)
          ptr-04-rt (edn/read-string (pr-str (hexify-edn-bytes (sign-ptr-0x04 ms04 [s1 s2] (make-base-ptr (:principal-id ms04) 13)))))
          ;; 0x04 2-of-3 multisig CRL
          crl-04-rt (edn/read-string (pr-str (hexify-edn-bytes
                                              (sign-crl-0x04 ms04 [s2 s3]
                                                             {:crl-seq 1
                                                              :author-pubkey (:principal-id ms04)
                                                              :revoked #{(:principal-id s1)}
                                                              :min-config-seq 15
                                                              :effective-epoch 250000}))))
          ;; Malformed hex sig in EDN pointer & CRL must fail closed
          bad-ptr-rt (assoc-in ptr-04-rt [:principal-proof :member-proofs 0 :sig] "not-hex-xyz!")
          bad-crl-rt (assoc-in crl-04-rt [:principal-proof :member-proofs 0 :sig] "abc")]
      (is (true? (:ok? (deploy/verify-config-pointer canary-grace-state ptr-ed-rt))))
      (is (true? (:ok? (deploy/verify-config-pointer canary-pqc-state ptr-hyb-rt))))
      (is (true? (:ok? (deploy/verify-config-pointer canary-pqc-state ptr-03-rt))))
      (is (true? (:ok? (deploy/verify-config-pointer canary-pqc-state ptr-04-rt))))
      (is (true? (:ok? (deploy/verify-config-pointer active-pqc-state ptr-04-rt))))
      (let [crl-res (deploy/apply-deploy-authority-crl active-pqc-state crl-04-rt {:current-epoch 250000})]
        (is (true? (:ok? crl-res)))
        (is (= 1 (get-in crl-res [:state :crl-seq])))
        (is (= 15 (get-in crl-res [:state :min-config-seq-floor]))))
      (is (false? (:ok? (deploy/verify-config-pointer active-pqc-state bad-ptr-rt))))
      (is (false? (:ok? (deploy/apply-deploy-authority-crl active-pqc-state bad-crl-rt {:current-epoch 250000})))))))
