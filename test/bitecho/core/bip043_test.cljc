(ns bitecho.core.bip043-test
  "BIP-043 Wave 1 Strict TDD Tests (Rules 1, 2, 5):
   - Normative `repo-manifest` EDN validation (`validate-repo-manifest`) across
     `:git-bundle-v2` and synthetic `:bitecho-git-v1` (Compulsory Control).
   - Ed25519 quorum manifest signing/verification (`verify-repo-manifest-quorum`).
   - Full `:base-bundle-cid` topological chain walk (`root -> ... -> tip`),
     intermediate CID tamper rejection, cycle detection, and explicit
     `:unsupported-storage-format-backend` dispatch on `:bitecho-git-v1`.
   - Deterministic `GLEP 74` working-tree manifest roundtrip & cross-format equivalence.
   - `Option A` monorepo layout + monotonic `.lkg` rollback planner."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.bip043 :as bip043]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]))

(defn- make-signer
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)]
    {:pubkey (basalt/bytes->hex (:public-key kp))
     :privkey (:private-key kp)}))

(defn- make-blob-entry
  [content-str]
  (let [bs (fressian/utf8->bytes content-str)
        cid (data/compute-cid bs)]
    {:cid cid :bytes bs}))

(defn- base-git-v2-manifest
  [{:keys [repo ref commit-sha bundle-cid base-bundle-cid tarball-cid manifest-cid signers]}]
  (let [unsigned (cond-> {:manifest/version 1
                          :storage-format :git-bundle-v2
                          :repo (or repo "bitecho")
                          :ref (or ref "refs/heads/main")
                          :tag "verified"
                          :commit-sha (or commit-sha "03b5bbf7020890c0e82306cb3f02e91d616076cf")
                          :bundle-cid bundle-cid
                          :tarball-cid tarball-cid
                          :manifest-cid manifest-cid}
                   base-bundle-cid (assoc :base-bundle-cid base-bundle-cid))]
    (reduce (fn [m s] (bip043/sign-repo-manifest m (:privkey s) (:pubkey s)))
            unsigned
            signers)))

(deftest test-validate-repo-manifest-schema-and-reserved-keys
  (let [s1 (make-signer "bip043-s1")
        s2 (make-signer "bip043-s2")
        b1 (make-blob-entry "bundle-bytes-v1")
        t1 (make-blob-entry "tarball-bytes-v1")
        g1 (bip043/build-glep74-manifest {"src/a.clj" (fressian/utf8->bytes "(ns a)")
                                          "deps.edn" (fressian/utf8->bytes "{}")})
        m-cid (:manifest-cid g1)
        valid-v2 (-> (base-git-v2-manifest {:bundle-cid (:cid b1)
                                            :tarball-cid (:cid t1)
                                            :manifest-cid m-cid
                                            :signers [s1 s2]})
                     (assoc :deps-manifest-cid (data/compute-cid (fressian/utf8->bytes "deps"))
                            :future/custom-ext {:experimental true}))
        fake-root-tree (data/compute-cid (fressian/utf8->bytes "root-tree-v1"))
        valid-bitecho-git (-> {:manifest/version 1
                               :storage-format :bitecho-git-v1
                               :repo "bitecho"
                               :ref "refs/heads/main"
                               :commit-sha "03b5bbf7020890c0e82306cb3f02e91d616076cf"
                               :root-tree-cid fake-root-tree
                               :manifest-cid m-cid
                               :deps-manifest-cid (data/compute-cid (fressian/utf8->bytes "deps"))}
                              (bip043/sign-repo-manifest (:privkey s1) (:pubkey s1))
                              (bip043/sign-repo-manifest (:privkey s2) (:pubkey s2)))]

    (testing "Valid :git-bundle-v2 and :bitecho-git-v1 manifests pass and preserve reserved keys"
      (let [r-v2 (bip043/validate-repo-manifest valid-v2)
            r-bg (bip043/validate-repo-manifest valid-bitecho-git)]
        (is (true? (:ok? r-v2)))
        (is (= {:experimental true} (get-in r-v2 [:manifest :future/custom-ext])))
        (is (some? (get-in r-v2 [:manifest :deps-manifest-cid])))
        (is (true? (:ok? r-bg)))
        (is (= :bitecho-git-v1 (get-in r-bg [:manifest :storage-format])))))

    (testing "Fail-closed rejection of unknown formats, missing fields, bad CIDs, and invalid sigs"
      (let [r-fmt (bip043/validate-repo-manifest (assoc valid-v2 :storage-format :svn-legacy))
            r-no-ver (bip043/validate-repo-manifest (dissoc valid-v2 :manifest/version))
            r-no-bundle (bip043/validate-repo-manifest (dissoc valid-v2 :bundle-cid))
            r-no-tree (bip043/validate-repo-manifest (dissoc valid-bitecho-git :root-tree-cid))
            r-bad-cid (bip043/validate-repo-manifest (assoc valid-v2 :manifest-cid "deadbeef"))
            r-bad-sha (bip043/validate-repo-manifest (assoc valid-v2 :commit-sha "not-a-sha"))
            r-empty-sig (bip043/validate-repo-manifest (assoc valid-v2 :sigs []))
            r-nil-mcid (bip043/validate-repo-manifest (assoc valid-v2 :manifest-cid nil))
            r-nil-bundle (bip043/validate-repo-manifest (assoc valid-v2 :bundle-cid nil))
            r-nil-tree (bip043/validate-repo-manifest (assoc valid-bitecho-git :root-tree-cid nil))
            r-nil-opt (bip043/validate-repo-manifest (assoc valid-v2
                                                            :base-bundle-cid nil
                                                            :base-manifest-cid nil
                                                            :tarball-cid nil
                                                            :deps-manifest-cid nil))]
        (is (false? (:ok? r-fmt)))
        (is (= :unsupported-storage-format (:error r-fmt)))
        (is (= :fx/diagnose (get-in r-fmt [:diagnose :fx/type])))
        (is (false? (:ok? r-no-ver)))
        (is (= :missing-required-field (:error r-no-ver)))
        (is (false? (:ok? r-no-bundle)))
        (is (= :missing-bundle-cid (:error r-no-bundle)))
        (is (false? (:ok? r-no-tree)))
        (is (= :missing-root-tree-cid (:error r-no-tree)))
        (is (false? (:ok? r-bad-cid)))
        (is (= :invalid-cid (:error r-bad-cid)))
        (is (false? (:ok? r-bad-sha)))
        (is (= :invalid-commit-sha (:error r-bad-sha)))
        (is (false? (:ok? r-empty-sig)))
        (is (= :invalid-signatures (:error r-empty-sig)))
        (is (false? (:ok? r-nil-mcid)))
        (is (false? (:ok? r-nil-bundle)))
        (is (false? (:ok? r-nil-tree)))
        (is (true? (:ok? r-nil-opt)))))))

(deftest test-repo-manifest-quorum-and-tamper-rejection
  (let [s1 (make-signer "bip043-q1")
        s2 (make-signer "bip043-q2")
        s3 (make-signer "bip043-q3")
        rogue (make-signer "bip043-rogue")
        trusted #{(:pubkey s1) (:pubkey s2) (:pubkey s3)}
        b1 (make-blob-entry "b1")
        t1 (make-blob-entry "t1")
        g1 (bip043/build-glep74-manifest {"a.txt" (fressian/utf8->bytes "hello")})
        signed-2 (base-git-v2-manifest {:bundle-cid (:cid b1)
                                        :tarball-cid (:cid t1)
                                        :manifest-cid (:manifest-cid g1)
                                        :signers [s1 s2]})
        signed-dup (-> (base-git-v2-manifest {:bundle-cid (:cid b1)
                                              :tarball-cid (:cid t1)
                                              :manifest-cid (:manifest-cid g1)
                                              :signers [s1]})
                       (update :sigs (fn [ss] [(first ss) (first ss)])))
        signed-rogue (base-git-v2-manifest {:bundle-cid (:cid b1)
                                            :tarball-cid (:cid t1)
                                            :manifest-cid (:manifest-cid g1)
                                            :signers [s1 rogue]})]
    (testing "2-of-3 quorum verification succeeds on distinct trusted signers and rejects tamper/duplicates/rogues"
      (is (true? (:ok? (bip043/verify-repo-manifest-quorum signed-2 trusted 2))))
      (let [tampered (assoc signed-2 :commit-sha "ffffffffffffffffffffffffffffffffffffffff")
            r-tamper (bip043/verify-repo-manifest-quorum tampered trusted 2)
            r-dup (bip043/verify-repo-manifest-quorum signed-dup trusted 2)
            r-rogue (bip043/verify-repo-manifest-quorum signed-rogue trusted 2)]
        (is (false? (:ok? r-tamper)))
        (is (= :quorum-not-met (:error r-tamper)))
        (is (false? (:ok? r-dup)))
        (is (= :quorum-not-met (:error r-dup)))
        (is (false? (:ok? r-rogue)))
        (is (= :quorum-not-met (:error r-rogue)))))))

(deftest test-full-chain-repo-fetch-and-bitecho-git-v1-dispatch
  (let [s1 (make-signer "bip043-c1")
        s2 (make-signer "bip043-c2")
        trusted #{(:pubkey s1) (:pubkey s2)}
        root-bundle (make-blob-entry "root-pack-bytes")
        mid-bundle (make-blob-entry "mid-pack-bytes")
        tip-bundle (make-blob-entry "tip-pack-bytes")
        t-root (make-blob-entry "tar-root")
        t-mid (make-blob-entry "tar-mid")
        t-tip (make-blob-entry "tar-tip")
        g1 (bip043/build-glep74-manifest {"README.md" (fressian/utf8->bytes "hi")})
        m-root (base-git-v2-manifest {:commit-sha "1111111111111111111111111111111111111111"
                                      :bundle-cid (:cid root-bundle)
                                      :tarball-cid (:cid t-root)
                                      :manifest-cid (:manifest-cid g1)
                                      :signers [s1 s2]})
        m-mid (base-git-v2-manifest {:commit-sha "2222222222222222222222222222222222222222"
                                     :bundle-cid (:cid mid-bundle)
                                     :base-bundle-cid (:cid root-bundle)
                                     :tarball-cid (:cid t-mid)
                                     :manifest-cid (:manifest-cid g1)
                                     :signers [s1 s2]})
        m-tip (base-git-v2-manifest {:commit-sha "3333333333333333333333333333333333333333"
                                     :bundle-cid (:cid tip-bundle)
                                     :base-bundle-cid (:cid mid-bundle)
                                     :tarball-cid (:cid t-tip)
                                     :manifest-cid (:manifest-cid g1)
                                     :signers [s1 s2]})
        manifests-by-bundle-cid {(:cid root-bundle) m-root
                                 (:cid mid-bundle) m-mid
                                 (:cid tip-bundle) m-tip}
        blobs-by-cid {(:cid root-bundle) (:bytes root-bundle)
                      (:cid mid-bundle) (:bytes mid-bundle)
                      (:cid tip-bundle) (:bytes tip-bundle)
                      (:manifest-cid g1) (:bytes g1)}]

    (testing "3-hop :base-bundle-cid chain resolves in topological root -> mid -> tip order with full CID check"
      (let [res (bip043/resolve-repo-fetch-plan
                 m-tip
                 {:trusted-owners trusted
                  :quorum-threshold 2
                  :manifest-by-bundle-cid manifests-by-bundle-cid
                  :blob-bytes-by-cid blobs-by-cid})]
        (is (true? (:ok? res)))
        (is (= :root-to-tip (:apply-order res)))
        (is (= [(:cid root-bundle) (:cid mid-bundle) (:cid tip-bundle)]
               (mapv :bundle-cid (:bundle-chain res))))
        (is (= (:manifest-cid g1) (:manifest-cid res)))))

    (testing "Tampered intermediate root bundle fails closed with :cid-mismatch"
      (let [corrupt-blobs (assoc blobs-by-cid (:cid root-bundle) (fressian/utf8->bytes "corrupt"))
            res (bip043/resolve-repo-fetch-plan
                 m-tip
                 {:trusted-owners trusted
                  :quorum-threshold 2
                  :manifest-by-bundle-cid manifests-by-bundle-cid
                  :blob-bytes-by-cid corrupt-blobs})]
        (is (false? (:ok? res)))
        (is (= :cid-mismatch (:error res)))
        (is (= (:cid root-bundle) (:cid res)))))

    (testing "Missing ancestor bundle or cycle in :base-bundle-cid fails closed"
      (let [missing-res (bip043/resolve-repo-fetch-plan
                         m-tip
                         {:trusted-owners trusted
                          :quorum-threshold 2
                          :manifest-by-bundle-cid (dissoc manifests-by-bundle-cid (:cid root-bundle))
                          :blob-bytes-by-cid blobs-by-cid})
            cyc-root (-> (base-git-v2-manifest {:commit-sha "1111111111111111111111111111111111111111"
                                                :bundle-cid (:cid root-bundle)
                                                :base-bundle-cid (:cid tip-bundle)
                                                :tarball-cid (:cid t-root)
                                                :manifest-cid (:manifest-cid g1)
                                                :signers [s1 s2]}))
            cyc-res (bip043/resolve-repo-fetch-plan
                     m-tip
                     {:trusted-owners trusted
                      :quorum-threshold 2
                      :manifest-by-bundle-cid (assoc manifests-by-bundle-cid (:cid root-bundle) cyc-root)
                      :blob-bytes-by-cid blobs-by-cid})]
        (is (false? (:ok? missing-res)))
        (is (= :missing-base-bundle (:error missing-res)))
        (is (false? (:ok? cyc-res)))
        (is (= :bundle-chain-cycle (:error cyc-res)))))

    (testing "Compulsory Control (§3.2): synthetic :bitecho-git-v1 routes cleanly and returns :unsupported-storage-format-backend at extraction"
      (let [fake-tree-cid (data/compute-cid (fressian/utf8->bytes "cas-tree-root"))
            bg-manifest (-> {:manifest/version 1
                             :storage-format :bitecho-git-v1
                             :repo "bitecho"
                             :ref "refs/heads/main"
                             :commit-sha "4444444444444444444444444444444444444444"
                             :root-tree-cid fake-tree-cid
                             :manifest-cid (:manifest-cid g1)
                             :deps-manifest-cid (data/compute-cid (fressian/utf8->bytes "deps"))}
                            (bip043/sign-repo-manifest (:privkey s1) (:pubkey s1))
                            (bip043/sign-repo-manifest (:privkey s2) (:pubkey s2)))
            res (bip043/resolve-repo-fetch-plan
                 bg-manifest
                 {:trusted-owners trusted
                  :quorum-threshold 2
                  :manifest-by-bundle-cid {}
                  :blob-bytes-by-cid blobs-by-cid})]
        (is (false? (:ok? res)))
        (is (= :unsupported-storage-format-backend (:error res)))
        (is (= :bitecho-git-v1 (:storage-format res)))
        (is (true? (:verified-quorum? res)))
        (is (= :fx/diagnose (get-in res [:diagnose :fx/type])))))))

(deftest test-glep74-manifest-and-option-a-layout
  (let [files-a {"deps.edn" (fressian/utf8->bytes "{:paths [\"src\"]}")
                 "src/core.cljc" (fressian/utf8->bytes "(ns core)")
                 "README.md" (fressian/utf8->bytes "hello")}
        glep (bip043/build-glep74-manifest files-a)
        text (:text glep)
        parsed (bip043/parse-glep74-manifest text)]
    (testing "GLEP 74 deterministic build/parse/verify + tree equivalence bridge (§7.3)"
      (is (true? (:ok? parsed)))
      (is (= ["README.md" "deps.edn" "src/core.cljc"] (mapv :path (:entries parsed))))
      (is (str/starts-with? (first (str/split-lines text)) "DATA README.md "))
      (is (true? (:ok? (bip043/verify-glep74-manifest parsed files-a))))
      (is (true? (:ok? (bip043/tree-equivalent? files-a files-a))))
      (let [tampered (assoc files-a "src/core.cljc" (fressian/utf8->bytes "(ns hacked)"))
            v-fail (bip043/verify-glep74-manifest parsed tampered)]
        (is (false? (:ok? v-fail)))
        (is (= :manifest-tree-mismatch (:error v-fail)))))

    (testing "Option A monorepo layout & monotonic .lkg rollback planner (§3.1)"
      (let [layout-ok (bip043/validate-option-a-layout
                       {:monorepo-projects #{"projects/bitecho" "projects/mealy" "projects/hive"}
                        :library-repos #{"clj-fressian" "clj-datachannel" "clj-datalog" "clj-einsum"}})
            layout-bad (bip043/validate-option-a-layout
                        {:monorepo-projects #{"projects/bitecho"}
                         :library-repos #{"clj-fressian"}})
            lkg-cid (data/compute-cid (fressian/utf8->bytes "lkg-manifest"))
            rb (bip043/plan-option-a-rollback "bitecho" 42 lkg-cid)]
        (is (true? (:ok? layout-ok)))
        (is (false? (:ok? layout-bad)))
        (is (= :invalid-option-a-layout (:error layout-bad)))
        (is (true? (:ok? rb)))
        (is (= 43 (:next-seq rb)))
        (is (= "repo/bitecho/verified" (:pointer-path rb)))
        (is (= lkg-cid (:target-cid rb)))))))

(defspec ^{:doc "Property: GLEP 74 manifest serialization and CID are invariant to file entry insertion order."}
  prop-glep74-order-invariant-manifest 30
  (prop/for-all [entries (gen/not-empty (gen/map (gen/fmap #(str "dir/" % ".txt") (gen/not-empty gen/string-alphanumeric))
                                                 (gen/fmap fressian/utf8->bytes gen/string-ascii)
                                                 {:min-elements 1 :max-elements 8}))]
                (let [rev-entries (into {} (reverse (seq entries)))
                      m1 (bip043/build-glep74-manifest entries)
                      m2 (bip043/build-glep74-manifest rev-entries)]
                  (and (= (:text m1) (:text m2))
                       (= (:manifest-cid m1) (:manifest-cid m2))
                       (true? (:ok? (bip043/verify-glep74-manifest (bip043/parse-glep74-manifest (:text m1)) entries)))))))
