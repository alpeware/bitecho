(ns bitecho.shell.repo-fetch-test
  "BIP-043 Wave 1 Shell Integration Test (Rules 1, 2, 5):
   End-to-end real `git` repo -> incremental `git bundle` + `.tar.gz` + `GLEP 74` manifest
   -> signed 2-of-3 `repo-manifest.edn` -> `shell.repo-fetch/fetch-repo!` full-chain
   verification -> bare mirror unbundle + tarball unpack + cross-format GLEP 74 parity."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.repo-fetch :as repo-fetch]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]])
  (:import [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]))

(defn- make-tmp-dir!
  [prefix]
  (.toFile (Files/createTempDirectory prefix (into-array FileAttribute []))))

(defn- delete-tree!
  [^java.io.File f]
  (when (.exists f)
    (doseq [x (reverse (file-seq f))]
      (.delete ^java.io.File x))))

(defn- run-git!
  [dir & args]
  (let [res (apply sh/sh "git" "-C" (str dir)
                   "-c" "user.name=BIP043 Test"
                   "-c" "user.email=bip043@bitecho.org"
                   args)]
    (when-not (zero? (:exit res))
      (throw (ex-info (str "git failed: " (str/join " " args)) res)))
    (str/trim (:out res))))

(defn- gen-signer
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)]
    {:pubkey (basalt/bytes->hex (:public-key kp))
     :privkey (:private-key kp)}))

(deftest test-end-to-end-incremental-bundle-tarball-glep74-repo-fetch
  (testing "End-to-end repo-publish -> incremental git-bundle + tar.gz + GLEP 74 -> repo-fetch full-chain mirror"
    (let [tmp (make-tmp-dir! "bip043-e2e-")]
      (try
        (let [src-dir (io/file tmp "src-repo")
              cas-dir (io/file tmp "cas")
              cache-dir (io/file tmp "cache-git")
              unpack-dir (io/file tmp "unpacked")
              checkout-dir (io/file tmp "checkout")
              s1 (gen-signer "e2e-s1")
              s2 (gen-signer "e2e-s2")
              trusted #{(:pubkey s1) (:pubkey s2)}]
          (.mkdirs src-dir)
          (.mkdirs cas-dir)
          (run-git! src-dir "init" "-b" "main")
          (spit (io/file src-dir "README.md") "BIP-043 root commit\n")
          (spit (io/file src-dir "deps.edn") "{:paths [\"src\"]}\n")
          (run-git! src-dir "add" ".")
          (run-git! src-dir "commit" "-m" "root commit")
          (run-git! src-dir "tag" "-f" "base-root" "HEAD")
          (let [c1-sha (run-git! src-dir "rev-parse" "HEAD")
                root-art (repo-fetch/create-snapshot-artifacts!
                          {:repo-dir (str src-dir)
                           :repo-name "sample-repo"
                           :ref "refs/heads/main"
                           :cas-dir (str cas-dir)
                           :signers [s1 s2]})]
            (is (true? (:ok? root-art)))

            ;; Commit 2 on top of base-root -> incremental bundle referencing root :bundle-cid
            (.mkdirs (io/file src-dir "src"))
            (spit (io/file src-dir "src/hello.cljc") "(ns hello)\n")
            (run-git! src-dir "add" ".")
            (run-git! src-dir "commit" "-m" "second commit")
            (let [c2-sha (run-git! src-dir "rev-parse" "HEAD")
                  tip-art (repo-fetch/create-snapshot-artifacts!
                           {:repo-dir (str src-dir)
                            :repo-name "sample-repo"
                            :ref "refs/heads/main"
                            :base-rev "base-root"
                            :base-manifest-cid (:manifest-blob-cid root-art)
                            :base-bundle-cid (get-in root-art [:manifest :bundle-cid])
                            :cas-dir (str cas-dir)
                            :signers [s1 s2]})
                  _ (is (true? (:ok? tip-art)))
                  _ (is (not= c1-sha c2-sha))

                  ;; Now fetch from tip manifest ONLY via CAS dir (walking root -> tip bundle chain)
                  fetched (repo-fetch/fetch-repo!
                           {:manifest-cid (:manifest-blob-cid tip-art)
                            :cas-dir (str cas-dir)
                            :cache-dir (str cache-dir)
                            :unpack-dir (str unpack-dir)
                            :trusted-owners trusted
                            :quorum-threshold 2})]
              (is (true? (:ok? fetched)))
              (is (= c2-sha (:head-sha fetched)))
              (is (= 2 (:chain-length fetched)))
              (is (true? (:glep74-verified? fetched)))

              ;; Clone from hydrated bare mirror and confirm identical commit & tree to tarball
              (let [clone-res (sh/sh "git" "clone" "--quiet" (:mirror-dir fetched) (str checkout-dir))]
                (is (zero? (:exit clone-res)))
                (is (= c2-sha (run-git! checkout-dir "rev-parse" "HEAD")))
                (is (= (slurp (io/file checkout-dir "src/hello.cljc"))
                       (slurp (io/file unpack-dir "src/hello.cljc"))))))))
        (finally
          (delete-tree! tmp))))))

(deftest test-cli-multi-signer-publish-and-quorum-fetch-roundtrip
  (testing "M1: CLI repo-publish supports repeated signer pairs + --signers-edn for quorum-2 repo-fetch"
    (let [tmp (make-tmp-dir! "bip043-cli-m1-")]
      (try
        (let [src-dir (io/file tmp "src-repo")
              cas-dir (io/file tmp "cas")
              cache-dir (io/file tmp "cache-git")
              unpack-dir (io/file tmp "unpacked")
              signers-file (io/file tmp "signers.edn")
              s1 (gen-signer "cli-m1-s1")
              s2 (gen-signer "cli-m1-s2")
              s3 (gen-signer "cli-m1-s3")
              trusted (str/join "," [(:pubkey s1) (:pubkey s2) (:pubkey s3)])]
          (.mkdirs src-dir)
          (.mkdirs cas-dir)
          (run-git! src-dir "init" "-b" "main")
          (spit (io/file src-dir "README.md") "BIP-043 M1 multi-signer CLI test\n")
          (run-git! src-dir "add" ".")
          (run-git! src-dir "commit" "-m" "init")

          ;; 1. Repeated --owner-pubkey / --privkey-hex pairs publish 2 signatures -> --quorum 2 fetch passes
          (let [pub-res (repo-fetch/run-cli
                         ["snapshot"
                          "--repo-dir" (str src-dir)
                          "--repo-name" "cli-repo"
                          "--ref" "refs/heads/main"
                          "--cas-dir" (str cas-dir)
                          "--owner-pubkey" (:pubkey s1)
                          "--privkey-hex" (basalt/bytes->hex (:privkey s1))
                          "--owner-pubkey" (:pubkey s2)
                          "--privkey-hex" (basalt/bytes->hex (:privkey s2))])]
            (is (true? (:ok? pub-res)))
            (is (= 2 (count (get-in pub-res [:manifest :sigs]))))
            (let [fetch-res (repo-fetch/run-cli
                             ["fetch"
                              "--manifest-cid" (:manifest-blob-cid pub-res)
                              "--cas-dir" (str cas-dir)
                              "--cache-dir" (str cache-dir)
                              "--unpack-dir" (str unpack-dir)
                              "--trusted-owners" trusted
                              "--quorum" "2"])]
              (is (true? (:ok? fetch-res)))
              (is (true? (:glep74-verified? fetch-res)))))

          ;; 2. --signers-edn file publish -> --quorum 2 fetch passes
          (spit signers-file (pr-str [{:pubkey (:pubkey s1) :privkey-hex (basalt/bytes->hex (:privkey s1))}
                                      {:pubkey (:pubkey s3) :privkey-hex (basalt/bytes->hex (:privkey s3))}]))
          (let [edn-pub (repo-fetch/run-cli
                         ["snapshot"
                          "--repo-dir" (str src-dir)
                          "--repo-name" "cli-repo"
                          "--ref" "refs/heads/main"
                          "--cas-dir" (str cas-dir)
                          "--signers-edn" (str signers-file)])]
            (is (true? (:ok? edn-pub)))
            (is (= 2 (count (get-in edn-pub [:manifest :sigs]))))
            (let [fetch-res (repo-fetch/run-cli
                             ["fetch"
                              "--manifest-cid" (:manifest-blob-cid edn-pub)
                              "--cas-dir" (str cas-dir)
                              "--cache-dir" (str (io/file tmp "cache-edn"))
                              "--unpack-dir" (str (io/file tmp "unpack-edn"))
                              "--trusted-owners" trusted
                              "--quorum" "2"])]
              (is (true? (:ok? fetch-res)))
              (is (true? (:glep74-verified? fetch-res)))))

          ;; 3. Mismatched signer pairs fail closed
          (let [bad-res (repo-fetch/run-cli
                         ["snapshot"
                          "--repo-dir" (str src-dir)
                          "--cas-dir" (str cas-dir)
                          "--owner-pubkey" (:pubkey s1)
                          "--privkey-hex" (basalt/bytes->hex (:privkey s1))
                          "--owner-pubkey" (:pubkey s2)])]
            (is (false? (:ok? bad-res)))
            (is (= :mismatched-signer-flags (:error bad-res)))))
        (finally
          (delete-tree! tmp))))))
