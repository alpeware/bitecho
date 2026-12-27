(ns bitecho.bip050-wave2a-trust-root-and-updater-test
  "Strict-TDD (Rule 1) generative & integration suite for BIP-050 Wave 2 PR 2a:
   - `Axiom seq 2673 L2`: Single-source `max-entitlement-epoch-span` alias in `telemetry_archive.cljc`.
   - `W2.1` Boot `:trusted-root-anchors` carrier (`bundled-trusted-root-manifest`), `verify-boot-trusted-root`,
     counted `:trusted-root-manifest-unavailable`, and safe `.lkg` retention semantics across JVM, Node, & Browser.
   - `P-UPD-1` pre-swap `verify-pupd1-trust-root-update` enforcement (`plan-pupd1-pre-swap-trust-root-check`,
     HEX wire marker codec, JVM `JarFile` inspection, Node/Browser pre-swap checks preserving active & `.lkg`).
   - Browser manifest digest & `:release-generation` binding to verified `app_release` CID (`verify-app-release-bound-trust-root`,
     `app-release/validate-release-bundle`, and `start-browser-auto-updater!` pre-reload gate)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.state.root :as sroot]
            [bitecho.storage.app-release :as ar]
            [bitecho.storage.chunk-constants :as cc]
            #?(:clj [bitecho.shell.light-node :as jvm-light])
            #?(:clj [bitecho.shell.updater :as jvm-updater])
            #?(:clj [clojure.edn :as edn])
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.io FileOutputStream]
                   [java.nio.charset StandardCharsets]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute]
                   [java.util.jar JarEntry JarOutputStream])))

(def ^:private spki-prefix "302a300506032b6570032100")

(defn- sample-spki
  [seed-char]
  (str spki-prefix (apply str (repeat 64 seed-char))))

(defn- valid-manifest
  [rel-gen]
  (let [base {:schema-version "bitecho.trusted-root-anchors/v1"
              :release-generation rel-gen
              :network-uri "devnet.bitecho.org"
              :genesis-validator-committee
              {:committee-id "C_0-devnet"
               :threshold 2
               :members [(sample-spki "1") (sample-spki "2") (sample-spki "3")]}
              :trusted-witness-committee
              {:threshold 2
               :operator-independence-certified? true
               :commercial-operators-excluded #{:indexer :relay :carrier}
               :members [{:witness/operator-id "op-independent-university-node-a"
                          :operator-kind :non-commercial-independent
                          :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                          :commercial-affiliation :none
                          :pubkey (sample-spki "a")}
                         {:witness/operator-id "op-independent-nonprofit-guild-b"
                          :operator-kind :non-commercial-independent
                          :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                          :commercial-affiliation :none
                          :pubkey (sample-spki "b")}
                         {:witness/operator-id "op-independent-civic-archive-c"
                          :operator-kind :non-commercial-independent
                          :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                          :commercial-affiliation :none
                          :pubkey (sample-spki "c")}]}
              :witness-sunset
              {:policy :whichever-first
               :max-days 90
               :max-epochs 100000
               :blocks-wave1b-without-permissionless-election? true}
              :trusted-dac-anchors []}
        digest (sroot/trusted-root-manifest-digest base)]
    (assoc base :manifest/sha256 digest)))

;; =============================================================================
;; 1. Axiom seq 2673 L2: Single-Source Entitlement Span Constant
;; =============================================================================

(deftest axiom-l2-single-source-max-entitlement-epoch-span-test
  (testing "telemetry_archive/max-entitlement-epoch-span aliases sb/max-entitlement-epoch-span (512)"
    (is (= 512 sb/max-entitlement-epoch-span))
    (is (= sb/max-entitlement-epoch-span tarchive/max-entitlement-epoch-span)))
  #?(:clj
     (testing "telemetry_archive.cljc defines max-entitlement-epoch-span via sb alias with zero duplicate 512 literal"
       (let [src (slurp "src/bitecho/observability/telemetry_archive.cljc")]
         (is (str/includes? src "sb/max-entitlement-epoch-span"))
         (is (nil? (re-find #"(?s)\(def\s+(?:\^:const\s+)?max-entitlement-epoch-span\b[^)]*\b512\b" src))
             "telemetry_archive.cljc must not duplicate the literal 512 for max-entitlement-epoch-span")))))

;; =============================================================================
;; 2. Pure Release Carrier, Boot Verification, & Pre-Swap P-UPD-1 Plan (`W2.1`)
;; =============================================================================

(deftest w2-1-bundled-carrier-boot-and-lkg-recovery-test
  (testing "bundled-trusted-root-manifest is non-nil, self-consistent, and passes verify-boot-trusted-root"
    (is (map? sroot/bundled-trusted-root-manifest))
    (is (string? sroot/bundled-trusted-root-digest))
    (let [ok-boot (sroot/verify-boot-trusted-root {:source :bundled :has-lkg? true})]
      (is (true? (:ok? ok-boot)))
      (is (= sroot/bundled-trusted-root-digest (:digest ok-boot)))
      (is (= (:release-generation sroot/bundled-trusted-root-manifest) (:release-generation ok-boot)))
      (is (empty? (:effects ok-boot)))))
  #?(:clj
     (testing "compile-time bundled-trusted-root-manifest matches resources/trusted-root-anchors.edn exactly"
       (let [disk-m (edn/read-string (slurp "resources/trusted-root-anchors.edn"))]
         (is (= disk-m sroot/bundled-trusted-root-manifest))
         (is (= (:manifest/sha256 disk-m) sroot/bundled-trusted-root-digest)))))
  (testing "Generative: tampered/missing/mismatched boot manifest fails closed with :trusted-root-manifest-unavailable + safe .lkg posture"
    (let [tc-res
          (tc/quick-check
           60
           (prop/for-all
            [rel-gen (gen/choose 1 20)
             tamper-kind (gen/elements [:nil :tamper-gen :wrong-expected :commercial-collision])
             has-lkg? gen/boolean]
            (let [m (valid-manifest rel-gen)
                  bad-m (case tamper-kind
                          :nil nil
                          :tamper-gen (assoc m :release-generation (+ rel-gen 10))
                          :wrong-expected m
                          :commercial-collision
                          (let [coll (assoc-in m [:trusted-witness-committee :members 0 :witness/operator-id]
                                               "corp-relay-op")]
                            (assoc coll :manifest/sha256 (sroot/trusted-root-manifest-digest coll))))
                  res (sroot/verify-boot-trusted-root
                       bad-m
                       {:source :disk
                        :expected-digest (case tamper-kind
                                           :wrong-expected (apply str (repeat 64 "f"))
                                           :commercial-collision (:manifest/sha256 bad-m)
                                           (:manifest/sha256 m))
                        :commercial-operators #{"corp-relay-op"}
                        :has-lkg? has-lkg?})
                  exp-err (if (= tamper-kind :commercial-collision)
                            :untrusted-witness-committee
                            :trusted-root-manifest-unavailable)
                  exp-act (if has-lkg? :retain-lkg :fail-closed)]
              (and (false? (:ok? res))
                   (= exp-err (:error res))
                   (= exp-err (get-in res [:effects 0 :code]))
                   (= exp-act (:lkg-recovery-action res))
                   (= has-lkg? (:lkg-available? res))))))]
      (is (:pass? tc-res) (pr-str tc-res)))))

(deftest w2-1-pre-swap-pupd1-bundle-marker-and-downgrade-guard-test
  (testing "encode/extract bundle trusted-root carrier round-trips cleanly and rejects missing/duplicate/corrupt carriers"
    (let [m1 (valid-manifest 2)
          m2 (valid-manifest 3)
          good-bundle (str "/* bin */\nconst x='" (sroot/encode-bundle-trusted-root-marker m2) "';\n")
          inlined-same-bundle (str good-bundle "\nconst y='" (sroot/encode-bundle-trusted-root-marker m2) "';\n")
          missing-bundle "/* bin without trust root carrier */"
          dup-bundle (str (sroot/encode-bundle-trusted-root-marker m1)
                          "\n"
                          (sroot/encode-bundle-trusted-root-marker m2))
          corrupt-bundle (str/replace good-bundle #"([0-9a-f]{4})" "zzzz")
          good-check (sroot/plan-pupd1-pre-swap-trust-root-check m1 good-bundle {})
          same-dup-check (sroot/plan-pupd1-pre-swap-trust-root-check m1 inlined-same-bundle {})
          miss-check (sroot/plan-pupd1-pre-swap-trust-root-check m1 missing-bundle {})
          dup-check (sroot/plan-pupd1-pre-swap-trust-root-check m1 dup-bundle {})
          corr-check (sroot/plan-pupd1-pre-swap-trust-root-check m1 corrupt-bundle {})
          downgraded (sroot/encode-bundle-trusted-root-marker (valid-manifest 1))
          down-check (sroot/plan-pupd1-pre-swap-trust-root-check m2 (str "x='" downgraded "'") {})
          sunset-check (sroot/plan-pupd1-pre-swap-trust-root-check
                        m1 good-bundle {:elapsed-days-since-pin 91})]
      (is (true? (:ok? good-check)))
      (is (= 3 (:release-generation good-check)))
      (is (true? (:preserve-lkg? good-check)))
      (is (true? (:ok? same-dup-check)))
      (is (= 3 (:release-generation same-dup-check)))
      (is (false? (:ok? miss-check)))
      (is (= :pupd1-trust-root-mismatch (:error miss-check)))
      (is (true? (:preserve-active? miss-check)))
      (is (true? (:preserve-lkg? miss-check)))
      (is (false? (:ok? dup-check)))
      (is (= :pupd1-trust-root-mismatch (:error dup-check)))
      (is (false? (:ok? corr-check)))
      (is (= :pupd1-trust-root-mismatch (:error corr-check)))
      (is (false? (:ok? down-check)))
      (is (= :pupd1-trust-root-mismatch (:error down-check)))
      (is (false? (:ok? sunset-check)))
      (is (= :mode-b-witness-pin-sunset-expired (:error sunset-check))))))

;; =============================================================================
;; 3. Browser Manifest Digest & `:release-generation` Bound to `app_release` CID
;; =============================================================================

(defn- build-bound-browser-release
  [{:keys [rel-seq trust-manifest override-digest override-gen]}]
  (let [signer-kps [(crypto/generate-keypair 201)
                    (crypto/generate-keypair 202)
                    (crypto/generate-keypair 203)]
        hdr-bytes (cc/jcs-canonical-bytes (ar/default-app-headers-config))
        hdr-cid (crypto/sha256-hex hdr-bytes)
        marker (sroot/encode-bundle-trusted-root-marker trust-manifest)
        browser-js (str "/* bitecho-browser v" rel-seq " */ var TR='" marker "';")
        js-sri (ar/compute-sri-sha384 browser-js)
        index-html (str "<!DOCTYPE html><html><head><title>App</title></head><body>"
                        "<script src=\"/app/bitecho-browser.js\" integrity=\"" js-sri "\" crossorigin=\"anonymous\"></script>"
                        "</body></html>")
        js-bytes (fressian/utf8->bytes browser-js)
        html-bytes (fressian/utf8->bytes index-html)
        js-cid (crypto/sha256-hex js-bytes)
        html-cid (crypto/sha256-hex html-bytes)
        js-sz (fressian/count-bytes js-bytes)
        html-sz (fressian/count-bytes html-bytes)
        total-sz (+ js-sz html-sz)
        assets {"index.html" {"cid" html-cid "size" html-sz "content_type" "text/html; charset=utf-8"}
                "bitecho-browser.js" {"cid" js-cid "size" js-sz "content_type" "application/javascript" "sri" js-sri}}
        release {"version" 1
                 "seq" (long rel-seq)
                 "genesis_anchor_cid" (crypto/sha256-hex "bitecho/browser-release-test/v1")
                 "headers_config_cid" hdr-cid
                 "bytes_at_rest" total-sz
                 "assets" assets
                 "trusted_root_digest" (or override-digest (:manifest/sha256 trust-manifest))
                 "release_generation" (long (or override-gen (:release-generation trust-manifest)))}
        rcid (ar/release-cid release)
        env (ar/sign-release-envelope
             rcid
             (mapv (fn [kp] {:owner-pubkey (fressian/bytes->hex (:public kp))
                             :privkey (:private kp)})
                   (take 2 signer-kps)))]
    {:release release
     :release-cid rcid
     :envelope env
     :blobs {hdr-cid hdr-bytes html-cid html-bytes js-cid js-bytes}
     :trusted-signers (set (map #(fressian/bytes->hex (:public %)) signer-kps))
     :genesis-cid (get release "genesis_anchor_cid")
     :browser-js-bytes js-bytes}))

(deftest browser-app-release-bound-trust-root-and-generation-test
  (testing "verify-app-release-bound-trust-root and app-release/validate-release-bundle bind digest & :release-generation to verified app_release CID"
    (let [m1 (valid-manifest 1)
          m2 (valid-manifest 2)
          b-ok (build-bound-browser-release {:rel-seq 2 :trust-manifest m2})
          res-pure (sroot/verify-app-release-bound-trust-root
                    m1
                    (:release b-ok)
                    m2
                    {:mode :pupd1
                     :expected-release-cid (:release-cid b-ok)
                     :computed-release-cid (:release-cid b-ok)})
          val-ok (ar/validate-release-bundle
                  (:release b-ok) (:envelope b-ok) (:blobs b-ok)
                  {:genesis-anchor-cid (:genesis-cid b-ok)
                   :trusted-signers (:trusted-signers b-ok)
                   :active-trust-root-manifest m1
                   :expected-release-cid (:release-cid b-ok)})
          bad-rel-cid (sroot/verify-app-release-bound-trust-root
                       m1 (:release b-ok) m2
                       {:mode :pupd1
                        :expected-release-cid (apply str (repeat 64 "0"))
                        :computed-release-cid (:release-cid b-ok)})
          b-bad-digest (build-bound-browser-release
                        {:rel-seq 3 :trust-manifest m2
                         :override-digest (apply str (repeat 64 "a"))})
          val-bad-dig (ar/validate-release-bundle
                       (:release b-bad-digest) (:envelope b-bad-digest) (:blobs b-bad-digest)
                       {:genesis-anchor-cid (:genesis-cid b-bad-digest)
                        :trusted-signers (:trusted-signers b-bad-digest)
                        :active-trust-root-manifest m1})
          b-bad-gen (build-bound-browser-release
                     {:rel-seq 4 :trust-manifest m2
                      :override-gen 99})
          val-bad-gen (ar/validate-release-bundle
                       (:release b-bad-gen) (:envelope b-bad-gen) (:blobs b-bad-gen)
                       {:genesis-anchor-cid (:genesis-cid b-bad-gen)
                        :trusted-signers (:trusted-signers b-bad-gen)
                        :active-trust-root-manifest m1})
          b-down (build-bound-browser-release {:rel-seq 5 :trust-manifest m1})
          val-down (ar/validate-release-bundle
                    (:release b-down) (:envelope b-down) (:blobs b-down)
                    {:genesis-anchor-cid (:genesis-cid b-down)
                     :trusted-signers (:trusted-signers b-down)
                     :active-trust-root-manifest m2})]
      (is (true? (:ok? res-pure)))
      (is (= (:release-cid b-ok) (:app-release-cid res-pure)))
      (is (= 2 (:release-generation res-pure)))
      (is (true? (:ok? val-ok)))
      (is (= (:manifest/sha256 m2) (:trusted-root-digest val-ok)))
      (is (= 2 (:release-generation val-ok)))
      (is (false? (:ok? bad-rel-cid)))
      (is (= :pupd1-trust-root-mismatch (:error bad-rel-cid)))
      (is (false? (:ok? val-bad-dig)))
      (is (= :pupd1-trust-root-mismatch (:error val-bad-dig)))
      (is (false? (:ok? val-bad-gen)))
      (is (= :pupd1-trust-root-mismatch (:error val-bad-gen)))
      (is (false? (:ok? val-down)))
      (is (= :pupd1-trust-root-mismatch (:error val-down))))))

;; =============================================================================
;; 4. JVM Pre-Swap JAR Gate, Embedded Boot Rejection, & Cross-Runtime Wiring
;; =============================================================================

#?(:clj
   (defn- make-test-jar!
     [path entries-map]
     (with-open [jos (JarOutputStream. (FileOutputStream. (str path)))]
       (doseq [[entry-name content-str] entries-map]
         (.putNextEntry jos (JarEntry. ^String entry-name))
         (.write jos (.getBytes ^String content-str StandardCharsets/UTF_8))
         (.closeEntry jos)))))

#?(:clj
   (deftest jvm-boot-and-pre-swap-jar-pupd1-gate-test
     (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-w2a-jvm-" (make-array FileAttribute 0)))]
       (try
         (testing "updater/verify-boot-trusted-root! rejects corrupt/tampered override manifest with .lkg retention and blocks light-node run-serve! startup"
           (let [bad-manifest-file (io/file tmp-dir "bad-trusted-root.edn")
                 lkg-file (io/file tmp-dir "bitecho.jar.lkg")
                 state-dir (io/file tmp-dir "ln-state")
                 _ (.mkdirs state-dir)
                 _ (spit lkg-file "lkg-sentinel")
                 _ (spit bad-manifest-file (pr-str (assoc sroot/bundled-trusted-root-manifest :release-generation 99)))
                 res-boot (jvm-updater/verify-boot-trusted-root!
                           {:trusted-root-manifest-path (.getAbsolutePath bad-manifest-file)
                            :lkg-path (.getAbsolutePath lkg-file)})
                 serve-res (jvm-light/run-serve!
                            {:embedded? true
                             :skip-single-instance-lock? true
                             :state-dir (.getAbsolutePath state-dir)
                             :trusted-root-manifest-path (.getAbsolutePath bad-manifest-file)
                             :lkg-path (.getAbsolutePath lkg-file)})]
             (is (false? (:ok? res-boot)))
             (is (= :trusted-root-manifest-unavailable (:error res-boot)))
             (is (= :retain-lkg (:lkg-recovery-action res-boot)))
             (is (= "lkg-sentinel" (slurp lkg-file)))
             (is (false? (:ok? serve-res)))
             (is (= :trusted-root-manifest-unavailable (:error serve-res)))))

         (testing "updater/verify-staged-jar-trust-root enforces incoming JarFile trusted-root-anchors.edn via verify-pupd1-trust-root-update BEFORE swap"
           (let [m1 (valid-manifest 1)
                 m2 (valid-manifest 2)
                 jar-ok (io/file tmp-dir "staged-ok.jar")
                 jar-missing (io/file tmp-dir "staged-missing.jar")
                 jar-tampered (io/file tmp-dir "staged-tampered.jar")
                 jar-downgraded (io/file tmp-dir "staged-downgraded.jar")]
             (make-test-jar! jar-ok {"trusted-root-anchors.edn" (pr-str m2)})
             (make-test-jar! jar-missing {"META-INF/MANIFEST.MF" "Manifest-Version: 1.0\n"})
             (make-test-jar! jar-tampered {"trusted-root-anchors.edn" (pr-str (assoc m2 :release-generation 77))})
             (make-test-jar! jar-downgraded {"trusted-root-anchors.edn" (pr-str m1)})
             (let [ok-r (jvm-updater/verify-staged-jar-trust-root (.toPath jar-ok) {:active-manifest m1})
                   miss-r (jvm-updater/verify-staged-jar-trust-root (.toPath jar-missing) {:active-manifest m1})
                   tamp-r (jvm-updater/verify-staged-jar-trust-root (.toPath jar-tampered) {:active-manifest m1})
                   down-r (jvm-updater/verify-staged-jar-trust-root (.toPath jar-downgraded) {:active-manifest m2})]
               (is (true? (:ok? ok-r)))
               (is (= 2 (:release-generation ok-r)))
               (is (false? (:ok? miss-r)))
               (is (= :pupd1-trust-root-mismatch (:error miss-r)))
               (is (false? (:ok? tamp-r)))
               (is (= :pupd1-trust-root-mismatch (:error tamp-r)))
               (is (false? (:ok? down-r)))
               (is (= :pupd1-trust-root-mismatch (:error down-r))))))
         (finally
           (doseq [f (reverse (file-seq tmp-dir))]
             (Files/deleteIfExists (.toPath ^java.io.File f))))))))

#?(:clj
   (deftest w2-1-shell-wiring-parity-audit-test
     (testing "JVM, Node, & Browser shells wire boot trust-root & pre-swap P-UPD-1 checks with 0 consensus diff"
       (let [main-src (slurp "src/bitecho/main.clj")
             jvm-ln-src (slurp "src/bitecho/shell/light_node.clj")
             jvm-upd-src (slurp "src/bitecho/shell/updater.clj")
             node-src (slurp "src/bitecho/node_main.cljs")
             full-src (slurp "src/bitecho/full_node_main.cljs")
             node-shell-src (slurp "src/bitecho/shell/node.cljs")
             browser-src (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? main-src "verify-boot-trusted-root!"))
         (is (str/includes? jvm-ln-src "verify-boot-trusted-root!"))
         (is (str/includes? jvm-upd-src "plan-pupd1-pre-swap-trust-root-check"))
         (is (or (str/includes? node-src "verify-boot-trusted-root")
                 (and (str/includes? node-src "node-shell/verify-node-boot-trusted-root!")
                      (str/includes? node-shell-src "verify-boot-trusted-root"))))
         (is (or (str/includes? node-src "plan-pupd1-pre-swap-trust-root-check")
                 (and (str/includes? node-src "node-shell/execute-node-update-swap!")
                      (str/includes? node-shell-src "plan-pupd1-pre-swap-trust-root-check"))))
         (is (or (str/includes? full-src "verify-boot-trusted-root")
                 (and (str/includes? full-src "node-shell/verify-node-boot-trusted-root!")
                      (str/includes? node-shell-src "verify-boot-trusted-root"))))
         (is (or (str/includes? full-src "plan-pupd1-pre-swap-trust-root-check")
                 (and (str/includes? full-src "node-shell/execute-node-update-swap!")
                      (str/includes? node-shell-src "plan-pupd1-pre-swap-trust-root-check"))))
         (is (str/includes? browser-src "verify-boot-trusted-root"))
         (is (str/includes? browser-src "verify-app-release-bound-trust-root"))
         (is (str/includes? browser-src "plan-pupd1-pre-swap-trust-root-check"))))))
