(ns bitecho.p4-b-blob-manifest-cid-unification-test
  "Slice P4-B (BIP-059 Gap Re-Assessment #2, Item #24):
   Strict TDD unit, generative (`clojure.test.check`), and static ratchet tests for:
   1. Canonical `cid64?` and `normalize-cid64` in `bitecho.storage.chunk-constants`.
   2. Canonical `manifest-cid-keys`, `role-manifest-cid-keys`, `resolve-role-manifest-cid`,
      and `extract-manifest-cids` matching exact legacy behavior of `deploy/core` & `core/infra`.
   3. Pure `:bitecho/tree-v1` schema (`tree-v1-schema`), lossless bidirectional
      `chunk-manifest-v1 <-> tree-v1` adapter (`chunk-manifest-v1->tree-v1`,
      `tree-v1->chunk-manifest-v1`), fail-closed `validate-tree-v1`, and BIP-017a
      CID-preserving `tree-v1-cid`.
   4. Static ratchets ensuring zero duplicate manifest key lists or CID-64 normalizers
      across `deploy/core`, `core/infra`, `transport/plugin_rpc`, and `rpc/service_gateway`."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.deploy.core :as deploy]
            [bitecho.storage.chunk-constants :as chunk-const]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private hex-lower-chars (vec "0123456789abcdef"))
(def ^:private hex-mixed-chars (vec "0123456789abcdefABCDEF"))

(def ^:private gen-cid64-lower
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-lower-chars) 64)))

(def ^:private gen-cid64-mixed
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-mixed-chars) 64)))

(def ^:private gen-ws
  (gen/fmap #(apply str %) (gen/vector (gen/elements [\space \tab \newline]) 0 3)))

(def ^:private gen-valid-chunk-manifest-v1
  (gen/let [chunk-size (gen/choose chunk-const/min-chunk-bytes chunk-const/max-chunk-bytes)
            n-chunks (gen/choose 1 5)
            chunk-cids (gen/vector gen-cid64-lower n-chunks)
            chunk-sizes (gen/vector (gen/choose 1 chunk-size) n-chunks)
            total-sha256 gen-cid64-lower
            state-owner gen-cid64-lower
            grace-epochs (gen/choose chunk-const/min-grace-epochs 64)
            include-name? gen/boolean
            include-ct? gen/boolean
            art-name (gen/elements ["bundle.cjs" "app.wasm" "release.tar.gz"])
            ct (gen/elements ["application/octet-stream" "application/wasm" "text/plain; charset=utf-8"])]
    (let [chunks (mapv (fn [idx cid sz]
                         {"index" idx "cid" cid "size" sz})
                       (range n-chunks) chunk-cids chunk-sizes)
          total-bytes (reduce + 0 chunk-sizes)]
      (cond-> {"version" 1
               "chunk_size" chunk-size
               "total_bytes" total-bytes
               "total_sha256" total-sha256
               "state_owner" state-owner
               "retention_policy" {"grace_epochs" grace-epochs}
               "chunks" chunks}
        include-name? (assoc "artifact_name" art-name)
        include-ct? (assoc "content_type" ct)))))

;; =============================================================================
;; 1. Canonical cid64? & normalize-cid64
;; =============================================================================

(defspec ^{:doc "Property: cid64? and normalize-cid64 accept any 64-char hex string (upper/lower/trimmed) and return idempotent lowercase 64-hex."}
  prop-cid64-valid-accept-and-normalize
  50
  (prop/for-all [raw gen-cid64-mixed
                 pre gen-ws
                 post gen-ws]
                (let [padded (str pre raw post)
                      norm (chunk-const/normalize-cid64 padded)
                      expected (str/lower-case raw)]
                  (and (true? (chunk-const/cid64? padded))
                       (= expected norm)
                       (= expected (chunk-const/normalize-cid64 norm))
                       (true? (core-infra/valid-cid? padded))))))

(deftest cid64-fail-closed-rejection-test
  (testing "Rejects nil, non-strings, wrong length, and non-hex strings"
    (let [valid-a (apply str (repeat 64 "a"))]
      (is (true? (chunk-const/cid64? valid-a)))
      (is (= valid-a (chunk-const/normalize-cid64 (str "  " (str/upper-case valid-a) "\n"))))
      (doseq [bad [nil "" "   " 12345 :keyword [] {}
                   (apply str (repeat 63 "a"))
                   (apply str (repeat 65 "a"))
                   (str (apply str (repeat 63 "a")) "g")
                   (str "0x" (apply str (repeat 62 "a")))]]
        (is (false? (chunk-const/cid64? bad)) (str "cid64? should reject " (pr-str bad)))
        (is (nil? (chunk-const/normalize-cid64 bad)) (str "normalize-cid64 should reject " (pr-str bad)))))))

;; =============================================================================
;; 2. Canonical Manifest CID Keys, Extraction & Role Resolution
;; =============================================================================

(deftest manifest-cid-keys-and-extract-parity-test
  (testing "Canonical manifest-cid-keys and role-manifest-cid-keys match legacy lists"
    (is (= [:light-node-manifest-cid :full-node-manifest-cid
            :jvm-jar-manifest-cid :browser-manifest-cid :chunk-manifest-cid :manifest-cid]
           chunk-const/manifest-cid-keys))
    (is (= {:light-node :light-node-manifest-cid
            :full-node :full-node-manifest-cid
            :jvm-jar :jvm-jar-manifest-cid
            :browser :browser-manifest-cid}
           chunk-const/role-manifest-cid-keys)))

  (testing "extract-manifest-cids preserves legacy deploy/core normalization semantics"
    (let [c1 (apply str (repeat 64 "A"))
          c2 (apply str (repeat 64 "b"))]
      (is (= {} (chunk-const/extract-manifest-cids nil)))
      (is (= {} (chunk-const/extract-manifest-cids "not-a-map")))
      (is (= {:light-node-manifest-cid (str/lower-case c1)
              :manifest-cid c2}
             (chunk-const/extract-manifest-cids {:light-node-manifest-cid (str " " c1 " ")
                                                 :manifest-cid c2
                                                 :unrelated-key "ignored"})))))

  (testing "core/infra extract-config-pointer-public-cids uses canonical keys & normalization"
    (let [c1 (apply str (repeat 64 "1"))
          c2 (apply str (repeat 64 "A"))
          c3 (apply str (repeat 64 "f"))]
      (is (= #{c1 (str/lower-case c2) c3}
             (core-infra/extract-config-pointer-public-cids
              {:code-target-cid c1
               :light-node-manifest-cid (str "  " c2 "  ")
               :browser-manifest-cid c3
               :full-node-manifest-cid "not-a-cid"
               :manifest-cid nil}))))))

(defspec ^{:doc "Property: resolve-role-manifest-cid matches deploy/resolve-bundle-manifest-cid across all roles, artifacts nesting, fallbacks, and invalid inputs."}
  prop-resolve-role-manifest-cid-parity
  50
  (prop/for-all [role (gen/elements [:light-node :full-node :jvm-jar :browser :unknown nil])
                 role-cid gen-cid64-mixed
                 chunk-cid gen-cid64-mixed
                 generic-cid gen-cid64-mixed
                 in-artifacts? gen/boolean]
                (let [rk (get chunk-const/role-manifest-cid-keys (or role :light-node) :chunk-manifest-cid)
                      base (assoc {:chunk-manifest-cid chunk-cid :manifest-cid generic-cid} rk role-cid)
                      ptr (if in-artifacts? {:artifacts base} base)
                      expected (str/lower-case role-cid)
                      fallback-ptr {:chunk-manifest-cid chunk-cid :manifest-cid generic-cid}
                      bad-ptr (assoc {:manifest-cid generic-cid} rk "bad-cid")]
                  (and (= expected (chunk-const/resolve-role-manifest-cid ptr role))
                       (= expected (deploy/resolve-bundle-manifest-cid ptr role))
                       (= (str/lower-case chunk-cid) (chunk-const/resolve-role-manifest-cid fallback-ptr role))
                       (= (str/lower-case chunk-cid) (deploy/resolve-bundle-manifest-cid fallback-ptr role))
                       (= (str/lower-case generic-cid) (chunk-const/resolve-role-manifest-cid {:manifest-cid generic-cid} role))
                       (nil? (chunk-const/resolve-role-manifest-cid bad-ptr role))
                       (nil? (deploy/resolve-bundle-manifest-cid bad-ptr role))
                       (nil? (chunk-const/resolve-role-manifest-cid nil role))))))

;; =============================================================================
;; 3. Lossless Bidirectional chunk-manifest-v1 <-> tree-v1 Adapter
;; =============================================================================

(defspec ^{:doc "Property: chunk-manifest-v1 <-> tree-v1 roundtrip is lossless and preserves exact BIP-017a manifest-cid."}
  prop-chunk-manifest-v1-tree-v1-roundtrip-and-cid-preservation
  50
  (prop/for-all [manifest gen-valid-chunk-manifest-v1]
                (let [tree (chunk-const/chunk-manifest-v1->tree-v1 manifest)
                      roundtrip (chunk-const/tree-v1->chunk-manifest-v1 tree)
                      orig-cid (chunk-const/manifest-cid manifest)
                      tree-cid (chunk-const/tree-v1-cid tree)
                      val-res (chunk-const/validate-tree-v1 tree)]
                  (and (= chunk-const/tree-v1-schema (:schema tree))
                       (= manifest roundtrip)
                       (= orig-cid tree-cid)
                       (true? (:ok? val-res))
                       (= orig-cid (:manifest-cid val-res))
                       (= tree (:tree val-res))))))

(deftest validate-tree-v1-fail-closed-test
  (let [cid0 (apply str (repeat 64 "a"))
        cid1 (apply str (repeat 64 "b"))
        owner (apply str (repeat 64 "c"))
        valid-manifest {"version" 1
                        "artifact_name" "test.bin"
                        "content_type" "application/octet-stream"
                        "chunk_size" chunk-const/min-chunk-bytes
                        "total_bytes" 1024
                        "total_sha256" cid0
                        "state_owner" owner
                        "retention_policy" {"grace_epochs" chunk-const/min-grace-epochs}
                        "chunks" [{"index" 0 "cid" cid1 "size" 1024}]}
        valid-tree (chunk-const/chunk-manifest-v1->tree-v1 valid-manifest)]
    (testing "Valid tree-v1 passes and preserves exact BIP-017a CID"
      (let [res (chunk-const/validate-tree-v1 valid-tree)]
        (is (true? (:ok? res)))
        (is (= (chunk-const/manifest-cid valid-manifest) (:manifest-cid res)))
        (is (= (chunk-const/manifest-cid valid-manifest) (chunk-const/tree-v1-cid valid-tree)))))

    (testing "Rejects non-map or invalid :schema fail-closed with :diagnose effect"
      (doseq [bad [nil "not-a-map" [] (dissoc valid-tree :schema) (assoc valid-tree :schema :bitecho/tree-v2)]]
        (let [res (chunk-const/validate-tree-v1 bad)]
          (is (false? (:ok? res)))
          (is (= :invalid-manifest (:error res)))
          (is (seq (:effects res)))
          (is (= :diagnose (:type (first (:effects res)))))
          (is (nil? (chunk-const/tree-v1-cid bad))))))

    (testing "Rejects bad chunk CIDs fail-closed"
      (let [res (chunk-const/validate-tree-v1 (assoc-in valid-tree [:leaves 0 :cid] "not-a-64-hex-cid"))]
        (is (false? (:ok? res)))
        (is (= :invalid-manifest (:error res)))
        (is (= "invalid-chunk-cid" (:reason res)))
        (is (= :diagnose (:type (first (:effects res)))))))

    (testing "Rejects mismatched total bytes fail-closed"
      (let [res (chunk-const/validate-tree-v1 (assoc valid-tree :total-bytes 2048))]
        (is (false? (:ok? res)))
        (is (= :storage-accounting-mismatch (:error res)))
        (is (= :diagnose (:type (first (:effects res)))))))

    (testing "Rejects negative or non-contiguous leaf indices fail-closed"
      (let [res-neg (chunk-const/validate-tree-v1 (assoc-in valid-tree [:leaves 0 :index] -1))
            res-gap (chunk-const/validate-tree-v1
                     (-> valid-tree
                         (assoc :total-bytes 2048)
                         (assoc :leaves [{:index 0 :cid cid1 :size 1024}
                                         {:index 2 :cid cid1 :size 1024}])))]
        (is (false? (:ok? res-neg)))
        (is (= :storage-accounting-mismatch (:error res-neg)))
        (is (= "non-contiguous-chunk-index" (:reason res-neg)))
        (is (false? (:ok? res-gap)))
        (is (= :storage-accounting-mismatch (:error res-gap)))))))

;; =============================================================================
;; 4. Static Ratchets (JVM-only source inspection)
;; =============================================================================

#?(:clj
   (deftest p4-b-static-unification-ratchet-test
     (testing "core/infra.cljc has 0 verbatim duplicate config-pointer-public-manifest-keys"
       (let [infra-src (slurp (io/file "src/bitecho/core/infra.cljc"))]
         (is (not (re-find #"\(def\s+\^:private\s+config-pointer-public-manifest-keys" infra-src))
             "config-pointer-public-manifest-keys must be deleted in favor of chunk-const/manifest-cid-keys")
         (is (str/includes? infra-src "chunk-const/manifest-cid-keys"))
         (is (str/includes? infra-src "chunk-const/normalize-cid64"))))

     (testing "deploy/core.cljc delegates manifest CID keys, extraction, and resolution to chunk-const"
       (let [deploy-src (slurp (io/file "src/bitecho/deploy/core.cljc"))]
         (is (str/includes? deploy-src "chunk-const/manifest-cid-keys"))
         (is (str/includes? deploy-src "chunk-const/extract-manifest-cids"))
         (is (str/includes? deploy-src "chunk-const/resolve-role-manifest-cid"))
         (is (not (re-find #"\(def\s+\^:private\s+role-manifest-cid-keys\s+\{" deploy-src))
             "duplicate role-manifest-cid-keys literal map must be removed from deploy/core.cljc")))

     (testing "transport/plugin_rpc.cljc and rpc/service_gateway.cljc delegate CID-64 normalization to chunk-const"
       (let [plugin-src (slurp (io/file "src/bitecho/transport/plugin_rpc.cljc"))
             gw-src (slurp (io/file "src/bitecho/rpc/service_gateway.cljc"))]
         (is (not (re-find #"\(defn-\s+norm-cid64" plugin-src))
             "duplicate norm-cid64 must be removed from transport/plugin_rpc.cljc")
         (is (not (re-find #"\(defn-\s+valid-cid64\?" plugin-src))
             "duplicate valid-cid64? must be removed from transport/plugin_rpc.cljc")
         (is (str/includes? plugin-src "chunk-const/normalize-cid64"))
         (is (not (re-find #"\(defn-\s+norm-cid64" gw-src))
             "duplicate norm-cid64 must be removed from rpc/service_gateway.cljc")
         (is (str/includes? gw-src "chunk-const/normalize-cid64"))))))
