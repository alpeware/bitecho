(ns bitecho.browser-multichunk-reassembly-test
  "Strict-TDD generative & CLJS runtime tests for FIX-BROWSER-MULTICHUNK-REASSEMBLY:
   - Pure Sans-IO manifest media-type resolution and fail-closed reassembly result formatting
     in `bitecho.browser-cli` (JVM + CLJS, `test.check`).
   - CLJS runtime tests on `bitecho.browser-main/get-artifact-v1` and `bitecho.browser-main/ctl`
     (`artifact-get`) proving:
     1. Single-chunk blobs (<= 192 KiB) are unaffected.
     2. A 220 KiB BIP-017a chunked manifest resolves to the exact reassembled 220 KiB bytes
        (`SHA-256 == total_sha256`) via both CID and path fetches and `artifact-get`.
     3. Missing or corrupt chunks fail closed with counted `:diagnose` and NEVER return the
        raw 548 B JSON manifest."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]])
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.core.data :as data])
            #?(:cljs [bitecho.crypto :as crypto])
            #?(:cljs [bitecho.fressian :as fressian])
            #?(:cljs [bitecho.light-node.core :as light-core])
            #?(:cljs [bitecho.storage.chunk-constants :as chunk-const])
            #?(:cljs [goog.object :as gobj])
            [bitecho.browser-cli :as browser-cli]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

;; =============================================================================
;; 1. Pure Sans-IO Generative Tests (Rule 1 & Rule 2, JVM + CLJS)
;; =============================================================================

(deftest resolve-manifest-media-type-generative-test
  (testing "Pure resolve-manifest-media-type prefers manifest media_type/content_type, infers from artifact_name, and falls back cleanly"
    (let [res (tc/quick-check
               50
               (prop/for-all [explicit-mt (gen/elements [nil "" "application/octet-stream" "application/edn" "text/markdown"])
                              art-name (gen/elements [nil "axiom.edn" "README.md" "data.json" "artifact.bin"])
                              fallback-ct (gen/elements [nil "application/octet-stream" "text/plain"])]
                             (let [manifest (cond-> {}
                                              explicit-mt (assoc "content_type" explicit-mt)
                                              art-name (assoc "artifact_name" art-name))
                                   mt (browser-cli/resolve-manifest-media-type manifest fallback-ct)]
                               (and (string? mt)
                                    (not (str/blank? mt))
                                    (if (and explicit-mt
                                             (not (str/blank? explicit-mt))
                                             (not= explicit-mt "application/octet-stream"))
                                      (= explicit-mt mt)
                                      true)
                                    (if (and (= explicit-mt "application/octet-stream")
                                             (= art-name "axiom.edn"))
                                      (= "application/edn" mt)
                                      true)))))]
      (is (:pass? res) (pr-str res)))
    (is (= "application/edn"
           (browser-cli/resolve-manifest-media-type
            {"media_type" "application/edn" "artifact_name" "axiom.edn"}
            "application/octet-stream")))
    (is (= "application/octet-stream"
           (browser-cli/resolve-manifest-media-type {} nil)))))

(deftest format-reassembled-artifact-result-generative-test
  (testing "Pure format-reassembled-artifact-result formats success with total_sha256/size-bytes/chunked? and fails closed on errors"
    (let [res (tc/quick-check
               50
               (prop/for-all [total-sha gen-hex64
                              manifest-cid gen-hex64
                              total-bytes (gen/choose 196609 (* 4 1024 1024))
                              ok? gen/boolean
                              err-kw (gen/elements [:chunk-fetch-failed :chunk-size-mismatch :blob-cid-mismatch :manifest-total-sha256-mismatch])]
                             (let [mval {:manifest {"version" 1
                                                    "artifact_name" "axiom.edn"
                                                    "content_type" "application/edn"
                                                    "total_bytes" total-bytes
                                                    "total_sha256" total-sha}
                                         :manifest-cid manifest-cid}
                                   rres (if ok?
                                          {:ok? true
                                           :cid total-sha
                                           :bytes ::fake-payload
                                           :size-bytes total-bytes
                                           :manifest-cid manifest-cid
                                           :manifest (:manifest mval)
                                           :transport :http}
                                          {:ok? false
                                           :error err-kw
                                           :diagnose {:type :diagnose :reason err-kw}})
                                   out (browser-cli/format-reassembled-artifact-result mval rres "application/octet-stream")]
                               (if ok?
                                 (and (true? (:ok? out))
                                      (= total-sha (:cid out))
                                      (= total-sha (:total-sha256 out))
                                      (= total-bytes (:size-bytes out))
                                      (= ::fake-payload (:bytes out))
                                      (true? (:chunked? out))
                                      (= manifest-cid (:manifest-cid out))
                                      (= "application/edn" (:media-type out))
                                      (= "application/edn" (:content-type out))
                                      (nil? (:error out)))
                                 (and (false? (:ok? out))
                                      (nil? (:bytes out))
                                      (nil? (:cid out))
                                      (true? (:chunked? out))
                                      (= manifest-cid (:manifest-cid out))
                                      (= (name err-kw) (:error out))
                                      (some? (:diagnose out)))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. CLJS Browser Runtime Tests (`get-artifact-v1` + `ctl artifact-get`)
;; =============================================================================

#?(:cljs
   (defn- make-edn-payload-bytes
     "Builds a valid EDN UTF-8 Uint8Array of exact length `target-bytes`."
     [target-bytes]
     (let [prefix "{:actor :axiom :entries [{:seq 1 :note \""
           suffix "\"}]}"
           pad-len (max 0 (- target-bytes (+ (count prefix) (count suffix))))
           s (str prefix (apply str (repeat pad-len "x")) suffix)]
       (fressian/utf8->bytes s))))

#?(:cljs
   (defn- build-test-chunked-fixture
     "Splits `payload-u8` (> 192 KiB) into <= 192 KiB chunks and builds a canonical
      BIP-017a v1 JSON chunk manifest plus a map of `{cid -> Uint8Array}`."
     [payload-u8 owner-pk artifact-name content-type]
     (let [total-bytes (.-length payload-u8)
           total-sha (crypto/sha256-hex payload-u8)
           plan (chunk-const/plan-rpc-chunk-slices total-bytes)
           chunk-entries-and-blobs
           (mapv (fn [{:keys [index offset size]}]
                   (let [slice (.slice payload-u8 offset (+ offset size))
                         ch-cid (crypto/sha256-hex slice)]
                     {:entry {"index" index "cid" ch-cid "size" size}
                      :cid ch-cid
                      :bytes slice}))
                 (:slices plan))
           chunks-meta (mapv :entry chunk-entries-and-blobs)
           built (chunk-const/build-chunk-manifest
                  {:artifact-name artifact-name
                   :content-type content-type
                   :chunk-size (:chunk-size plan)
                   :total-bytes total-bytes
                   :total-sha256 total-sha
                   :state-owner owner-pk
                   :grace-epochs chunk-const/min-grace-epochs
                   :chunks chunks-meta})
           manifest-bytes (fressian/utf8->bytes (:jcs-json built))
           manifest-blob-cid (crypto/sha256-hex manifest-bytes)
           blob-store (into {manifest-blob-cid manifest-bytes}
                            (map (fn [{:keys [cid bytes]}] [cid bytes])
                                 chunk-entries-and-blobs))]
       {:payload payload-u8
        :total-bytes total-bytes
        :total-sha total-sha
        :manifest-bytes manifest-bytes
        :manifest-blob-cid manifest-blob-cid
        :manifest-cid (:manifest-cid built)
        :chunks chunk-entries-and-blobs
        :blob-store blob-store})))

#?(:cljs
   (defn- make-mock-bytes-response
     [u8 content-type]
     (let [ab (.slice (.-buffer u8) (.-byteOffset u8) (+ (.-byteOffset u8) (.-byteLength u8)))]
       (js/Promise.resolve
        #js {:ok true
             :status 200
             :headers #js {:get (fn [k]
                                  (when (= "content-type" (str/lower-case (str k)))
                                    content-type))}
             :arrayBuffer (fn [] (js/Promise.resolve ab))}))))

#?(:cljs
   (deftest browser-get-artifact-multichunk-reassembly-cljs-test
     (testing "Single-chunk unaffected, 220 KiB BIP-017a manifest reassembles byte-for-byte, and missing/corrupt chunks fail closed"
       (async done
              (let [kp (crypto/generate-keypair "browser-multichunk-test-owner")
                    owner-pk (str/lower-case (fressian/bytes->hex (:public kp)))
                    base-url "https://ns1.bitecho.org"
                    subnet "bitecho.org/dev"
                    artifact-path "plans/tracker/actors/axiom.edn"
               ;; 1. Single-chunk payload (4 KiB <= 192 KiB)
                    small-u8 (make-edn-payload-bytes 4096)
                    small-cid (crypto/sha256-hex small-u8)
               ;; 2. Multi-chunk payload (220 KiB > 192 KiB)
                    big-size (* 220 1024)
                    big-u8 (make-edn-payload-bytes big-size)
                    fixture (build-test-chunked-fixture big-u8 owner-pk "axiom.edn" "application/edn")
                    manifest-blob-cid (:manifest-blob-cid fixture)
                    chunk1-cid (:cid (second (:chunks fixture)))
               ;; 3. Signed Ed25519 pointer targeting the manifest blob CID
                    signed-ptr (data/sign-pointer (:private kp)
                                                  {:pointer/subnet subnet
                                                   :pointer/path artifact-path
                                                   :pointer/authority owner-pk
                                                   :pointer/seq 42
                                                   :pointer/leader-term 1
                                                   :pointer/target manifest-blob-cid
                                                   :pointer/proof {:proof/type :self}})
                    ptr-edn (pr-str {:pointer signed-ptr})
               ;; Mutable fault-injection mode for chunk 1: :ok | :missing | :corrupt
                    chunk1-mode (atom :ok)
                    na (atom {:relay-url base-url
                              :conn {:diagnostics {}}
                              :light-state (light-core/init-light-state {:pubkey owner-pk} {:subnet-id subnet})})
                    orig-fetch (when (exists? js/fetch) js/fetch)
                    restore-fetch! (fn [] (set! js/globalThis.fetch orig-fetch))]
                (set! js/globalThis.fetch
                      (fn [url _opts]
                        (let [u (str url)]
                          (cond
                       ;; Pointer endpoint
                            (str/includes? u "/artifact/v1/pointer?")
                            (js/Promise.resolve
                             #js {:ok true
                                  :status 200
                                  :text (fn [] (js/Promise.resolve ptr-edn))})

                       ;; Path-mode fetch returning manifest JSON directly
                            (str/ends-with? u (str "/" subnet "/" artifact-path))
                            (make-mock-bytes-response (:manifest-bytes fixture) "application/json")

                       ;; Single-chunk blob
                            (str/includes? u (str "/artifact/v1/blob/" small-cid))
                            (make-mock-bytes-response small-u8 "application/edn")

                       ;; Chunk 1 with fault injection
                            (str/includes? u (str "/artifact/v1/blob/" chunk1-cid))
                            (case @chunk1-mode
                              :missing
                              (js/Promise.resolve #js {:ok false :status 404})

                              :corrupt
                              (let [orig (get (:blob-store fixture) chunk1-cid)
                                    tampered (js/Uint8Array. orig)]
                                (aset tampered 0 (bit-xor (aget tampered 0) 0xff))
                                (make-mock-bytes-response tampered "application/octet-stream"))

                              (make-mock-bytes-response (get (:blob-store fixture) chunk1-cid) "application/octet-stream"))

                       ;; Any other blob in store (manifest + chunk 0)
                            :else
                            (let [matched-cid (some (fn [c] (when (str/includes? u (str "/artifact/v1/blob/" c)) c))
                                                    (keys (:blob-store fixture)))]
                              (if matched-cid
                                (make-mock-bytes-response (get (:blob-store fixture) matched-cid) "application/octet-stream")
                                (js/Promise.resolve #js {:ok false :status 404})))))))
                (-> ;; Step 1: Single-chunk blob (<= 192 KiB) is unaffected
                 (browser-main/get-artifact-v1 {"cid" small-cid
                                                "baseUrl" base-url
                                                "preferStorageRpc" false
                                                "nodeAtom" na})
                 (.then (fn [res-small]
                          (is (true? (gobj/get res-small "ok")))
                          (is (= small-cid (gobj/get res-small "cid")))
                          (is (not (true? (gobj/get res-small "chunked"))))
                          (let [bs (gobj/get res-small "bytes")]
                            (is (= 4096 (.-length bs)))
                            (is (= small-cid (crypto/sha256-hex bs))))
                        ;; Step 2: 220 KiB BIP-017a chunked manifest by CID
                          (browser-main/get-artifact-v1 {"cid" manifest-blob-cid
                                                         "subnet" subnet
                                                         "baseUrl" base-url
                                                         "preferStorageRpc" false
                                                         "nodeAtom" na})))
                 (.then (fn [res-big]
                          (is (true? (gobj/get res-big "ok")) (js/JSON.stringify res-big))
                          (is (true? (gobj/get res-big "chunked")))
                          (is (= (:total-sha fixture) (gobj/get res-big "cid")))
                          (is (= (:total-sha fixture) (gobj/get res-big "totalSha256")))
                          (is (= big-size (gobj/get res-big "sizeBytes")))
                          (is (= (:manifest-cid fixture) (gobj/get res-big "manifestCid")))
                          (is (= "application/edn" (gobj/get res-big "contentType")))
                          (is (= "application/edn" (gobj/get res-big "mediaType")))
                          (let [bs (gobj/get res-big "bytes")]
                            (is (= big-size (.-length bs)))
                            (is (= (:total-sha fixture) (crypto/sha256-hex bs))))
                        ;; Step 3: 220 KiB BIP-017a chunked manifest by path
                          (browser-main/get-artifact-v1 {"subnet" subnet
                                                         "path" artifact-path
                                                         "baseUrl" base-url
                                                         "preferStorageRpc" false
                                                         "nodeAtom" na})))
                 (.then (fn [res-path]
                          (is (true? (gobj/get res-path "ok")) (js/JSON.stringify res-path))
                          (is (true? (gobj/get res-path "chunked")))
                          (is (= (:total-sha fixture) (gobj/get res-path "cid")))
                          (is (= big-size (.-length (gobj/get res-path "bytes"))))
                        ;; Step 4: ctl artifact-get (pointer -> manifest -> reassembled 220 KiB EDN text)
                          (browser-main/ctl (str "artifact-get --subnet-id " subnet
                                                 " --path " artifact-path
                                                 " --base-url " base-url)
                                            {:node-atom na})))
                 (.then (fn [res-ctl]
                          (is (true? (gobj/get res-ctl "ok")) (js/JSON.stringify res-ctl))
                          (is (true? (gobj/get res-ctl "chunked")))
                          (is (= (:total-sha fixture) (gobj/get res-ctl "cid")))
                          (is (= big-size (gobj/get res-ctl "bytes_length")))
                          (is (str/starts-with? (str (gobj/get res-ctl "text")) "{:actor :axiom"))
                        ;; Step 5: Missing chunk fails closed (NEVER returns raw manifest JSON)
                          (reset! chunk1-mode :missing)
                          (browser-main/get-artifact-v1 {"cid" manifest-blob-cid
                                                         "subnet" subnet
                                                         "baseUrl" base-url
                                                         "preferStorageRpc" false
                                                         "nodeAtom" na})))
                 (.then (fn [res-missing]
                          (is (false? (gobj/get res-missing "ok")))
                          (is (nil? (gobj/get res-missing "bytes")))
                          (is (true? (gobj/get res-missing "chunked")))
                          (is (some? (gobj/get res-missing "error")))
                          (is (pos? (long (get-in @na [:conn :diagnostics :chunk-fetch-failed] 0))))
                        ;; Step 6: Corrupt chunk fails closed (NEVER returns raw manifest JSON)
                          (reset! chunk1-mode :corrupt)
                          (browser-main/get-artifact-v1 {"cid" manifest-blob-cid
                                                         "subnet" subnet
                                                         "baseUrl" base-url
                                                         "preferStorageRpc" false
                                                         "nodeAtom" na})))
                 (.then (fn [res-corrupt]
                          (is (false? (gobj/get res-corrupt "ok")))
                          (is (nil? (gobj/get res-corrupt "bytes")))
                          (is (true? (gobj/get res-corrupt "chunked")))
                          (is (pos? (long (get-in @na [:conn :diagnostics :cid-mismatch] 0))))
                          (restore-fetch!)
                          (done)))
                 (.catch (fn [err]
                           (restore-fetch!)
                           (is false (str "Unexpected error: " err))
                           (done)))))))))
