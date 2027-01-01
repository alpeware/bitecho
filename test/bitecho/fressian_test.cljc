(ns bitecho.fressian-test
  "Cross-runtime test suite for deterministic canonical Fressian encoding and SHA-256.
   Verifies byte-identical output across JVM and Node/CLJS with golden vectors and
   test.check generative properties."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            #?(:clj [clojure.data.fressian :as data-fressian])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            #?(:clj [clojure.test.check.properties :refer [for-all]]
               :cljs [clojure.test.check.properties :refer-macros [for-all]])))

;; =============================================================================
;; Fixed Golden Vectors
;; =============================================================================

(def ^{:doc "Fixed golden vectors for Canonical Fressian binary encoding."}
  canonical-fressian-golden-vectors
  [["nil" nil "f7"]
   ["true" true "f5"]
   ["false" false "f6"]
   ["int-0" 0 "00"]
   ["int-1" 1 "01"]
   ["int-42" 42 "2a"]
   ["int-minus-1" -1 "ff"]
   ["int-100" 100 "5064"]
   ["int-minus-100" -100 "4f9c"]
   ["int-1000" 1000 "53e8"]
   ["int-100000" 100000 "6986a0"]
   ["int-10000000000" 10000000000 "7a02540be400"]
   ["str-empty" "" "da"]
   ["str-hello" "hello" "df68656c6c6f"]
   ["str-emoji-grinning" "😀" "e0eda0bdedb880"]
   ["str-astral-mixed" "hi 🌍🚀!" "e310686920eda0bcedbc8deda0bdedba8021"]
   ["kw-foo" :foo "caf7dd666f6f"]
   ["kw-foo-bar" :foo/bar "cadd666f6fdd626172"]
   ["sym-bar" (symbol "bar") "c9f7dd626172"]
   ["sym-foo-bar" (symbol "foo" "bar") "c9dd666f6fdd626172"]
   ["vec-1-2-3" [1 2 3] "e7010203"]
   ["bytes-1-2-3" (fressian/hex->bytes "010203") "d3010203"]
   ["set-1-2" #{1 2} "c1e60102"]
   ["map-a-b" {:a 1 :b 2} "c0e8caf7db6101caf7db6202"]
   ["map-b-a-unordered" (into (sorted-map-by #(compare %2 %1)) {:a 1 :b 2}) "c0e8caf7db6101caf7db6202"]
   ["nested" {:epoch 42 :from "alice" :tags #{:y :x} :payload [1 "data" true nil {:inner 99}]}
    "c0ec08caf7df65706f63682acaf7de66726f6ddf616c696365caf7e17061796c6f6164e901de64617461f5f7c0e6caf7df696e6e65725063caf7de74616773c1e6caf7db78caf7db79"]])

(def ^{:doc "Fixed NIST golden vectors for pure synchronous SHA-256."}
  sha256-golden-vectors
  [{:input ""
    :hex "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
   {:input "abc"
    :hex "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
   {:input "hello world"
    :hex "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"}
   {:input (apply str (repeat 55 "a"))
    :hex "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"}
   {:input "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    :hex "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"}
   {:input (apply str (repeat 64 "a"))
    :hex "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"}
   {:input (apply str (repeat 1000 "a"))
    :hex "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"}])

;; =============================================================================
;; Golden Vector Assertions (Both JVM and CLJS)
;; =============================================================================

(deftest test-canonical-fressian-golden-vectors
  (testing "Exact byte-identical hex output for Canonical Fressian golden vectors"
    (doseq [[label val hex] canonical-fressian-golden-vectors]
      (let [encoded (fressian/encode-canonical val)
            actual-hex (fressian/bytes->hex encoded)]
        (is (= hex actual-hex)
            (str "Golden vector failed for: " label))
        (let [decoded (fressian/decode encoded)]
          (if (fressian/bytes? val)
            (is (fressian/byte-array-equals? val decoded))
            (is (= val decoded)
                (str "Decode roundtrip failed for: " label))))))))

(deftest test-sha256-golden-vectors
  (testing "Exact byte-identical hex output for pure synchronous SHA-256 NIST vectors"
    (doseq [{:keys [input hex]} sha256-golden-vectors]
      (is (= hex (crypto/sha256-hex input))))))

(deftest test-map-and-set-order-independence
  (testing "Unordered maps and sets produce byte-identical canonical Fressian bytes"
    (let [m1 {:b 2 :a 1 :c 3}
          m2 (into (sorted-map) {:a 1 :b 2 :c 3})
          m3 (into (sorted-map-by #(compare %2 %1)) {:a 1 :b 2 :c 3})
          s1 #{3 1 2}
          s2 (into (sorted-set) [1 2 3])]
      (is (= (fressian/bytes->hex (fressian/encode-canonical m1))
             (fressian/bytes->hex (fressian/encode-canonical m2))
             (fressian/bytes->hex (fressian/encode-canonical m3))))
      (is (= (fressian/bytes->hex (fressian/encode-canonical s1))
             (fressian/bytes->hex (fressian/encode-canonical s2)))))))

(deftest test-signing-fallback
  (testing "BIP-046 W1b: verify-canonical verifies v2 canonical bytes strictly and rejects legacy pr-str UTF-8 signatures and tampered payloads"
    (let [kp (crypto/generate-keypair)
          payload {:offer-id "off-123" :price 50 :caller "alice"}
          sig-v2 (crypto/sign-canonical (:private kp) payload)
          v1-pr-str-bytes (fressian/utf8->bytes (pr-str payload))
          sig-v1 (crypto/sign (:private kp) v1-pr-str-bytes)]
      (is (and (true? (crypto/verify-canonical (:public kp) payload sig-v2))
               (false? (crypto/verify-canonical (:public kp) payload sig-v1))
               (false? (crypto/verify-canonical (:public kp) (assoc payload :price 999) sig-v2))
               (false? (crypto/verify-canonical (:public kp) (assoc payload :price 999) sig-v1))))
      #?(:clj
         (do
           (is (nil? (ns-resolve 'bitecho.crypto 'verify-with-fallback))
               "BIP-046 W1b: verify-with-fallback must be removed")
           (is (nil? (ns-resolve 'bitecho.crypto 'legacy-pr-str-signing-bytes))
               "BIP-046 W1b: legacy-pr-str-signing-bytes must be removed")
           (is (nil? (ns-resolve 'bitecho.crypto '*allow-legacy-v1-signing-fallback*))
               "BIP-046 W1b: *allow-legacy-v1-signing-fallback* must be removed"))))))

(deftest test-standard-data-fressian-vectors-decode
  (testing "Decodes standard org.clojure/data.fressian byte sequences on both JVM and CLJS"
    ;; Priority cached map: {:a 1, :b "hello"}
    (let [m-bytes (fressian/hex->bytes "c0e8caf7cddb6101caf7cddb62df68656c6c6f")
          m-decoded (fressian/decode m-bytes)]
      (is (= {:a 1 :b "hello"} m-decoded)))
    ;; Priority cached keyword: :foo/bar
    (let [kw-bytes (fressian/hex->bytes "cacddd666f6fcddd626172")
          kw-decoded (fressian/decode kw-bytes)]
      (is (= :foo/bar kw-decoded)))
    ;; Astral string: "😀"
    (let [astral-bytes (fressian/hex->bytes "e0eda0bdedb880")
          astral-decoded (fressian/decode astral-bytes)]
      (is (= "😀" astral-decoded)))
    ;; Mixed astral string: "hi 🌍🚀!"
    (let [mixed-bytes (fressian/hex->bytes "e310686920eda0bcedbc8deda0bdedba8021")
          mixed-decoded (fressian/decode mixed-bytes)]
      (is (= "hi 🌍🚀!" mixed-decoded)))))

#?(:clj
   (deftest test-data-fressian-reader-compatibility
     (testing "Standard org.clojure/data.fressian reads canonical Fressian encoded bytes"
       (doseq [[label val] canonical-fressian-golden-vectors]
         (let [encoded (fressian/encode-canonical val)
               std-read (data-fressian/read (java.nio.ByteBuffer/wrap encoded))]
           (if (fressian/bytes? val)
             (is (fressian/byte-array-equals? val std-read) (str "data.fressian read bytes mismatch for: " label))
             (is (= (if (vector? val) (seq val) val)
                    (if (instance? java.util.List std-read) (seq std-read) std-read))
                 (str "data.fressian read mismatch for: " label))))))))

#?(:clj
   (defspec ^{:doc "Property: Bidirectional roundtrip between canonical encoder and standard data.fressian including astral characters."}
     prop-data-fressian-bidirectional-astral-roundtrip 50
     (for-all [s (gen/one-of [gen/string (gen/return "😀") (gen/return "hi 🌍🚀!")])]
              (let [canon-bytes (fressian/encode-canonical s)
                    read-by-std (data-fressian/read (java.nio.ByteBuffer/wrap canon-bytes))
                    std-bytes (fressian/write-standard-fressian s)
                    read-by-canon (fressian/decode std-bytes)]
                (and (= s read-by-std)
                     (= s read-by-canon))))))

;; =============================================================================
;; Generative Property Tests
;; =============================================================================

(def ^{:doc "Generator for primitive leaf values."} gen-leaf
  (gen/one-of
   [gen/small-integer
    gen/large-integer
    (gen/return nil)
    gen/boolean
    gen/string-alphanumeric
    gen/string
    gen/keyword
    gen/keyword-ns]))

(def ^{:doc "Generator for nested portable Clojure data structures."} gen-portable-value
  (gen/recursive-gen
   (fn [inner]
     (gen/one-of
      [(gen/vector inner 0 5)
       (gen/fmap set (gen/vector inner 0 5))
       (gen/map gen/keyword inner {:max-elements 5})]))
   gen-leaf))

(defspec ^{:doc "Property: Arbitrary portable data structures roundtrip through encode-canonical and decode."}
  prop-canonical-fressian-roundtrip 50
  (for-all [val gen-portable-value]
           (let [encoded (fressian/encode-canonical val)
                 decoded (fressian/decode encoded)]
             (= val decoded))))

(defspec ^{:doc "Property: Map key order does not alter canonical Fressian bytes."}
  prop-canonical-fressian-map-set-order-independence 50
  (for-all [kvs (gen/vector (gen/tuple gen/keyword gen/small-integer) 1 6)]
           (let [m1 (into {} kvs)
                 m2 (into (sorted-map) kvs)
                 m3 (into (sorted-map-by #(compare %2 %1)) kvs)
                 h1 (fressian/bytes->hex (fressian/encode-canonical m1))
                 h2 (fressian/bytes->hex (fressian/encode-canonical m2))
                 h3 (fressian/bytes->hex (fressian/encode-canonical m3))]
             (and (= h1 h2) (= h2 h3)))))

#?(:clj
   (defspec ^{:doc "Property: Vectors of JVM Byte and Short primitives (e.g. (vec byte-array) in transfer receipts) roundtrip cleanly through encode-wire and decode-wire without throwing."}
     prop-encode-wire-byte-short-vector-roundtrip 50
     (for-all [raw-bytes gen/bytes
               raw-shorts (gen/vector (gen/choose -32768 32767) 0 16)]
              (let [byte-vec (vec raw-bytes)
                    short-vec (mapv short raw-shorts)
                    envelope {:type :propose
                              :payload [{:receipt-id "transfer:test"
                                         :type :transfer
                                         :payload-bytes byte-vec
                                         :short-seq short-vec}]}
                    wire (fressian/encode-wire envelope)
                    decoded (fressian/decode-wire wire)]
                (and (= (mapv long byte-vec) (get-in decoded [:payload 0 :payload-bytes]))
                     (= (mapv long short-vec) (get-in decoded [:payload 0 :short-seq])))))))

(def ^:private gen-lz4-adversarial-bytes
  (gen/one-of
   [(gen/return (fressian/utf8->bytes ""))
    (gen/return (fressian/utf8->bytes "x"))
    (gen/return (fressian/utf8->bytes "0123456789ab"))
    (gen/return (fressian/utf8->bytes "0123456789abc"))
    (gen/return (fressian/utf8->bytes "0123456789abcde"))
    (gen/fmap (fn [n] (fressian/utf8->bytes (apply str (repeat n "A")))) (gen/choose 1 600))
    (gen/fmap (fn [n] (fressian/utf8->bytes (apply str (repeat n "\u0000")))) (gen/choose 1 600))
    (gen/fmap (fn [[pat n]] (fressian/utf8->bytes (apply str (repeat n pat))))
              (gen/tuple (gen/not-empty gen/string-alphanumeric) (gen/choose 2 80)))
    (gen/fmap (fn [bs]
                #?(:clj (byte-array (map unchecked-byte bs))
                   :cljs (js/Uint8Array. (clj->js (map #(bit-and % 0xFF) bs)))))
              (gen/vector (gen/choose 0 255) 0 512))]))

(defspec ^{:doc "Property: Pure-CLJC LZ4 block compressor and decompressor round-trip across adversarial inputs."}
  prop-lz4-block-codec-cross-reference-and-adversarial 100
  (for-all [input-bytes gen-lz4-adversarial-bytes]
           (let [orig-len (fressian/count-bytes input-bytes)
                 cljc-compressed (fressian/lz4-compress-block input-bytes)
                 cljc-roundtrip (fressian/lz4-decompress-block cljc-compressed orig-len)]
             (= (fressian/bytes->hex input-bytes)
                (fressian/bytes->hex cljc-roundtrip)))))

(deftest test-wire-compression-btec-framing-and-fail-closed
  (testing "Small payloads (<= 1 KiB) and incompressible payloads stay uncompressed; > 1 KiB compressible payloads use BTEC + 0x01 LZ4 framing"
    (let [small {:type :vote :epoch 7 :voter "abc"}
          small-wire (fressian/encode-wire small)
          _ (is (not (fressian/btec-compressed-frame? small-wire)))
          _ (is (= small (fressian/decode-wire small-wire)))
          ;; 1-2 byte Fressian frame starting with 0x42 (Fressian INT_PACKED_2 tag) must NOT be treated as BTEC
          packed-int-wire (fressian/hex->bytes "4201")
          _ (is (not (fressian/btec-compressed-frame? packed-int-wire)))
          _ (is (integer? (fressian/decode-wire packed-int-wire)))
          ;; Compressible > 1 KiB map
          large-map {:type :send-propose
                     :epoch 42
                     :ancestors (vec (repeat 20 {:proposer "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                                                 :parent-hash "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                                                 :payload [{:type :transfer :amount 5000 :seq 1}]}))}
          uncomp-wire (fressian/encode-wire-uncompressed large-map)
          comp-wire (fressian/encode-wire large-map)]
      (is (and (> (fressian/count-bytes uncomp-wire) 1024)
               (fressian/btec-compressed-frame? comp-wire)
               (< (fressian/count-bytes comp-wire) (fressian/count-bytes uncomp-wire))
               (= large-map (fressian/decode-wire comp-wire))
               (= large-map (fressian/decode-wire uncomp-wire))))
      #?(:clj
         (let [bigint-map {:type :bigint-check :val 123N :huge -999999999999999999999999999999N}
               bigint-wire (fressian/encode-wire bigint-map)]
           (is (= bigint-map (fressian/decode-wire bigint-wire)))
           (is (= bigint-map (fressian/decode (fressian/encode-canonical bigint-map))))))))

  (testing "Fail-closed rejection of unknown compression tag, > 1 MiB decompressed size, and truncated/corrupt BTEC frames"
    ;; 1. Unknown tag 0x02 (GZIP dropped / reserved) fails closed
    (let [bad-tag-frame (fressian/concat-bytes
                         (fressian/utf8->bytes "BTEC")
                         (fressian/hex->bytes "020000010011223344"))]
      (is (nil? (fressian/decode-wire bad-tag-frame)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                            #"Unsupported BTEC compression tag"
                            (fressian/decode-wire-strict bad-tag-frame))))
    ;; 2. Claimed orig-len > 1 MiB (0x00200000 = 2 MiB) fails closed
    (let [bomb-frame (fressian/concat-bytes
                      (fressian/utf8->bytes "BTEC")
                      (fressian/hex->bytes "010020000000"))]
      (is (nil? (fressian/decode-wire bomb-frame)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                            #"exceeds 1 MiB"
                            (fressian/decode-wire-strict bomb-frame))))
    ;; 3. Truncated BTEC header (< 9 bytes) fails closed
    (let [trunc-frame (fressian/utf8->bytes "BTEC\u0001\u0000")]
      (is (nil? (fressian/decode-wire trunc-frame)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                            #"Truncated BTEC"
                            (fressian/decode-wire-strict trunc-frame))))
    ;; 4. Corrupt LZ4 offset (offset > out-pos) fails closed
    (let [corrupt-lz4 (fressian/concat-bytes
                       (fressian/utf8->bytes "BTEC")
                       (fressian/hex->bytes "01000000201041ff0000"))]
      (is (nil? (fressian/decode-wire corrupt-lz4)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                            #"Corrupt LZ4"
                            (fressian/decode-wire-strict corrupt-lz4))))))

#?(:cljs
   (deftest test-bip028-phase0-compact-decoded-bytes-copies-node-buffer
     (testing "BIP-028 Phase 0: compact-decoded-bytes & decode-wire copy Node.js Buffer views into independent exact-size ArrayBuffers (never Buffer.prototype.slice zero-copy)"
       (when (exists? js/Buffer)
         (let [slab (.alloc js/Buffer 65536 0x42)
               sub (.subarray slab 100 132)
               compacted (fressian/compact-decoded-bytes sub)]
           (is (= 32 (.-byteLength compacted)))
           (is (= 32 (.-byteLength (.-buffer compacted)))
               "Compacted Buffer slice MUST have exact-size backing ArrayBuffer, not 64 KiB slab")
           (is (not (identical? (.-buffer compacted) (.-buffer slab)))
               "Compacted Buffer slice MUST NOT alias parent Buffer's ArrayBuffer")
           ;; Also verify full decode-wire when input is a Node.js Buffer view over a 64 KiB slab
           (let [payload {:sig (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")}
                 wire (fressian/encode-wire payload)
                 wire-slab (.alloc js/Buffer 65536 0)
                 _ (.set wire-slab wire 512)
                 wire-buf (.subarray wire-slab 512 (+ 512 (.-byteLength wire)))
                 decoded (fressian/decode-wire wire-buf)
                 sig (:sig decoded)]
             (is (= 32 (.-byteLength sig)))
             (is (= 32 (.-byteLength (.-buffer sig)))
                 "Decoded :sig from Node Buffer slab MUST have exact-size ArrayBuffer")
             (is (not (identical? (.-buffer sig) (.-buffer wire-slab)))
                 "Decoded :sig MUST NOT pin the 64 KiB wire slab ArrayBuffer")))))))

(defspec ^{:doc "Generative invariants for consolidated schema and fx helpers."}
  prop-consolidated-schema-helpers
  40
  (for-all [n gen/small-integer
            s gen/string-alphanumeric
            k gen/keyword
            hex-chars (gen/vector (gen/elements (seq "0123456789abcdefABCDEF")) 64)]
           (let [cid-raw (apply str hex-chars)
                 sm (sorted-map "alpha" 1 "beta" 2)
                 d-fx (fx/diag-fx :test-code {:n n})
                 f-fx (fx/fail-diag :test-err {:n n})]
             (and (= (long n) (schema/long0 n))
                  (= 0 (schema/long0 nil))
                  (= (long n) (schema/parse-long-safe (str " " n " ")))
                  (= :fallback (schema/parse-long-safe "not-a-num" :fallback))
                  (= 1 (schema/safe-map-get sm "alpha"))
                  (= :miss (schema/safe-map-get sm k :miss))
                  (schema/valid-cid64? cid-raw)
                  (= (schema/normalize-hex cid-raw) (schema/normalize-cid64 (str " " cid-raw " ")))
                  (schema/valid-cid64-lc? (schema/normalize-cid64 cid-raw))
                  (= (boolean (seq s)) (schema/non-blank-str? s))
                  (= :fx/diagnose (:fx/type d-fx))
                  (= :test-code (:code d-fx))
                  (false? (:ok? f-fx))
                  (= :fx/diagnose (get-in f-fx [:diagnose :fx/type]))))))

(defspec ^{:doc "Generative invariants for consolidated fressian binary helpers."}
  prop-consolidated-binary-helpers
  40
  (for-all [xs (gen/vector (gen/choose 0 255) 0 48)
            ys (gen/vector (gen/choose 0 255) 0 48)
            s gen/string-ascii]
           (let [bx (fressian/to-byte-array xs)
                 by (fressian/to-byte-array ys)
                 joined (fressian/concat-bytes bx by)
                 n1 (count xs)
                 n2 (count ys)
                 s1 (fressian/slice-bytes joined 0 n1)
                 s2 (fressian/slice-bytes-len joined n1 n2)
                 u8-bytes (fressian/utf8->bytes s)]
             (and (= xs (fressian/to-byte-seq bx))
                  (= xs (fressian/to-byte-seq s1))
                  (= ys (fressian/to-byte-seq s2))
                  (= (fressian/count-bytes u8-bytes) (fressian/utf8-byte-len s))
                  (every? true? (map-indexed #(= %2 (fressian/byte-at bx %1)) xs))
                  (if (>= n1 4)
                    (= (fressian/u32 (xs 0) (xs 1) (xs 2) (xs 3))
                       (fressian/read-u32-be bx 0))
                    true)
                  (if (>= n1 2)
                    (= (fressian/u16 (xs 0) (xs 1))
                       (fressian/read-u16-be bx 0))
                    true)))))

(def ^:private gen-rich-chunked-leaf
  (gen/one-of
   [gen/small-integer
    #?(:clj gen/large-integer
       :cljs (gen/large-integer* {:min -9007199254740991 :max 9007199254740991}))
    (gen/double* {:infinite? false :NaN? false})
    (gen/return nil)
    gen/boolean
    gen/string-alphanumeric
    gen/string
    (gen/return "")
    (gen/return "hi 🌍🚀!")
    gen/keyword
    gen/keyword-ns
    gen/symbol
    gen/symbol-ns
    (gen/fmap fressian/to-byte-array (gen/vector (gen/choose 0 255) 0 32))]))

(def ^:private gen-rich-chunked-value
  (gen/recursive-gen
   (fn [inner]
     (gen/one-of
      [(gen/vector inner 0 6)
       (gen/fmap #(apply list %) (gen/vector inner 0 4))
       (gen/fmap set (gen/vector inner 0 5))
       (gen/map gen/keyword inner {:max-elements 6})
       #?(:clj (gen/fmap #(into (sorted-map) %) (gen/map gen/string-alphanumeric inner {:max-elements 5}))
          :cljs (gen/map gen/string-alphanumeric inner {:max-elements 5}))]))
   gen-rich-chunked-leaf))

(defn- normalize-bytes-for-eq
  [x]
  (cond
    (fressian/bytes? x) [:bytes (fressian/bytes->hex x)]
    (map? x) (into {} (map (fn [[k v]] [(normalize-bytes-for-eq k) (normalize-bytes-for-eq v)]) x))
    (set? x) (into #{} (map normalize-bytes-for-eq) x)
    (sequential? x) (mapv normalize-bytes-for-eq x)
    :else x))

(defn- run-chunked-to-bytes
  [val max-items rw]
  (loop [st (fressian/init-chunked-encode
             val
             (cond-> {:max-items-per-step max-items}
               rw (assoc :reusable-writer rw)))]
    (if (:done? st)
      (fressian/finalize-chunked-encode st)
      (recur (fressian/encode-step st)))))

(defspec ^{:doc "BIP-066 Wave 2 Target A: Optimized chunked Fressian encoder uses zero-churn cursor frames (no per-item frame map assoc), produces 100% byte-for-byte identical output across slice sizes and reusable writers, and roundtrips identically across all Clojure/CLJS types."}
  prop-bip066-w2-chunked-encode-cursor-byte-identical-and-roundtrip 60
  (for-all [val gen-rich-chunked-value
            max-items (gen/choose 1 24)]
           (let [rw1 (fressian/make-reusable-writer 256)
                 rw2 (fressian/make-reusable-writer 256)
                 b-chunked (run-chunked-to-bytes val max-items nil)
                 b-rw (run-chunked-to-bytes val max-items rw1)
                 b-sync (fressian/encode-with-writer! rw2 val)
                 h-chunked (fressian/bytes->hex b-chunked)
                 h-rw (fressian/bytes->hex b-rw)
                 h-sync (fressian/bytes->hex b-sync)
                 decoded (fressian/decode b-chunked)
                 ;; Step once on a non-empty container to assert cursor frame (not persistent map)
                 probe-st1 (fressian/encode-step (fressian/init-chunked-encode {:a 1 :b [2 3 4]} {:max-items-per-step 1}))
                 top-frame (peek (:stack probe-st1))]
             (and (some? top-frame)
                  (not (map? top-frame))
                  (= h-chunked h-rw)
                  (= h-chunked h-sync)
                  (= (normalize-bytes-for-eq val)
                     (normalize-bytes-for-eq decoded))))))

(deftest test-bip066-w2-chunked-encode-large-validator-state-benchmark
  (testing "BIP-066 Wave 2 Target A: Large nested validator-like state encodes byte-identically across slice sizes using cursor frames"
    (let [state {:epoch 245000
                 :node-id :ns3
                 :ledger (into {}
                               (map (fn [i]
                                      [(str "acct-" i)
                                       {:balance (* i 1000)
                                        :seq i
                                        :tags #{:active :verified}
                                        :deps [(str "d-" i) (str "d-" (inc i))]}]))
                               (range 1200))
                 :blocks (mapv (fn [i]
                                 {:epoch (+ 244800 i)
                                  :hash (str "blk-" i)
                                  :sig (fressian/to-byte-array [1 2 3 4 5 6 7 8])})
                               (range 200))
                 :petnames (into (sorted-map) (map (fn [i] [(str "p" i) (str "pk-" i)])) (range 100))}
          probe-st1 (fressian/encode-step (fressian/init-chunked-encode state {:max-items-per-step 1}))
          rw-chunked (fressian/make-reusable-writer 65536)
          rw-sync (fressian/make-reusable-writer 65536)
          b-chunked (run-chunked-to-bytes state 512 rw-chunked)
          b-sync (fressian/encode-with-writer! rw-sync state)]
      (is (not (map? (peek (:stack probe-st1))))
          "Chunked encoder stack frames MUST be cursor deftypes, not persistent maps")
      (is (= (fressian/bytes->hex b-chunked)
             (fressian/bytes->hex b-sync))
          "Chunked 512-item encode MUST be byte-for-byte identical to synchronous encode-with-writer!")
      (is (= 245000 (:epoch (fressian/decode b-chunked))))
      (is (= 1200 (count (:ledger (fressian/decode b-chunked))))))))

(defspec ^{:doc "BIP-077B: read-edn-bounded roundtrips valid EDN, ignores brackets inside strings, and fails closed on size/depth/tag violations."}
  prop-bip077b-read-edn-bounded-roundtrip-and-bounds 40
  (for-all [m (gen/map gen/keyword (gen/one-of [gen/small-integer gen/string-alphanumeric gen/boolean]) {:max-elements 6})
            pad (gen/choose 1 16)]
           (let [s (pr-str m)
                 err-of (fn [f] (try (f) :no-err (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e (:reason (ex-data e))) (catch #?(:clj Throwable :cljs :default) _ :other-err)))
                 deep (str (apply str (repeat 12 "[")) "1" (apply str (repeat 12 "]")))
                 quoted-deep (pr-str {:s deep})]
             (and (= m (fressian/read-edn-bounded s))
                  (nil? (fressian/read-edn-bounded nil))
                  (= {:s deep} (fressian/read-edn-bounded {:max-depth 4} quoted-deep))
                  (= :edn-size-exceeded (err-of #(fressian/read-edn-bounded {:max-chars (max 1 (- (count s) pad))} (str s (apply str (repeat pad " "))))))
                  (= :edn-depth-exceeded (err-of #(fressian/read-edn-bounded {:max-depth 6} deep)))
                  (not= :no-err (err-of #(fressian/read-edn-bounded "#unknown/tag 1")))))))



