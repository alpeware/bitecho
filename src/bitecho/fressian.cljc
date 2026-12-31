(ns bitecho.fressian
  "Deterministic Canonical Fressian Codec & Wire Envelope Facade for Bitecho.
   Delegates core Fressian binary serialization to pure-CLJC `fressian.core` and
   layered LZ4 (`BTEC`) wire framing to `fressian.lz4` (`alpeware/clj-fressian`),
   while providing Bitecho-specific domain helpers:
   - Recursive stripping of untrusted shell-boundary crypto verification tags.
   - Canonical signing-byte construction and legacy v1 `pr-str` fallback helpers.
   - Legacy Nippy payload detection and transparent JVM rolling-upgrade decoding."
  (:refer-clojure :exclude [bytes?])
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [fressian.core :as fcore]
            [fressian.lz4 :as flz4]))

;; =============================================================================
;; Re-exported Portable Byte & String Utilities
;; =============================================================================

(defn bytes?
  "Returns true if x is a raw byte array (byte[] on JVM, Uint8Array on JS)."
  [x]
  (fcore/bytes? x))

(defn count-bytes
  "Returns the length in bytes of x."
  ^long [x]
  (fcore/count-bytes x))

(defn utf8->bytes
  "Encodes a string to UTF-8 bytes."
  ^bytes [^String s]
  (fcore/utf8->bytes s))

(defn bytes->utf8
  "Decodes UTF-8 bytes to a string."
  [ba]
  (fcore/bytes->utf8 ba))

(defn string->cesu8-bytes
  "Encodes a string as CESU-8 bytes (UTF-16 code units encoded in 1-3 bytes each)."
  [s]
  (fcore/string->cesu8-bytes s))

(defn cesu8-bytes->string
  "Decodes CESU-8 bytes into a string, with permissive 4-byte UTF-8 fallback."
  [ba]
  (fcore/cesu8-bytes->string ba))

(defn byte-array-equals?
  "Checks byte equality between two byte arrays."
  [a b]
  (fcore/byte-array-equals? a b))

(defn concat-bytes
  "Concatenates byte arrays / Uint8Arrays into a single byte array."
  ([] (fcore/concat-bytes))
  ([a] (fcore/concat-bytes a))
  ([a b] (fcore/concat-bytes a b))
  ([a b & more] (apply fcore/concat-bytes a b more)))

(defn bytes->hex
  "Converts a byte array / Uint8Array to a lowercase hex string."
  [ba]
  (fcore/bytes->hex ba))

(defn hex->bytes
  "Converts a hex string to a byte array / Uint8Array."
  [s]
  (fcore/hex->bytes s))

(defn byte-array-compare
  "Lexicographic unsigned byte comparison of two byte arrays."
  [a b]
  (fcore/byte-array-compare a b))

(defn canonical-compare
  "Deterministic total ordering for portable Clojure data structures."
  [a b]
  (fcore/canonical-compare a b))

(defn byte-at
  "Returns the unsigned byte value (0..255) at index `idx` of byte array `bs`."
  ^long [bs idx]
  #?(:clj (bit-and 0xff (int (aget ^bytes bs (int idx))))
     :cljs (bit-and 0xff (aget ^js bs idx))))

(defn slice-bytes
  "Returns a copy of bytes from `start` (inclusive) to `end` (exclusive)."
  [bs start end]
  (let [s (int start)
        e (int end)]
    #?(:clj (let [n (max 0 (- e s))
                  out (byte-array n)]
              (when (pos? n)
                (System/arraycopy ^bytes bs s out 0 n))
              out)
       :cljs (.slice ^js/Uint8Array bs s e))))

(defn slice-bytes-len
  "Returns a copy of `len` bytes starting at `start`."
  [bs start len]
  (slice-bytes bs start (+ (long start) (long len))))

(defn utf8-byte-len
  "Returns the UTF-8 byte length of string `s` (or `0` for nil/non-string)."
  ^long [s]
  (if (string? s)
    (count-bytes (utf8->bytes s))
    0))

(defn to-byte-array
  "Converts a byte array, sequential collection of byte ints (0..255 or signed), or nil
   into a platform byte array (`byte[]` on JVM, `Uint8Array` on CLJS)."
  [x]
  (cond
    (nil? x) #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))
    (bytes? x) x
    (sequential? x) #?(:clj (byte-array (map unchecked-byte x))
                       :cljs (js/Uint8Array. (clj->js (mapv #(bit-and (int %) 0xff) x))))
    :else #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))))

(defn to-byte-seq
  "Normalizes byte array, ByteBuffer/ArrayBuffer/Uint8Array, or sequential collection
   into a vector of unsigned byte ints (0..255)."
  [bytes-or-seq]
  #?(:clj
     (cond
       (bytes? bytes-or-seq) (mapv #(bit-and (int %) 0xff) ^bytes bytes-or-seq)
       (instance? java.nio.ByteBuffer bytes-or-seq)
       (let [dup (.duplicate ^java.nio.ByteBuffer bytes-or-seq)
             arr (byte-array (.remaining dup))]
         (.get dup arr)
         (mapv #(bit-and (int %) 0xff) arr))
       (sequential? bytes-or-seq) (mapv #(bit-and (int %) 0xff) bytes-or-seq)
       :else nil)
     :cljs
     (cond
       (instance? js/Uint8Array bytes-or-seq) (vec (js/Array.from bytes-or-seq))
       (and (exists? js/ArrayBuffer) (instance? js/ArrayBuffer bytes-or-seq))
       (vec (js/Array.from (js/Uint8Array. bytes-or-seq)))
       (and (exists? js/ArrayBuffer) (.isView js/ArrayBuffer bytes-or-seq))
       (vec (js/Array.from (js/Uint8Array. (.-buffer bytes-or-seq)
                                           (.-byteOffset bytes-or-seq)
                                           (.-byteLength bytes-or-seq))))
       (sequential? bytes-or-seq) (mapv #(bit-and (int %) 0xff) bytes-or-seq)
       :else nil)))

(defn to-bytes
  "Normalizes a byte array, sequential collection of byte numbers, hex string, or UTF-8 string
   into a platform byte array (`byte[]` on JVM, `Uint8Array` on CLJS)."
  [x]
  (cond
    (bytes? x) x
    (sequential? x) (to-byte-array x)
    (string? x) (if (and (even? (count x)) (re-matches #"^[0-9a-fA-F]+$" x))
                  (hex->bytes x)
                  (utf8->bytes x))
    :else #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))))

(defn u16
  "Combines two bytes `(b1 b2)` into an unsigned 16-bit big-endian integer."
  ^long [b1 b2]
  (bit-or (bit-shift-left (bit-and (int b1) 0xff) 8)
          (bit-and (int b2) 0xff)))

(defn read-u16-be
  "Reads an unsigned 16-bit big-endian integer from byte array `buf` at offset `idx`."
  ^long [buf idx]
  (let [i (long idx)]
    (u16 (byte-at buf i) (byte-at buf (inc i)))))

(defn u32
  "Combines four bytes `(b1 b2 b3 b4)` into an unsigned 32-bit big-endian integer."
  ^long [b1 b2 b3 b4]
  (+ (* (bit-and (int b1) 0xff) 0x1000000)
     (* (bit-and (int b2) 0xff) 0x10000)
     (* (bit-and (int b3) 0xff) 0x100)
     (bit-and (int b4) 0xff)))

(defn read-u32-be
  "Reads an unsigned 32-bit big-endian integer from byte array `buf` at offset `idx`."
  ^long [buf idx]
  (let [i (long idx)]
    (u32 (byte-at buf i)
         (byte-at buf (+ i 1))
         (byte-at buf (+ i 2))
         (byte-at buf (+ i 3)))))

;; =============================================================================
;; Untrusted Crypto Tag Sanitization & Legacy Nippy Detection
;; =============================================================================

(defn- nth-byte
  "Returns signed byte value at index i from a byte array."
  [ba i]
  #?(:clj  (aget ^bytes ba (int i))
     :cljs (aget ba i)))

(defn nippy-payload?
  "Returns true if the byte array appears to be a Nippy serialized payload
   (starts with Nippy uncompressed magic header 'NPY' [78 80 89] or compressed [0x88 78 80 89])."
  [ba]
  (and (bytes? ba)
       (let [cnt (count-bytes ba)]
         (or (and (>= cnt 3)
                  (= (nth-byte ba 0) 78)
                  (= (nth-byte ba 1) 80)
                  (= (nth-byte ba 2) 89))
             (and (>= cnt 4)
                  (let [b0 (nth-byte ba 0)]
                    (or (= b0 -120) (= b0 136) (= (bit-and b0 0xff) 0x88)))
                  (= (nth-byte ba 1) 78)
                  (= (nth-byte ba 2) 80)
                  (= (nth-byte ba 3) 89))))))

(def ^:private untrusted-crypto-keys
  #{:crypto/verified? :crypto/verified-a? :crypto/verified-b?
    "crypto/verified?" "crypto/verified-a?" "crypto/verified-b?"
    ":crypto/verified?" ":crypto/verified-a?" ":crypto/verified-b?"})

(defn- untrusted-crypto-key? [k]
  (contains? untrusted-crypto-keys k))

(defn strip-untrusted-crypto-tags
  "Recursively removes untrusted shell-boundary crypto tags (:crypto/verified?, :crypto/verified-a?,
   :crypto/verified-b?, and their string equivalents) from data structures (maps, vectors, sets), preserving records."
  [x]
  (cond
    (record? x)
    (reduce-kv (fn [r k v]
                 (if (untrusted-crypto-key? k)
                   (dissoc r k)
                   (assoc r k (strip-untrusted-crypto-tags v))))
               x
               x)

    (map? x)
    (reduce-kv (fn [m k v]
                 (if (untrusted-crypto-key? k)
                   m
                   (assoc m k (strip-untrusted-crypto-tags v))))
               (empty x)
               x)

    (vector? x)
    (mapv strip-untrusted-crypto-tags x)

    (set? x)
    (into (empty x) (map strip-untrusted-crypto-tags x))

    (seq? x)
    (map strip-untrusted-crypto-tags x)

    :else x))

;; =============================================================================
;; Canonical & Standard Fressian Codec Facade
;; =============================================================================

(defn encode-canonical
  "Encodes a Clojure data structure into deterministic Canonical Fressian bytes."
  [val]
  (fcore/encode-canonical val))

(defn encode
  "Encodes a Clojure data structure into Canonical Fressian bytes after normalizing records/queues for wire/persistence."
  [val]
  (fcore/encode-canonical (fcore/normalize-for-wire val)))

(defn compact-decoded-bytes
  "BIP-027 S6.4: On CLJS, copies any decoded `Uint8Array` `.subarray` view whose
   underlying `ArrayBuffer` is larger than its `byteLength` so retained 32B/64B hashes,
   pubkeys, or signatures never pin entire decoded wire packets or snapshot `ArrayBuffer`s.
   On JVM, `Arrays/copyOfRange` already returns exact-size arrays (no-op)."
  [x]
  #?(:clj x
     :cljs
     (cond
       (instance? js/Uint8Array x)
       (if (and (.-buffer x) (not= (.-byteLength x) (.-byteLength (.-buffer x))))
         (let [out (js/Uint8Array. (.-byteLength x))]
           (.set out x)
           out)
         x)

       (record? x)
       (reduce-kv (fn [acc k v]
                    (let [v' (compact-decoded-bytes v)]
                      (if (identical? v v') acc (assoc acc k v'))))
                  x
                  x)

       (map? x)
       (reduce-kv (fn [acc k v]
                    (let [k' (compact-decoded-bytes k)
                          v' (compact-decoded-bytes v)]
                      (if (and (identical? k k') (identical? v v'))
                        acc
                        (-> acc (dissoc k) (assoc k' v')))))
                  x
                  x)

       (vector? x)
       (mapv compact-decoded-bytes x)

       (set? x)
       (into (empty x) (map compact-decoded-bytes) x)

       (seq? x)
       (doall (map compact-decoded-bytes x))

       :else x)))

(defn decode
  "Decodes a Fressian byte array into Clojure persistent data structures
   and recursively strips untrusted shell-boundary crypto tags.
   Compacts decoded CLJS `Uint8Array` views so no slice pins a parent `ArrayBuffer`.
   Rejects legacy Nippy ('NPY') payloads fail-closed (returns nil)."
  [ba]
  (when-not (nippy-payload? ba)
    (compact-decoded-bytes
     (strip-untrusted-crypto-tags (fcore/normalize-decoded-wire (fcore/decode ba))))))

(defn decode-canonical
  "Decodes a canonical Fressian byte array into Clojure persistent data structures."
  [ba]
  (decode ba))

(defn write-standard-fressian
  "Writes val using standard Fressian priority/struct caching via pure-CLJC `fressian.core/write`."
  ^bytes [val & opts]
  (apply fcore/write val opts))

(defn read-standard-fressian
  "Reads bytes using pure-CLJC `fressian.core/read` and compacts CLJS `Uint8Array` slices."
  [ba & opts]
  (compact-decoded-bytes (apply fcore/read ba opts)))

;; =============================================================================
;; Canonical Signing & N/N-1 Rolling Verification Helpers (Standing Constraint 4)
;; =============================================================================

(defn canonical-signing-bytes
  "Encodes payload into deterministic canonical Fressian bytes (v2 format).
   If payload is already a raw byte array, returns it directly.
   Always recursively strips untrusted shell-boundary crypto tags before encoding."
  [payload]
  (if (bytes? payload)
    payload
    (encode-canonical (strip-untrusted-crypto-tags payload))))

;; =============================================================================
;; Wire Normalization & Layered LZ4 (`BTEC`) Wire Codec
;; =============================================================================

(defn normalize-for-wire
  "Recursively pre-normalizes Clojure data structures for wire encoding."
  [x]
  (fcore/normalize-for-wire x))

(defn normalize-decoded-wire
  "Recursively normalizes decoded collections into standard Clojure persistent data structures."
  [x]
  (fcore/normalize-decoded-wire x))

(defn encode-wire-uncompressed
  "Encodes val into canonical zero-backref uncompressed Fressian wire bytes on both JVM and CLJS."
  [val]
  (fcore/encode-canonical (normalize-for-wire val)))

(defn lz4-compress-block
  "Pure-CLJC raw LZ4 block compressor."
  [input-bytes]
  (flz4/lz4-compress-block input-bytes))

(defn lz4-decompress-block
  "Pure-CLJC raw LZ4 block decompressor with strict bounds checking."
  ([compressed-bytes orig-len]
   (flz4/lz4-decompress-block compressed-bytes orig-len))
  ([compressed-bytes start-idx end-idx orig-len]
   (flz4/lz4-decompress-block compressed-bytes start-idx end-idx orig-len)))

(defn btec-compressed-frame?
  "Returns true if ba is a byte array of length >= 4 starting with the 'BTEC' magic header."
  [ba]
  (flz4/btec-compressed-frame? ba))

(declare encode-with-writer!)

(defn encode-wire
  "Encodes val into wire bytes using Fressian, applying synchronous LZ4 block compression
   ('BTEC' + tag 0x01 + 4-byte BE original length) when the uncompressed Fressian payload
   exceeds 1 KiB and the compressed frame is strictly smaller than the raw Fressian bytes.
   Accepts optional `:compress? false` to disable LZ4 framing and optional `:reusable-writer`
   (`make-reusable-writer`) to avoid per-save slab ArrayBuffer churn (BIP-033 M1)."
  [val & {:keys [compress? reusable-writer] :or {compress? true}}]
  (let [raw-bytes (if reusable-writer
                    (encode-with-writer! reusable-writer (normalize-for-wire val) {:no-backrefs? true})
                    (encode-wire-uncompressed val))
        raw-len (count-bytes raw-bytes)]
    (if (and compress? (> raw-len flz4/wire-compression-threshold-bytes))
      (let [compressed (lz4-compress-block raw-bytes)
            comp-len (count-bytes compressed)]
        (if (< (+ 9 comp-len) raw-len)
          (flz4/wrap-btec-lz4-frame compressed raw-len)
          raw-bytes))
      raw-bytes)))

(def false-sentinel
  "Explicit namespaced sentinel to distinguish boolean false from decoding errors or nil."
  :bitecho.fressian/boolean-false-sentinel-v1)

(def decode-error-sentinel
  "Internal sentinel representing a decode error or failure."
  :bitecho.fressian/decode-error-sentinel-v1)

(defn- decode-fressian-or-nippy-bytes
  [ba]
  (let [sentinel decode-error-sentinel]
    (if (nippy-payload? ba)
      sentinel
      (let [raw #?(:clj
                   (try (fcore/read ba)
                        (catch Throwable _
                          (try (fcore/decode ba)
                               (catch Throwable _
                                 sentinel))))
                   :cljs
                   (try (fcore/decode ba)
                        (catch :default _ sentinel)))]
        (if (identical? raw sentinel)
          sentinel
          (strip-untrusted-crypto-tags (normalize-decoded-wire raw)))))))

(declare prescan-fressian-bounds large-wire-bounded-decode-opts)

(defn decode-wire-strict
  "Strictly decodes wire bytes, running iterative zero-backref bounded pre-scanning
   BEFORE `fcore/read`, throwing ExceptionInfo with :reason on BTEC compression or wire
   bounds violations, or returning nil if Fressian decode fails."
  [ba]
  (when (and (bytes? ba) (pos? (count-bytes ba)))
    (let [payload-bytes (if (btec-compressed-frame? ba) (flz4/unwrap-btec-frame ba) ba)
          scan (prescan-fressian-bounds payload-bytes large-wire-bounded-decode-opts)]
      (when-not (:ok? scan)
        (throw (ex-info (str "Wire bounds/tag violation: " (:error scan))
                        {:reason (:error scan) :effects (:effects scan)})))
      (let [decoded (decode-fressian-or-nippy-bytes payload-bytes)]
        (when-not (identical? decoded decode-error-sentinel)
          (compact-decoded-bytes decoded))))))

(def max-local-persistence-decompressed-bytes
  "Maximum allowed uncompressed payload size (32 MiB) when decoding a local-persistence BTEC frame
   (BIP-033 Item 3). Untrusted network `decode-wire` / `decode-wire-strict` remains strictly capped
   at `max-wire-decompressed-bytes` (1 MiB)."
  33554432)

(defn- lz4-decompress-block-bounded
  "Pure-CLJC raw LZ4 block decompressor with explicit `max-bytes` bound for local persistence
   (BIP-033 Item 3, allowing up to 32 MiB local state while keeping network `decode-wire` at 1 MiB)."
  [compressed-bytes start-idx end-idx orig-len max-bytes]
  (let [orig-len (long orig-len)
        start-idx (long start-idx)
        end-idx (long end-idx)
        in-len (- end-idx start-idx)]
    (cond
      (or (neg? orig-len) (> orig-len (long max-bytes)))
      (throw (ex-info (str "BTEC decompressed size exceeds limit: " orig-len)
                      {:reason :decompressed-size-exceeded :orig-len orig-len :max-bytes max-bytes}))

      (zero? orig-len)
      (if (zero? in-len)
        #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))
        (throw (ex-info "Corrupt LZ4 block: non-empty input for zero-length output"
                        {:reason :corrupt-compressed-frame})))

      (<= in-len 0)
      (throw (ex-info "Corrupt LZ4 block: empty input for non-zero output"
                      {:reason :corrupt-compressed-frame}))

      :else
      (let [out #?(:clj (byte-array orig-len) :cljs (js/Uint8Array. orig-len))]
        (loop [in-pos start-idx
               out-pos 0]
          (if (>= in-pos end-idx)
            (if (= out-pos orig-len)
              out
              (throw (ex-info "Corrupt LZ4 block: unexpected end of stream"
                              {:reason :corrupt-compressed-frame})))
            (let [token (fcore/u8 compressed-bytes in-pos)
                  in-pos-1 (inc in-pos)
                  lit-base (unsigned-bit-shift-right token 4)
                  [lit-len in-pos-2] (if (= lit-base 15)
                                       (loop [acc 15
                                              p in-pos-1]
                                         (when (>= p end-idx)
                                           (throw (ex-info "Corrupt LZ4 block: truncated literal length"
                                                           {:reason :corrupt-compressed-frame})))
                                         (let [b (fcore/u8 compressed-bytes p)
                                               next-acc (+ acc b)]
                                           (when (> next-acc orig-len)
                                             (throw (ex-info "Corrupt LZ4 block: literal length overflow"
                                                             {:reason :corrupt-compressed-frame})))
                                           (if (= b 255)
                                             (recur next-acc (inc p))
                                             [next-acc (inc p)])))
                                       [lit-base in-pos-1])
                  lit-end-in (+ in-pos-2 lit-len)
                  lit-end-out (+ out-pos lit-len)]
              (when (or (> lit-end-in end-idx) (> lit-end-out orig-len))
                (throw (ex-info "Corrupt LZ4 block: literal copy out of bounds"
                                {:reason :corrupt-compressed-frame})))
              (loop [i 0]
                (when (< i lit-len)
                  (fcore/aset-u8! out (+ out-pos i) (fcore/u8 compressed-bytes (+ in-pos-2 i)))
                  (recur (inc i))))
              (if (= lit-end-in end-idx)
                (if (= lit-end-out orig-len)
                  out
                  (throw (ex-info "Corrupt LZ4 block: output size mismatch after final literals"
                                  {:reason :corrupt-compressed-frame})))
                (do
                  (when (> (+ lit-end-in 2) end-idx)
                    (throw (ex-info "Corrupt LZ4 block: truncated match offset"
                                    {:reason :corrupt-compressed-frame})))
                  (let [offset (bit-or (fcore/u8 compressed-bytes lit-end-in)
                                       (bit-shift-left (fcore/u8 compressed-bytes (inc lit-end-in)) 8))
                        in-pos-3 (+ lit-end-in 2)]
                    (when (or (<= offset 0) (> offset lit-end-out))
                      (throw (ex-info "Corrupt LZ4 block: invalid match offset"
                                      {:reason :corrupt-compressed-frame :offset offset})))
                    (let [m-base (bit-and token 0x0f)
                          [match-len in-pos-4] (if (= m-base 15)
                                                 (loop [acc 19
                                                        p in-pos-3]
                                                   (when (>= p end-idx)
                                                     (throw (ex-info "Corrupt LZ4 block: truncated match length"
                                                                     {:reason :corrupt-compressed-frame})))
                                                   (let [b (fcore/u8 compressed-bytes p)
                                                         next-acc (+ acc b)]
                                                     (when (> (+ lit-end-out next-acc) orig-len)
                                                       (throw (ex-info "Corrupt LZ4 block: match length overflow"
                                                                       {:reason :corrupt-compressed-frame})))
                                                     (if (= b 255)
                                                       (recur next-acc (inc p))
                                                       [next-acc (inc p)])))
                                                 [(+ m-base 4) in-pos-3])
                          match-end-out (+ lit-end-out match-len)
                          match-src (- lit-end-out offset)]
                      (when (> match-end-out orig-len)
                        (throw (ex-info "Corrupt LZ4 block: match copy overrun"
                                        {:reason :corrupt-compressed-frame})))
                      (loop [i 0]
                        (when (< i match-len)
                          (fcore/aset-u8! out (+ lit-end-out i) (fcore/u8 out (+ match-src i)))
                          (recur (inc i))))
                      (recur in-pos-4 match-end-out))))))))))))

(defn- unwrap-local-btec-frame
  "Pure-CLJC BTEC+LZ4 unwrapper for local persistence files with a `max-bytes` bound (default 32 MiB)."
  [ba max-bytes]
  (let [n (count-bytes ba)]
    (when (< n 9)
      (throw (ex-info "Truncated BTEC frame" {:reason :corrupt-compressed-frame :bytes n})))
    (let [tag (fcore/u8 ba 4)
          orig-len (+ (* (fcore/u8 ba 5) 16777216)
                      (* (fcore/u8 ba 6) 65536)
                      (* (fcore/u8 ba 7) 256)
                      (fcore/u8 ba 8))]
      (when (not= tag flz4/btec-tag-lz4)
        (throw (ex-info "Unknown BTEC compression tag" {:reason :unknown-compression-tag :tag tag})))
      (lz4-decompress-block-bounded ba 9 n orig-len max-bytes))))

(defn decode-wire
  "Decodes wire bytes into Clojure persistent data structures."
  [ba]
  (try
    (decode-wire-strict ba)
    (catch #?(:clj Throwable :cljs :default) _
      nil)))

;; =============================================================================
;; Bounded Iterative Fressian Wire Pre-Scanner & Decoder (BIP-059 S5-1a, Axiom M1)
;; =============================================================================

(def wire-class-max-bytes
  "Synchronized raw + BTEC decompressed byte caps per untrusted wire traffic class."
  {:unanchored-dtls 16384
   :standard 65536
   :cas-chunk 262144})

(def default-bounded-decode-opts
  "Default strict decode-time bounds for canonical Envelope v2 wire ingress."
  {:class :standard
   :max-depth 32
   :max-nodes 4096
   :max-collection-len 1024
   :allow-backrefs? false
   :allow-scalar-backrefs-only? false
   :forbidden-tags #{fcore/tag-regex
                     fcore/tag-uri
                     fcore/tag-bigint
                     fcore/tag-bigdec
                     fcore/tag-sym
                     fcore/tag-structtype
                     fcore/tag-long-array
                     fcore/tag-double-array
                     fcore/tag-boolean-array
                     fcore/tag-int-array
                     fcore/tag-float-array
                     fcore/tag-object-array}})

(def large-wire-bounded-decode-opts
  "Bounded decode-time limits for large legitimate wire/blob payloads (validator
   snapshots, chunked blobs, VCS trees, peer anti-entropy sync, preserved-accounts,
   and gossip/mesh payloads) up to 4 MiB, enforcing iterative depth/node/collection/tag
   bounds fail-closed before Fressian decode."
  {:max-raw-bytes 4194304
   :max-decompressed-bytes 4194304
   :max-depth 64
   :max-nodes 131072
   :max-collection-len 65536
   :allow-backrefs? false
   :allow-scalar-backrefs-only? false
   :forbidden-tags #{fcore/tag-regex
                     fcore/tag-bigdec
                     fcore/tag-structtype}})

(def local-persistence-bounded-decode-opts
  "Bounded decode-time limits for local persistence files up to 32 MiB.
   Allows priority-cache backrefs ONLY on trusted local-disk reads for seamless restart
   upgrades of pre-BIP-077A `:reusable-writer` files while keeping all untrusted wire
   profiles `:allow-backrefs? false` and all new local writes zero-backref."
  (assoc large-wire-bounded-decode-opts
         :max-raw-bytes max-local-persistence-decompressed-bytes
         :max-decompressed-bytes max-local-persistence-decompressed-bytes
         :max-nodes 1048576
         :max-collection-len 262144
         :allow-backrefs? true))

(defn- bounded-diag-fail
  [code detail]
  {:ok? false
   :error code
   :effects [(merge detail
                    {:fx/type :fx/diagnose
                     :code code
                     :severity :error})]})

(defn- prescan-read-packed-int
  "Reads a Fressian packed or explicit 64-bit integer at `pos` in `ba` (`len` bytes),
   returning exact `[val next-pos]` (or `nil` if truncated/not an integer code).
   Decodes 6B (`120..123`), 7B (`124..127`), and 8B `tag-int` (`248`) accurately so
   oversized/non-minimal length encodings can never bypass `prescan-fressian-bounds` (Vector H1)."
  [ba ^long len ^long pos]
  (when (< pos len)
    (let [code (fcore/u8 ba pos)
          p1 (inc pos)]
      (cond
        (= code 255) [-1 p1]
        (<= 0 code 63) [code p1]

        (<= 64 code 95)
        (when (< p1 len)
          [(+ (bit-shift-left (- code 80) 8) (fcore/u8 ba p1)) (+ pos 2)])

        (<= 96 code 111)
        (when (<= (+ pos 3) len)
          [(+ (bit-shift-left (- code 104) 16)
              (bit-shift-left (fcore/u8 ba p1) 8)
              (fcore/u8 ba (+ pos 2)))
           (+ pos 3)])

        (<= 112 code 115)
        (when (<= (+ pos 4) len)
          [(+ (bit-shift-left (- code 114) 24)
              (bit-shift-left (fcore/u8 ba p1) 16)
              (bit-shift-left (fcore/u8 ba (+ pos 2)) 8)
              (fcore/u8 ba (+ pos 3)))
           (+ pos 4)])

        (<= 116 code 119)
        (when (<= (+ pos 5) len)
          (let [b0 (- code 118)
                v (+ (* b0 4294967296)
                     (* (fcore/u8 ba p1) 16777216)
                     (* (fcore/u8 ba (+ pos 2)) 65536)
                     (* (fcore/u8 ba (+ pos 3)) 256)
                     (fcore/u8 ba (+ pos 4)))]
            [v (+ pos 5)]))

        (<= 120 code 123)
        (when (<= (+ pos 6) len)
          (let [b0 (- code 122)
                b1 (fcore/u8 ba p1)
                b2 (fcore/u8 ba (+ pos 2))
                b3 (fcore/u8 ba (+ pos 3))
                b4 (fcore/u8 ba (+ pos 4))
                b5 (fcore/u8 ba (+ pos 5))
                v #?(:clj (+ (bit-shift-left (long b0) 40)
                             (bit-shift-left (long b1) 32)
                             (bit-shift-left (long b2) 24)
                             (bit-shift-left (long b3) 16)
                             (bit-shift-left (long b4) 8)
                             (long b5))
                     :cljs (let [hi (+ (bit-shift-left b0 16) (bit-shift-left b1 8) b2)
                                 lo (+ (bit-shift-left b3 16) (bit-shift-left b4 8) b5)]
                             (+ (* hi 16777216) lo)))]
            [v (+ pos 6)]))

        (<= 124 code 127)
        (when (<= (+ pos 7) len)
          (let [b0 (- code 126)
                b1 (fcore/u8 ba p1)
                b2 (fcore/u8 ba (+ pos 2))
                b3 (fcore/u8 ba (+ pos 3))
                b4 (fcore/u8 ba (+ pos 4))
                b5 (fcore/u8 ba (+ pos 5))
                b6 (fcore/u8 ba (+ pos 6))
                v #?(:clj (+ (bit-shift-left (long b0) 48)
                             (bit-shift-left (long b1) 40)
                             (bit-shift-left (long b2) 32)
                             (bit-shift-left (long b3) 24)
                             (bit-shift-left (long b4) 16)
                             (bit-shift-left (long b5) 8)
                             (long b6))
                     :cljs (js/Number
                            (js/BigInt.asIntN
                             64
                             (bit-or
                              (bit-shift-left (js/BigInt b0) (js/BigInt 48))
                              (bit-shift-left (js/BigInt b1) (js/BigInt 40))
                              (bit-shift-left (js/BigInt b2) (js/BigInt 32))
                              (bit-shift-left (js/BigInt b3) (js/BigInt 24))
                              (bit-shift-left (js/BigInt b4) (js/BigInt 16))
                              (bit-shift-left (js/BigInt b5) (js/BigInt 8))
                              (js/BigInt b6)))))]
            [v (+ pos 7)]))

        (= code fcore/tag-int)
        (when (<= (+ pos 9) len)
          (let [b0 (fcore/u8 ba p1)
                b1 (fcore/u8 ba (+ pos 2))
                b2 (fcore/u8 ba (+ pos 3))
                b3 (fcore/u8 ba (+ pos 4))
                b4 (fcore/u8 ba (+ pos 5))
                b5 (fcore/u8 ba (+ pos 6))
                b6 (fcore/u8 ba (+ pos 7))
                b7 (fcore/u8 ba (+ pos 8))
                v #?(:clj (+ (bit-shift-left (long b0) 56)
                             (bit-shift-left (long b1) 48)
                             (bit-shift-left (long b2) 40)
                             (bit-shift-left (long b3) 32)
                             (bit-shift-left (long b4) 24)
                             (bit-shift-left (long b5) 16)
                             (bit-shift-left (long b6) 8)
                             (long b7))
                     :cljs (js/Number
                            (js/BigInt.asIntN
                             64
                             (bit-or
                              (bit-shift-left (js/BigInt b0) (js/BigInt 56))
                              (bit-shift-left (js/BigInt b1) (js/BigInt 48))
                              (bit-shift-left (js/BigInt b2) (js/BigInt 40))
                              (bit-shift-left (js/BigInt b3) (js/BigInt 32))
                              (bit-shift-left (js/BigInt b4) (js/BigInt 24))
                              (bit-shift-left (js/BigInt b5) (js/BigInt 16))
                              (bit-shift-left (js/BigInt b6) (js/BigInt 8))
                              (js/BigInt b7)))))]
            [v (+ pos 9)]))

        :else nil))))

(defn- prescan-skip-chunked
  "Iteratively skips a chunked bytes/string sequence (`chunk-tag`, `final-tag`,
   `packed-start`, `packed-end`) starting right after the initial `chunk-tag`."
  [ba len start-pos chunk-tag final-tag packed-start packed-end max-nodes nodes]
  (let [len (long len)
        chunk-tag (long chunk-tag)
        final-tag (long final-tag)
        packed-start (long packed-start)
        packed-end (long packed-end)
        max-nodes (long max-nodes)]
    (loop [p (long start-pos)
           n (long nodes)
           first? true]
      (cond
        (> n max-nodes) {:error :wire-nodes-exceeded :detail {:nodes n :max-nodes max-nodes}}
        (>= p len) {:error :wire-truncated :detail {:pos p :len len}}
        first?
        (if-let [[clen p1] (prescan-read-packed-int ba len p)]
          (if (or (neg? clen) (> clen (- len p1)))
            {:error :wire-truncated :detail {:pos p1 :chunk-len clen :len len}}
            (recur (+ p1 clen) (inc n) false))
          {:error :wire-malformed :detail {:pos p}})
        :else
        (let [c (fcore/u8 ba p)
              p1 (inc p)]
          (cond
            (= c chunk-tag)
            (if-let [[clen p2] (prescan-read-packed-int ba len p1)]
              (if (or (neg? clen) (> clen (- len p2)))
                {:error :wire-truncated :detail {:pos p2 :chunk-len clen :len len}}
                (recur (+ p2 clen) (inc n) false))
              {:error :wire-malformed :detail {:pos p1}})

            (<= packed-start c (dec packed-end))
            (let [clen (- c packed-start)]
              (if (> clen (- len p1))
                {:error :wire-truncated :detail {:pos p1 :chunk-len clen :len len}}
                {:ok? true :pos (+ p1 clen) :nodes (inc n)}))

            (= c final-tag)
            (if-let [[clen p2] (prescan-read-packed-int ba len p1)]
              (if (or (neg? clen) (> clen (- len p2)))
                {:error :wire-truncated :detail {:pos p2 :chunk-len clen :len len}}
                {:ok? true :pos (+ p2 clen) :nodes (inc n)})
              {:error :wire-malformed :detail {:pos p1}})

            :else
            {:error :wire-malformed :detail {:pos p :code c}}))))))

(defn- backref-code?
  [code]
  (or (= code fcore/tag-put-priority-cache)
      (<= fcore/tag-priority-cache-packed-start code (dec fcore/tag-priority-cache-packed-end))
      (= code fcore/tag-get-priority-cache)
      (<= fcore/tag-struct-cache-packed-start code (dec fcore/tag-struct-cache-packed-end))
      (= code fcore/tag-struct)
      (= code fcore/tag-reset-caches)
      (= code fcore/tag-precache)))

(defn- scalar-cacheable-opcode?
  "True iff `opcode` begins a non-container scalar value safe to place in Fressian's
   priority cache without enabling Billion Laughs DAG expansion (`BIP-059 S5-1b`)."
  [opcode]
  (or (= opcode fcore/tag-null)
      (= opcode fcore/tag-true)
      (= opcode fcore/tag-false)
      (= opcode fcore/tag-double-0)
      (= opcode fcore/tag-double-1)
      (= opcode 255)
      (<= 0 opcode 127)
      (= opcode fcore/tag-int)
      (= opcode fcore/tag-float)
      (= opcode fcore/tag-double)
      (<= fcore/tag-bytes-packed-length-start opcode (dec fcore/tag-bytes-packed-length-end))
      (= opcode fcore/tag-bytes)
      (= opcode fcore/tag-bytes-chunk)
      (<= fcore/tag-string-packed-length-start opcode (dec fcore/tag-string-packed-length-end))
      (= opcode fcore/tag-string)
      (= opcode fcore/tag-string-chunk)
      (= opcode fcore/tag-key)
      (= opcode fcore/tag-sym)
      (= opcode fcore/tag-uuid)
      (= opcode fcore/tag-inst)
      (= opcode fcore/tag-uri)))

(defn prescan-fressian-bounds
  "Zero-recursion iterative Fressian byte-stream pre-scanner (`BIP-059 S5-1a/S5-1b`, Axiom M1).
   Validates `max-depth`, `max-nodes`, `max-collection-len`, `:allow-backrefs?`,
   `:allow-scalar-backrefs-only?`, and `:forbidden-tags` strictly BEFORE `fressian/read` /
   `fressian/decode` runs, preventing JVM `StackOverflowError`, priority-cache Billion Laughs
   DAG bombs, and unsafe tag execution."
  ([ba] (prescan-fressian-bounds ba {}))
  ([ba opts]
   (let [{:keys [max-depth max-nodes max-collection-len allow-backrefs?
                 allow-scalar-backrefs-only? forbidden-tags]}
         (merge default-bounded-decode-opts opts)
         len (if (bytes? ba) (count-bytes ba) 0)]
     (cond
       (or (not (bytes? ba)) (zero? len))
       (bounded-diag-fail :wire-empty {})

       (nippy-payload? ba)
       (bounded-diag-fail :env2-forbidden-wire-tag {:tag :nippy})

       :else
       ;; Stack entries: [frame-kind frame-val frame-depth]
       ;; Tracking explicit `frame-depth` ensures nested 1-element lists (`[:fixed 1 d]`)
       ;; increment AST nesting depth accurately even when the parent's remaining count hits 0!
       (loop [pos 0
              stack [[:fixed 1 0]]
              nodes 0
              peak-depth 0
              backrefs-seen 0
              peak-coll 0]
         (cond
           (> nodes (long max-nodes))
           (bounded-diag-fail :wire-nodes-exceeded {:nodes nodes :max-nodes max-nodes})

           (empty? stack)
           (if (or (= pos len)
                   (and (= (+ pos 12) len)
                        (= 207 (fcore/u8 ba pos))
                        (= 207 (fcore/u8 ba (+ pos 1)))
                        (= 207 (fcore/u8 ba (+ pos 2)))
                        (= 207 (fcore/u8 ba (+ pos 3)))))
             {:ok? true
              :stats {:depth peak-depth
                      :nodes nodes
                      :backrefs-seen backrefs-seen
                      :peak-collection-len peak-coll
                      :bytes-scanned pos
                      :total-bytes len}}
             (bounded-diag-fail :wire-trailing-bytes {:pos pos :len len}))

           :else
           (let [[frame-kind frame-val frame-depth] (peek stack)
                 rest-stack (pop stack)
                 fdepth (long frame-depth)
                 peak' (max peak-depth fdepth)]
             (cond
               (> fdepth (long max-depth))
               (bounded-diag-fail :wire-depth-exceeded {:depth fdepth :max-depth max-depth})

               (and (= frame-kind :fixed) (zero? (long frame-val)))
               (recur pos rest-stack nodes peak' backrefs-seen peak-coll)

               (and (= frame-kind :open-list) (>= pos len))
               (recur pos rest-stack nodes peak' backrefs-seen (max peak-coll (long frame-val)))

               (>= pos len)
               (bounded-diag-fail :wire-truncated {:pos pos :len len})

               :else
               (let [code (fcore/u8 ba pos)
                     p1 (inc pos)]
                 (cond
                   (and (or (= frame-kind :closed-list) (= frame-kind :open-list))
                        (= code fcore/tag-end-collection))
                   (recur p1 rest-stack nodes peak' backrefs-seen (max peak-coll (long frame-val)))

                   (and (or (= frame-kind :closed-list) (= frame-kind :open-list))
                        (>= (long frame-val) (long max-collection-len)))
                   (bounded-diag-fail :wire-collection-len-exceeded
                                      {:count (inc (long frame-val)) :max-collection-len max-collection-len})

                   (and (not allow-backrefs?) (backref-code? code))
                   (bounded-diag-fail :env2-forbidden-wire-backref {:opcode code :pos pos})

                   (and (set? forbidden-tags) (contains? forbidden-tags code))
                   (bounded-diag-fail :env2-forbidden-wire-tag {:opcode code :pos pos})

                   :else
                   (let [stack-after-consume
                         (case frame-kind
                           :fixed (let [rem (dec (long frame-val))]
                                    (if (pos? rem) (conj rest-stack [:fixed rem fdepth]) rest-stack))
                           :closed-list (conj rest-stack [:closed-list (inc (long frame-val)) fdepth])
                           :open-list (conj rest-stack [:open-list (inc (long frame-val)) fdepth]))
                         peak-coll' (if (or (= frame-kind :closed-list) (= frame-kind :open-list))
                                      (max peak-coll (inc (long frame-val)))
                                      peak-coll)
                         child-depth (inc fdepth)
                         nodes' (inc nodes)
                         br' (if (backref-code? code) (inc backrefs-seen) backrefs-seen)]
                     (cond
                       ;; Null, booleans, double-0, double-1
                       (or (= code fcore/tag-null)
                           (= code fcore/tag-true)
                           (= code fcore/tag-false)
                           (= code fcore/tag-double-0)
                           (= code fcore/tag-double-1))
                       (recur p1 stack-after-consume nodes' peak' br' peak-coll')

                       ;; Packed / explicit integers
                       (or (= code 255) (<= 0 code 127) (= code fcore/tag-int))
                       (if-let [[_ next-p] (prescan-read-packed-int ba len pos)]
                         (recur next-p stack-after-consume nodes' peak' br' peak-coll')
                         (bounded-diag-fail :wire-truncated {:pos pos :opcode code}))

                       ;; Float (4 bytes) / Double (8 bytes)
                       (= code fcore/tag-float)
                       (if (<= (+ p1 4) len)
                         (recur (+ p1 4) stack-after-consume nodes' peak' br' peak-coll')
                         (bounded-diag-fail :wire-truncated {:pos pos :opcode code}))

                       (= code fcore/tag-double)
                       (if (<= (+ p1 8) len)
                         (recur (+ p1 8) stack-after-consume nodes' peak' br' peak-coll')
                         (bounded-diag-fail :wire-truncated {:pos pos :opcode code}))

                       ;; Packed bytes / explicit bytes / chunked bytes
                       (<= fcore/tag-bytes-packed-length-start code (dec fcore/tag-bytes-packed-length-end))
                       (let [blen (- code fcore/tag-bytes-packed-length-start)]
                         (if (<= blen (- len p1))
                           (recur (+ p1 blen) stack-after-consume nodes' peak' br' peak-coll')
                           (bounded-diag-fail :wire-truncated {:pos pos :opcode code :blen blen})))

                       (= code fcore/tag-bytes)
                       (if-let [[blen p2] (prescan-read-packed-int ba len p1)]
                         (if (and (>= blen 0) (<= blen (- len p2)))
                           (recur (+ p2 blen) stack-after-consume nodes' peak' br' peak-coll')
                           (bounded-diag-fail :wire-truncated {:pos p2 :blen blen :len len}))
                         (bounded-diag-fail :wire-malformed {:pos p1 :opcode code}))

                       (= code fcore/tag-bytes-chunk)
                       (let [cr (prescan-skip-chunked ba len p1
                                                      fcore/tag-bytes-chunk fcore/tag-bytes
                                                      fcore/tag-bytes-packed-length-start fcore/tag-bytes-packed-length-end
                                                      max-nodes nodes')]
                         (if (:ok? cr)
                           (recur (:pos cr) stack-after-consume (:nodes cr) peak' br' peak-coll')
                           (bounded-diag-fail (:error cr) (:detail cr))))

                       ;; Packed string / explicit string / chunked string
                       (<= fcore/tag-string-packed-length-start code (dec fcore/tag-string-packed-length-end))
                       (let [slen (- code fcore/tag-string-packed-length-start)]
                         (if (<= slen (- len p1))
                           (recur (+ p1 slen) stack-after-consume nodes' peak' br' peak-coll')
                           (bounded-diag-fail :wire-truncated {:pos pos :opcode code :slen slen})))

                       (= code fcore/tag-string)
                       (if-let [[slen p2] (prescan-read-packed-int ba len p1)]
                         (if (and (>= slen 0) (<= slen (- len p2)))
                           (recur (+ p2 slen) stack-after-consume nodes' peak' br' peak-coll')
                           (bounded-diag-fail :wire-truncated {:pos p2 :slen slen :len len}))
                         (bounded-diag-fail :wire-malformed {:pos p1 :opcode code}))

                       (= code fcore/tag-string-chunk)
                       (let [cr (prescan-skip-chunked ba len p1
                                                      fcore/tag-string-chunk fcore/tag-string
                                                      fcore/tag-string-packed-length-start fcore/tag-string-packed-length-end
                                                      max-nodes nodes')]
                         (if (:ok? cr)
                           (recur (:pos cr) stack-after-consume (:nodes cr) peak' br' peak-coll')
                           (bounded-diag-fail (:error cr) (:detail cr))))

                       ;; 2-child tags: KEY (ns, name), SYM (ns, name), BIGDEC (bytes, scale)
                       (or (= code fcore/tag-key)
                           (= code fcore/tag-sym)
                           (= code fcore/tag-bigdec))
                       (recur p1 (conj stack-after-consume [:fixed 2 child-depth]) nodes' peak' br' peak-coll')

                       ;; PUT_PRIORITY_CACHE: when `:allow-scalar-backrefs-only?` is true, reject
                       ;; caching any container opcode to block Billion Laughs DAG bombs on v1 compat.
                       (= code fcore/tag-put-priority-cache)
                       (cond
                         (>= p1 len)
                         (bounded-diag-fail :wire-truncated {:pos p1 :opcode code})

                         (and allow-scalar-backrefs-only?
                              (not (scalar-cacheable-opcode? (fcore/u8 ba p1))))
                         (bounded-diag-fail :wire-container-backref-forbidden
                                            {:pos pos :cached-opcode (fcore/u8 ba p1)})

                         :else
                         (recur p1 (conj stack-after-consume [:fixed 1 child-depth]) nodes' peak' br' peak-coll'))

                       ;; 1-child tags: MAP (list), SET (list), UUID (bytes), INST (long), URI, REGEX, BIGINT, RESET_CACHES
                       (or (= code fcore/tag-map)
                           (= code fcore/tag-set)
                           (= code fcore/tag-uuid)
                           (= code fcore/tag-inst)
                           (= code fcore/tag-uri)
                           (= code fcore/tag-regex)
                           (= code fcore/tag-bigint)
                           (= code fcore/tag-reset-caches))
                       (recur p1 (conj stack-after-consume [:fixed 1 child-depth]) nodes' peak' br' peak-coll')

                       ;; Priority cache lookup (only reachable if allow-backrefs? true)
                       (<= fcore/tag-priority-cache-packed-start code (dec fcore/tag-priority-cache-packed-end))
                       (recur p1 stack-after-consume nodes' peak' br' peak-coll')

                       (= code fcore/tag-get-priority-cache)
                       (if-let [[_ p2] (prescan-read-packed-int ba len p1)]
                         (recur p2 stack-after-consume nodes' peak' br' peak-coll')
                         (bounded-diag-fail :wire-malformed {:pos p1 :opcode code}))

                       ;; Packed list (0..7 items)
                       (<= fcore/tag-list-packed-length-start code (dec fcore/tag-list-packed-length-end))
                       (let [cnt (- code fcore/tag-list-packed-length-start)
                             pc2 (max peak-coll' (long cnt))]
                         (if (> cnt (long max-collection-len))
                           (bounded-diag-fail :wire-collection-len-exceeded {:count cnt :max-collection-len max-collection-len})
                           (if (pos? cnt)
                             (recur p1 (conj stack-after-consume [:fixed cnt child-depth]) nodes' peak' br' pc2)
                             (recur p1 stack-after-consume nodes' peak' br' pc2))))

                       ;; Explicit list
                       (= code fcore/tag-list)
                       (if-let [[cnt p2] (prescan-read-packed-int ba len p1)]
                         (cond
                           (neg? cnt)
                           (bounded-diag-fail :wire-malformed {:pos p1 :count cnt})

                           (> cnt (long max-collection-len))
                           (bounded-diag-fail :wire-collection-len-exceeded {:count cnt :max-collection-len max-collection-len})

                           (pos? cnt)
                           (recur p2 (conj stack-after-consume [:fixed cnt child-depth]) nodes' peak' br' (max peak-coll' (long cnt)))

                           :else
                           (recur p2 stack-after-consume nodes' peak' br' peak-coll'))
                         (bounded-diag-fail :wire-malformed {:pos p1 :opcode code}))

                       ;; Open / closed lists
                       (= code fcore/tag-begin-closed-list)
                       (recur p1 (conj stack-after-consume [:closed-list 0 child-depth]) nodes' peak' br' peak-coll')

                       (= code fcore/tag-begin-open-list)
                       (recur p1 (conj stack-after-consume [:open-list 0 child-depth]) nodes' peak' br' peak-coll')

                       :else
                       (bounded-diag-fail :env2-forbidden-wire-tag {:opcode code :pos pos})))))))))))))

(defn decode-wire-bounded
  "Strict bounded untrusted-wire decoder (`BIP-059 S5-1a`, Axiom M1):
   1. Enforces synchronized `max-raw-bytes` AND `max-decompressed-bytes` bound to the same
      traffic class (`:unanchored-dtls` 16 KiB, `:standard` 64 KiB, `:cas-chunk` 256 KiB).
   2. For BTEC+LZ4 frames, checks `orig-len <= max-decompressed-bytes` BEFORE allocating
      and bounds every byte DURING inflate (`unwrap-local-btec-frame`).
   3. Runs iterative zero-recursion `prescan-fressian-bounds` BEFORE `fressian/read` / `fressian/decode`.
   4. Catches `Throwable` as defense-in-depth and returns `{:ok? true :value v :stats {...}}`
      or `{:ok? false :error kw :effects [...]}`."
  ([ba] (decode-wire-bounded ba {}))
  ([ba opts]
   (let [opts-map (cond
                    (= :large opts) large-wire-bounded-decode-opts
                    (= :local-persistence opts) local-persistence-bounded-decode-opts
                    (keyword? opts) {:class opts}
                    (map? opts) opts
                    :else {})
         merged (merge default-bounded-decode-opts opts-map)
         cls (:class merged)
         class-cap (long (or (get wire-class-max-bytes cls) (:standard wire-class-max-bytes)))
         max-raw (long (or (:max-raw-bytes merged) class-cap))
         max-decomp (long (or (:max-decompressed-bytes merged) class-cap))]
     (cond
       (not (bytes? ba))
       (bounded-diag-fail :wire-malformed {:detail :not-bytes})

       (zero? (count-bytes ba))
       (bounded-diag-fail :wire-empty {})

       (> (count-bytes ba) max-raw)
       (bounded-diag-fail :wire-size-exceeded {:raw-bytes (count-bytes ba) :max-raw-bytes max-raw})

       :else
       (let [unwrap-res
             (if (btec-compressed-frame? ba)
               (try
                 {:ok? true :bytes (unwrap-local-btec-frame ba max-decomp)}
                 (catch #?(:clj Throwable :cljs :default) e
                   (let [r (or (:reason (ex-data e)) :corrupt-compressed-frame)]
                     (bounded-diag-fail r {:raw-bytes (count-bytes ba) :max-decompressed-bytes max-decomp}))))
               {:ok? true :bytes ba})]
         (if-not (:ok? unwrap-res)
           unwrap-res
           (let [payload-bytes (:bytes unwrap-res)
                 scan (prescan-fressian-bounds payload-bytes merged)]
             (if-not (:ok? scan)
               scan
               (let [decoded (decode-fressian-or-nippy-bytes payload-bytes)]
                 (if (identical? decoded decode-error-sentinel)
                   (bounded-diag-fail :wire-decode-failed {:raw-bytes (count-bytes ba)})
                   {:ok? true
                    :value (compact-decoded-bytes decoded)
                    :stats (assoc (:stats scan)
                                  :raw-bytes (count-bytes ba)
                                  :decompressed-bytes (count-bytes payload-bytes))}))))))))))

;; =============================================================================
;; Cooperative Chunked Standard Fressian Encoder (BIP-027 S2, Pure Sans-IO)
;; =============================================================================

(defn decode-local-bounded
  "Decodes local persistence wire bytes using `local-persistence-bounded-decode-opts`, returning `:value`."
  [ba]
  (:value (decode-wire-bounded ba :local-persistence)))

(defn decode-local-persistence-wire
  "Decodes local-persistence Fressian bytes via `decode-wire-bounded` (default 32 MiB)."
  ([ba] (decode-local-bounded ba))
  ([ba max-bytes]
   (:value (decode-wire-bounded ba (assoc local-persistence-bounded-decode-opts
                                          :max-raw-bytes max-bytes :max-decompressed-bytes max-bytes)))))

(defn read-edn-bounded
  "BIP-077B: Bounded fail-closed EDN reader enforcing `:max-chars` (default 4 MiB),
   `:max-depth` (default 64, pre-scanned iteratively ignoring strings/comments/char-literals),
   and closed `:readers` (default `{}`)."
  ([s] (read-edn-bounded nil s))
  ([opts s]
   (when (some? s)
     (let [fail (fn [r d] (throw (ex-info (name r) (assoc d :reason r))))
           _ (when-not (string? s) (fail :edn-invalid-input {}))
           mc (long (or (:max-chars opts) 4194304))
           md (long (or (:max-depth opts) 64))
           n (long (count s))]
       (when (> n mc) (fail :edn-size-exceeded {:chars n :max-chars mc}))
       (loop [i 0 d 0 mode nil]
         (when (< i n)
           (let [c #?(:clj (.charAt ^String s (int i)) :cljs (.charAt s i))]
             (case mode
               :cmt (recur (inc i) d (when-not (= c \newline) :cmt))
               :esc (recur (inc i) d :str)
               :str (recur (inc i) d (case c \\ :esc \" nil :str))
               (case c
                 \; (recur (inc i) d :cmt)
                 \" (recur (inc i) d :str)
                 \\ (recur (+ i 2) d nil)
                 (\( \[ \{) (let [d' (inc d)] (when (> d' md) (fail :edn-depth-exceeded {:depth d' :max-depth md})) (recur (inc i) d' nil))
                 (\) \] \}) (recur (inc i) (max 0 (dec d)) nil)
                 (recur (inc i) d nil))))))
       (edn/read-string (merge {:readers {}} (dissoc opts :max-chars :max-depth)) s)))))

(def default-chunked-encode-max-items
  "Default number of data items encoded per cooperative `encode-step` slice."
  256)

(defn- write-list-header!
  [w cnt]
  (if (< cnt 8)
    (fcore/write-raw-byte w (+ fcore/tag-list-packed-length-start cnt))
    (do
      (fcore/write-raw-byte w fcore/tag-list)
      (fcore/write-fressian-int w cnt))))

(defn- ascii-short-string?
  [^String s]
  (let [n #?(:clj (.length s) :cljs (.-length s))]
    (and (<= n 65535)
         (loop [i 0]
           (if (>= i n)
             true
             (let [c #?(:clj (int (.charAt s (int i)))
                        :cljs (.charCodeAt s i))]
               (if (<= c 0x7f)
                 (recur (inc i))
                 false)))))))

(defn- write-string-direct!
  "Fast-path Fressian string writer into existing byte-writer `w` (avoids per-string
   64 KiB scratch buffer allocation for ASCII strings <= 65535 bytes; falls back to
   `fcore/encode-canonical` for non-ASCII or >64 KiB strings)."
  [w s]
  (if (ascii-short-string? s)
    (let [n #?(:clj (.length ^String s) :cljs (.-length s))]
      (if (< n 8)
        (fcore/write-raw-byte w (+ fcore/tag-string-packed-length-start n))
        (do
          (fcore/write-raw-byte w fcore/tag-string)
          (fcore/write-fressian-int w n)))
      (dotimes [i n]
        (fcore/write-raw-byte w #?(:clj (int (.charAt ^String s (int i)))
                                   :cljs (.charCodeAt s i)))))
    (fcore/write-raw-bytes w (fcore/encode-canonical s))))

(defn- write-bytes-direct!
  [w ba]
  (let [n (fcore/count-bytes ba)]
    (cond
      (< n 8)
      (do
        (fcore/write-raw-byte w (+ fcore/tag-bytes-packed-length-start n))
        (fcore/write-raw-bytes w ba))

      (<= n 65535)
      (do
        (fcore/write-raw-byte w fcore/tag-bytes)
        (fcore/write-fressian-int w n)
        (fcore/write-raw-bytes w ba))

      :else
      (fcore/write-raw-bytes w (fcore/encode-canonical ba)))))

(defprotocol IChunkedCursor
  (next-item! [this])
  (has-more? [this]))

(deftype ValCursor [v]
  IChunkedCursor
  (next-item! [_] v)
  (has-more? [_] false))

#?(:clj
   (deftype IterCursor [^java.util.Iterator it]
     IChunkedCursor
     (next-item! [_] (.next it))
     (has-more? [_] (.hasNext it)))
   :cljs
   (deftype IterCursor [it]
     IChunkedCursor
     (next-item! [_] (.next it))
     (has-more? [_] (.hasNext it))))

#?(:clj
   (deftype MapCursor [^java.util.Iterator it ^java.util.ArrayDeque pending]
     IChunkedCursor
     (next-item! [_]
       (if (.isEmpty pending)
         (let [^java.util.Map$Entry e (.next it)
               v (.getValue e)]
           (.addLast pending (if (nil? v) ::nil-val v))
           (.getKey e))
         (let [v (.removeFirst pending)]
           (when-not (identical? v ::nil-val) v))))
     (has-more? [_]
       (or (not (.isEmpty pending)) (.hasNext it))))
   :cljs
   (deftype MapCursor [it pending]
     IChunkedCursor
     (next-item! [_]
       (if (zero? (.-length pending))
         (let [e (.next it)]
           (.push pending (val e))
           (key e))
         (.pop pending)))
     (has-more? [_]
       (or (pos? (.-length pending)) (.hasNext it)))))

(defn- make-priority-cache
  []
  #?(:clj (java.util.HashMap.)
     :cljs (js/Map.)))

(defn- write-cached-string!
  [w pcache s]
  (cond
    (nil? s)
    (fcore/write-raw-byte w fcore/tag-null)

    (and (string? s) (zero? (count s)))
    (fcore/write-raw-byte w fcore/tag-string-packed-length-start)

    (nil? pcache)
    (write-string-direct! w s)

    :else
    (let [idx #?(:clj (.get ^java.util.HashMap pcache s)
                 :cljs (.get pcache s))]
      (if (some? idx)
        (if (< idx 32)
          (fcore/write-raw-byte w (+ fcore/tag-priority-cache-packed-start idx))
          (do
            (fcore/write-raw-byte w fcore/tag-get-priority-cache)
            (fcore/write-fressian-int w idx)))
        (let [new-idx #?(:clj (.size ^java.util.HashMap pcache)
                         :cljs (.-size pcache))]
          (fcore/write-raw-byte w fcore/tag-put-priority-cache)
          (write-string-direct! w s)
          #?(:clj (.put ^java.util.HashMap pcache s new-idx)
             :cljs (.set pcache s new-idx)))))))

(defn- encode-one-value!
  [w pcache stack val]
  (cond
    (nil? val)
    (do
      (fcore/write-raw-byte w fcore/tag-null)
      stack)

    (true? val)
    (do
      (fcore/write-raw-byte w fcore/tag-true)
      stack)

    (false? val)
    (do
      (fcore/write-raw-byte w fcore/tag-false)
      stack)

    (keyword? val)
    (do
      (fcore/write-raw-byte w fcore/tag-key)
      (write-cached-string! w pcache (namespace val))
      (write-cached-string! w pcache (name val))
      stack)

    (symbol? val)
    (do
      (fcore/write-raw-byte w fcore/tag-sym)
      (write-cached-string! w pcache (namespace val))
      (write-cached-string! w pcache (name val))
      stack)

    (map? val)
    (let [cnt (count val)]
      (fcore/write-raw-byte w fcore/tag-map)
      (write-list-header! w (* 2 cnt))
      (if (pos? cnt)
        (conj stack (MapCursor. #?(:clj (.iterator ^Iterable val) :cljs (iter val))
                                #?(:clj (java.util.ArrayDeque. 1) :cljs #js [])))
        stack))

    (set? val)
    (let [cnt (count val)]
      (fcore/write-raw-byte w fcore/tag-set)
      (write-list-header! w cnt)
      (if (pos? cnt)
        (conj stack (IterCursor. #?(:clj (.iterator ^Iterable val) :cljs (iter val))))
        stack))

    (sequential? val)
    (let [cnt (count val)]
      (write-list-header! w cnt)
      (if (pos? cnt)
        (conj stack (IterCursor. #?(:clj (.iterator ^Iterable val) :cljs (iter val))))
        stack))

    (string? val)
    (do
      (write-string-direct! w val)
      stack)

    (and (int? val)
         #?(:clj (not (instance? clojure.lang.BigInt val))
            :cljs (and (js/Number.isSafeInteger val))))
    (do
      (fcore/write-fressian-int w val)
      stack)

    (fcore/bytes? val)
    (do
      (write-bytes-direct! w val)
      stack)

    :else
    (do
      (fcore/write-raw-bytes w (fcore/encode-canonical val))
      stack)))

(defprotocol IReusableByteWriter
  (reset-writer! [this])
  (writer-capacity-bytes [this])
  (get-result-view [this]))

#?(:clj
   (deftype ReusableJVMByteWriter [^java.io.ByteArrayOutputStream baos ^:unsynchronized-mutable ^long init-cap]
     fcore/IByteWriter
     (write-raw-byte [_ b]
       (.write baos (unchecked-int (bit-and b 0xff))))
     (write-raw-bytes [_ ba]
       (.write baos ^bytes ba 0 (alength ^bytes ba)))
     (bytes-written [_]
       (.size baos))
     (get-result-bytes [_]
       (.toByteArray baos))
     IReusableByteWriter
     (reset-writer! [this]
       (let [sz (long (.size baos))]
         (when (> sz init-cap)
           (set! init-cap sz)))
       (.reset baos)
       this)
     (writer-capacity-bytes [_]
       (max init-cap (long (.size baos))))
     (get-result-view [_]
       (.toByteArray baos))))

#?(:cljs
   (deftype ReusableJSByteWriter [^:mutable buf ^:mutable pos]
     fcore/IByteWriter
     (write-raw-byte [_ b]
       (let [cap (.-length buf)]
         (when (>= pos cap)
           (let [next-buf (js/Uint8Array. (* cap 2))]
             (.set next-buf buf 0)
             (set! buf next-buf))))
       (aset buf pos (bit-and b 0xff))
       (set! pos (inc pos)))
     (write-raw-bytes [_ ba]
       (let [len (.-length ba)
             needed (+ pos len)]
         (when (> needed (.-length buf))
           (let [new-cap (loop [c (* (.-length buf) 2)]
                           (if (>= c needed) c (recur (* c 2))))
                 next-buf (js/Uint8Array. new-cap)]
             (.set next-buf buf 0)
             (set! buf next-buf)))
         (.set buf ba pos)
         (set! pos needed)))
     (bytes-written [_]
       pos)
     (get-result-bytes [_]
       (.slice buf 0 pos))
     IReusableByteWriter
     (reset-writer! [this]
       (set! pos 0)
       this)
     (writer-capacity-bytes [_]
       (.-length buf))
     (get-result-view [_]
       (.subarray buf 0 pos))))

(defn make-reusable-writer
  "BIP-028 Phase 4: Creates a pre-allocated reusable `IByteWriter` / `IReusableByteWriter`
   with at least `initial-cap` bytes of backing capacity to eliminate doubling-slab ArrayBuffer churn."
  ([]
   (make-reusable-writer 4096))
  ([initial-cap]
   (let [cap (max 64 (long (or initial-cap 4096)))]
     #?(:clj  (ReusableJVMByteWriter. (java.io.ByteArrayOutputStream. (int cap)) cap)
        :cljs (ReusableJSByteWriter. (js/Uint8Array. cap) 0)))))

(defn init-chunked-encode
  "BIP-027 S2 / BIP-028 Phase 4: Initializes a cooperative chunked standard Fressian encoder
   state machine. When `:reusable-writer` (`make-reusable-writer`) is supplied in `opts`,
   resets it once and writes all slices directly into the pre-allocated scratch buffer (zero
   per-step slab allocations and zero final concatenation copy)."
  ([val]
   (init-chunked-encode val nil))
  ([val opts]
   (let [rw (:reusable-writer opts)]
     (when rw
       (reset-writer! rw))
     {:stack [(ValCursor. val)]
      :priority-cache (when-not (:no-backrefs? opts) (make-priority-cache))
      :chunks []
      :reusable-writer rw
      :items-encoded 0
      :steps 0
      :done? false
      :aborted? false
      :abort-reason nil
      :max-items-per-step (max 1 (long (or (:max-items-per-step opts)
                                           default-chunked-encode-max-items)))})))

(defn encode-step
  "BIP-027 S2 / BIP-028 Phase 4 / BIP-066 Wave 2: Advances a cooperative chunked Fressian encoder
   by at most `max-items` items using zero-churn cursor frames."
  ([state]
   (encode-step state (:max-items-per-step state)))
  ([state max-items]
   (if (or (nil? state) (:done? state) (:aborted? state))
     state
     (let [limit (max 1 (long (or max-items (:max-items-per-step state) default-chunked-encode-max-items)))
           rw (:reusable-writer state)
           w (or rw (fcore/make-byte-writer))
           pc (:priority-cache state)]
       (loop [stk (:stack state)
              n 0]
         (if (or (>= n limit) (empty? stk))
           (let [chunks' (if rw
                           (:chunks state)
                           (let [raw-chunk (fcore/get-result-bytes w)
                                 chunk #?(:clj raw-chunk
                                          :cljs (if (pos? (.-length raw-chunk))
                                                  (.slice raw-chunk)
                                                  raw-chunk))]
                             (if (pos? (count-bytes chunk))
                               (conj (:chunks state) chunk)
                               (:chunks state))))]
             (assoc state
                    :stack stk
                    :chunks chunks'
                    :items-encoded (+ (long (:items-encoded state 0)) n)
                    :steps (inc (long (:steps state 0)))
                    :done? (empty? stk)))
           (let [frame (peek stk)
                 item (next-item! frame)
                 parent-stk (if (has-more? frame) stk (pop stk))
                 stk' (encode-one-value! w pc parent-stk item)]
             (recur stk' (inc n)))))))))

(defn abort-chunked-encode
  "BIP-027 S2: Purely aborts an in-flight chunked encode, immediately releasing stack & chunks."
  ([state]
   (abort-chunked-encode state :aborted))
  ([state reason]
   (assoc (or state {})
          :aborted? true
          :done? false
          :abort-reason (or reason :aborted)
          :stack []
          :chunks [])))

(defn finalize-chunked-encode
  "BIP-027 S2 / BIP-028 Phase 4: Returns the encoded standard Fressian bytes when
   `(:done? state)` is true and not aborted; otherwise returns `nil`. When `:reusable-writer`
   was used, returns a zero-copy view (`get-result-view`) with zero final allocation."
  [state]
  (when (and (map? state) (:done? state) (not (:aborted? state)))
    (if-let [rw (:reusable-writer state)]
      (get-result-view rw)
      (let [chunks (:chunks state)]
        (if (seq chunks)
          (apply concat-bytes chunks)
          (concat-bytes))))))

(defn encode-with-writer!
  "BIP-028 Phase 4: Synchronously encodes `val` into reusable `writer` (`make-reusable-writer`)
   via the chunked standard Fressian encoder, returning a zero-copy view on CLJS (or `byte[]` on JVM)."
  ([writer val] (encode-with-writer! writer val nil))
  ([writer val opts]
   (loop [st (init-chunked-encode val (assoc opts :max-items-per-step 1000000 :reusable-writer writer))]
     (if (:done? st)
       (finalize-chunked-encode st)
       (recur (encode-step st))))))

(def ^:private b64-decode-table
  (into {}
        (concat
         (map-indexed (fn [idx ch] [ch idx]) "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
         (map-indexed (fn [idx ch] [ch idx]) "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"))))

(defn decode-base64url
  "Decodes standard Base64 or RFC 4648 §5 Base64URL (ignoring whitespace and `=` padding) into a byte array.
   Throws `ex-info` on invalid Base64 characters or malformed 1-char trailing quantum."
  [s]
  (let [cleaned (str/replace (or s "") #"[\s=]+" "")
        n (count cleaned)]
    (when (= 1 (mod n 4))
      (throw (ex-info "Invalid Base64/Base64URL input length" {:length n})))
    (loop [i 0
           out (transient [])]
      (if (>= i n)
        (to-byte-array (persistent! out))
        (let [rem (- n i)
              v0 (get b64-decode-table (nth cleaned i))
              v1 (get b64-decode-table (nth cleaned (inc i)))
              v2 (when (> rem 2) (get b64-decode-table (nth cleaned (+ i 2))))
              v3 (when (> rem 3) (get b64-decode-table (nth cleaned (+ i 3))))]
          (when (or (nil? v0) (nil? v1)
                    (and (> rem 2) (nil? v2))
                    (and (> rem 3) (nil? v3)))
            (throw (ex-info "Invalid Base64 character" {:offset i})))
          (let [b0 (bit-or (bit-shift-left v0 2) (bit-shift-right v1 4))
                out1 (conj! out b0)
                out2 (if (> rem 2)
                       (conj! out1 (bit-or (bit-shift-left (bit-and v1 0x0f) 4)
                                           (bit-shift-right v2 2)))
                       out1)
                out3 (if (> rem 3)
                       (conj! out2 (bit-or (bit-shift-left (bit-and v2 0x03) 6)
                                           v3))
                       out2)]
            (recur (+ i 4) out3)))))))

(defn extract-pem-block-der
  "Extracts and Base64-decodes the first `-----BEGIN <label>----- ... -----END <label>-----`
   PEM block matching `label` (e.g. `\"CERTIFICATE\"`) into a DER byte array, or `nil` if absent."
  [pem-str label]
  (when (and (string? pem-str) (not (str/blank? pem-str)))
    (let [begin-marker (str "-----BEGIN " label "-----")
          end-marker (str "-----END " label "-----")
          start-idx (str/index-of pem-str begin-marker)]
      (when start-idx
        (let [body-start (+ start-idx (count begin-marker))
              end-idx (str/index-of pem-str end-marker body-start)]
          (when end-idx
            (try
              (decode-base64url (subs pem-str body-start end-idx))
              (catch #?(:clj Exception :cljs :default) _ nil))))))))

(defn extract-pem-cert-der
  "Extracts the leaf X.509 certificate DER byte array from a PEM chain string."
  [pem-str]
  (extract-pem-block-der pem-str "CERTIFICATE"))
