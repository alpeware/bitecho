(ns bitecho.fressian
  "Deterministic Canonical Fressian Codec & Wire Envelope Facade for Bitecho.
   Delegates core Fressian binary serialization to pure-CLJC `fressian.core` and
   layered LZ4 (`BTEC`) wire framing to `fressian.lz4` (`alpeware/clj-fressian`),
   while providing Bitecho-specific domain helpers:
   - Recursive stripping of untrusted shell-boundary crypto verification tags.
   - Canonical signing-byte construction and legacy v1 `pr-str` fallback helpers.
   - Legacy Nippy payload detection and transparent JVM rolling-upgrade decoding."
  (:refer-clojure :exclude [bytes?])
  (:require [fressian.core :as fcore]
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

(defn legacy-pr-str-signing-bytes
  "Encodes payload using (pr-str payload) as UTF-8 bytes (v1 legacy format).
   If payload is already a raw byte array, returns it directly.
   Always recursively strips untrusted shell-boundary crypto tags before encoding."
  [payload]
  (if (bytes? payload)
    payload
    (utf8->bytes (pr-str (strip-untrusted-crypto-tags payload)))))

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
  "Encodes val into uncompressed Fressian wire bytes."
  [val]
  (let [norm (normalize-for-wire val)]
    #?(:clj  (fcore/write norm)
       :cljs (fcore/encode-canonical norm))))

(def wire-compression-threshold-bytes
  "Minimum uncompressed Fressian payload byte length (> 1 KiB) before attempting LZ4 compression."
  flz4/wire-compression-threshold-bytes)

(def max-wire-decompressed-bytes
  "Maximum allowed uncompressed payload size (1 MiB) when decoding a BTEC compressed frame."
  flz4/max-wire-decompressed-bytes)

(def btec-tag-lz4
  "Algorithm selector byte for raw LZ4 block compression in a BTEC frame."
  flz4/btec-tag-lz4)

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
                    (encode-with-writer! reusable-writer (normalize-for-wire val))
                    (encode-wire-uncompressed val))
        raw-len (count-bytes raw-bytes)]
    (if (and compress? (> raw-len wire-compression-threshold-bytes))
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
                        (catch Exception _
                          (try (fcore/decode ba)
                               (catch Exception _
                                 sentinel))))
                   :cljs
                   (try (fcore/decode ba)
                        (catch :default _ sentinel)))]
        (if (identical? raw sentinel)
          sentinel
          (strip-untrusted-crypto-tags (normalize-decoded-wire raw)))))))

(defn decode-wire-strict
  "Strictly decodes wire bytes, throwing ExceptionInfo with :reason on BTEC compression
   framing violations (:unknown-compression-tag, :decompressed-size-exceeded, :corrupt-compressed-frame)
   or returning nil if Fressian decode fails."
  [ba]
  (when (and (bytes? ba) (pos? (count-bytes ba)))
    (let [payload-bytes (if (btec-compressed-frame? ba)
                          (flz4/unwrap-btec-frame ba)
                          ba)
          decoded (decode-fressian-or-nippy-bytes payload-bytes)]
      (when-not (identical? decoded decode-error-sentinel)
        (compact-decoded-bytes decoded)))))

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
      (when (not= tag btec-tag-lz4)
        (throw (ex-info "Unknown BTEC compression tag" {:reason :unknown-compression-tag :tag tag})))
      (lz4-decompress-block-bounded ba 9 n orig-len max-bytes))))

(defn decode-local-persistence-wire
  "Decodes local-persistence Fressian bytes (`state.fressian`), accepting both uncompressed legacy
   files and BTEC+LZ4 compressed frames up to `max-local-persistence-decompressed-bytes` (32 MiB).
   Untrusted network `decode-wire` / `decode-wire-strict` remains single-arity and capped at 1 MiB."
  ([ba] (decode-local-persistence-wire ba max-local-persistence-decompressed-bytes))
  ([ba max-bytes]
   (try
     (when (and (bytes? ba) (pos? (count-bytes ba)))
       (let [payload-bytes (if (btec-compressed-frame? ba)
                             (unwrap-local-btec-frame ba max-bytes)
                             ba)
             decoded (decode-fressian-or-nippy-bytes payload-bytes)]
         (when-not (identical? decoded decode-error-sentinel)
           (compact-decoded-bytes decoded))))
     (catch #?(:clj Exception :cljs :default) _
       nil))))

(defn decode-wire
  "Decodes wire bytes into Clojure persistent data structures."
  [ba]
  (try
    (decode-wire-strict ba)
    (catch #?(:clj Exception :cljs :default) _
      nil)))

;; =============================================================================
;; Cooperative Chunked Standard Fressian Encoder (BIP-027 S2, Pure Sans-IO)
;; =============================================================================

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

(defn- write-cached-string!
  [w pcache s]
  (cond
    (nil? s)
    (do
      (fcore/write-raw-byte w fcore/tag-null)
      pcache)

    (and (string? s) (zero? (count s)))
    (do
      (fcore/write-raw-byte w fcore/tag-string-packed-length-start)
      pcache)

    :else
    (if-let [idx (get pcache s)]
      (do
        (if (< idx 32)
          (fcore/write-raw-byte w (+ fcore/tag-priority-cache-packed-start idx))
          (do
            (fcore/write-raw-byte w fcore/tag-get-priority-cache)
            (fcore/write-fressian-int w idx)))
        pcache)
      (let [new-idx (count pcache)]
        (fcore/write-raw-byte w fcore/tag-put-priority-cache)
        (write-string-direct! w s)
        (assoc pcache s new-idx)))))

(defn- encode-one-value!
  [w pcache stack val]
  (cond
    (nil? val)
    (do
      (fcore/write-raw-byte w fcore/tag-null)
      [pcache stack])

    (true? val)
    (do
      (fcore/write-raw-byte w fcore/tag-true)
      [pcache stack])

    (false? val)
    (do
      (fcore/write-raw-byte w fcore/tag-false)
      [pcache stack])

    (keyword? val)
    (do
      (fcore/write-raw-byte w fcore/tag-key)
      (let [pc1 (write-cached-string! w pcache (namespace val))
            pc2 (write-cached-string! w pc1 (name val))]
        [pc2 stack]))

    (symbol? val)
    (do
      (fcore/write-raw-byte w fcore/tag-sym)
      (let [pc1 (write-cached-string! w pcache (namespace val))
            pc2 (write-cached-string! w pc1 (name val))]
        [pc2 stack]))

    (map? val)
    (let [entries (vec val)
          cnt (count entries)]
      (fcore/write-raw-byte w fcore/tag-map)
      (write-list-header! w (* 2 cnt))
      [pcache (if (pos? cnt)
                (conj stack {:kind :map :entries entries :idx 0 :len cnt :phase :key})
                stack)])

    (set? val)
    (let [items (vec val)
          cnt (count items)]
      (fcore/write-raw-byte w fcore/tag-set)
      (write-list-header! w cnt)
      [pcache (if (pos? cnt)
                (conj stack {:kind :seq :items items :idx 0 :len cnt})
                stack)])

    (sequential? val)
    (let [items (vec val)
          cnt (count items)]
      (write-list-header! w cnt)
      [pcache (if (pos? cnt)
                (conj stack {:kind :seq :items items :idx 0 :len cnt})
                stack)])

    (string? val)
    (do
      (write-string-direct! w val)
      [pcache stack])

    (and (int? val)
         #?(:clj (not (instance? clojure.lang.BigInt val))
            :cljs (and (js/Number.isSafeInteger val))))
    (do
      (fcore/write-fressian-int w val)
      [pcache stack])

    (fcore/bytes? val)
    (do
      (write-bytes-direct! w val)
      [pcache stack])

    :else
    (do
      (fcore/write-raw-bytes w (fcore/encode-canonical val))
      [pcache stack])))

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
     {:stack [{:kind :val :value val}]
      :priority-cache {}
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
  "BIP-027 S2 / BIP-028 Phase 4: Advances a cooperative chunked Fressian encoder by at most
   `max-items` items (defaulting to `(:max-items-per-step state)`)."
  ([state]
   (encode-step state (:max-items-per-step state)))
  ([state max-items]
   (if (or (nil? state) (:done? state) (:aborted? state))
     state
     (let [limit (max 1 (long (or max-items (:max-items-per-step state) default-chunked-encode-max-items)))
           rw (:reusable-writer state)
           w (or rw (fcore/make-byte-writer))]
       (loop [stk (:stack state)
              pc (:priority-cache state)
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
                    :priority-cache pc
                    :chunks chunks'
                    :items-encoded (+ (long (:items-encoded state 0)) n)
                    :steps (inc (long (:steps state 0)))
                    :done? (empty? stk)))
           (let [frame (peek stk)
                 rest-stk (pop stk)]
             (case (:kind frame)
               :val
               (let [[pc' stk'] (encode-one-value! w pc rest-stk (:value frame))]
                 (recur stk' pc' (inc n)))

               :seq
               (let [items (:items frame)
                     idx (:idx frame)
                     len (:len frame)
                     item (nth items idx)
                     next-idx (inc idx)
                     parent-stk (if (< next-idx len)
                                  (conj rest-stk (assoc frame :idx next-idx))
                                  rest-stk)
                     [pc' stk'] (encode-one-value! w pc parent-stk item)]
                 (recur stk' pc' (inc n)))

               :map
               (let [entries (:entries frame)
                     idx (:idx frame)
                     len (:len frame)
                     [k v] (nth entries idx)]
                 (if (= :key (:phase frame))
                   (let [parent-stk (conj rest-stk (assoc frame :phase :val))
                         [pc' stk'] (encode-one-value! w pc parent-stk k)]
                     (recur stk' pc' (inc n)))
                   (let [next-idx (inc idx)
                         parent-stk (if (< next-idx len)
                                      (conj rest-stk (assoc frame :idx next-idx :phase :key))
                                      rest-stk)
                         [pc' stk'] (encode-one-value! w pc parent-stk v)]
                     (recur stk' pc' (inc n)))))

               ;; Defensive fallback for unknown frame
               (recur rest-stk pc (inc n))))))))))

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
  [writer val]
  (loop [st (init-chunked-encode val {:max-items-per-step 1000000
                                      :reusable-writer writer})]
    (if (:done? st)
      (finalize-chunked-encode st)
      (recur (encode-step st)))))
