(ns bitecho.util.platform
  "BIP-081 W7 (CC-6a): Portable host-interop leaf namespace.
   The ONLY `.cljc` core leaf allowed host interop outside `bitecho.fressian`,
   `bitecho.crypto*`, and the shell boundary. Zero Bitecho dependencies."
  (:refer-clojure :exclude [bytes? parse-long parse-double abs])
  (:require #?(:clj [clojure.data.json :as json]
               :cljs [goog.object :as gobj])
            [clojure.string :as str])
  #?(:clj (:import [java.net URLDecoder]
                   [java.nio.charset StandardCharsets]
                   [java.time ZoneOffset ZonedDateTime]
                   [java.util Base64 HexFormat])))

;; =============================================================================
;; 1. Bytes, Buffers & Encoding (UTF-8, Base64, Big-Endian Integers)
;; =============================================================================

(def ^:const min-safe-int
  "Minimum IEEE-754 exact safe integer (-2^53 + 1)."
  -9007199254740991)

(def ^:const max-safe-int
  "Maximum IEEE-754 exact safe integer (2^53 - 1)."
  9007199254740991)

(defn bytes-buf?
  "Returns true iff `x` is a platform byte array (`byte[]` on JVM, `Uint8Array` on CLJS)."
  [x]
  #?(:clj (clojure.core/bytes? x)
     :cljs (instance? js/Uint8Array x)))

(defn array-buffer?
  "Returns true iff `x` is a JS `ArrayBuffer` (always false on JVM)."
  [_x]
  #?(:clj false
     :cljs (and (exists? js/ArrayBuffer) (instance? js/ArrayBuffer _x))))

(defn array-buffer-view?
  "Returns true iff `x` is a JS `ArrayBufferView` (always false on JVM)."
  [_x]
  #?(:clj false
     :cljs (and (exists? js/ArrayBuffer) (.isView js/ArrayBuffer _x))))

(defn make-bytes
  "Creates a platform byte array from a length `n` or sequential/byte-array `x`."
  [x]
  #?(:clj (cond
            (integer? x) (byte-array (int x))
            (clojure.core/bytes? x) (byte-array x)
            :else (byte-array (map #(unchecked-byte (bit-and (int %) 0xff)) x)))
     :cljs (cond
             (integer? x) (js/Uint8Array. x)
             (instance? js/Uint8Array x) (js/Uint8Array. x)
             (instance? js/ArrayBuffer x) (js/Uint8Array. x)
             :else (js/Uint8Array.from (clj->js (mapv #(bit-and (int %) 0xff) x))))))

(defn bytes-from
  "Creates a platform byte array from a collection of unsigned byte values (0..255)."
  [coll]
  (make-bytes coll))

(defn array-buffer->bytes
  "Wraps or converts an `ArrayBuffer`, Node `Buffer`, or byte array / byte seq into a platform byte array."
  [x]
  #?(:clj (if (clojure.core/bytes? x) x (bytes-from x))
     :cljs (cond
             (and (exists? js/Buffer) (.isBuffer js/Buffer x))
             (js/Uint8Array. (.-buffer x) (.-byteOffset x) (.-byteLength x))
             (instance? js/Uint8Array x) x
             (instance? js/ArrayBuffer x) (js/Uint8Array. x)
             :else (bytes-from x))))

(defn bytes->node-buffer
  "Converts platform byte array `ba` to Node.js `Buffer` (no-op on JVM)."
  [ba]
  #?(:clj ba
     :cljs (if (exists? js/Buffer) (.from js/Buffer ba) ba)))

(defn byte-length
  "Returns the byte length of platform byte array `ba`."
  [ba]
  #?(:clj (if (clojure.core/bytes? ba) (alength ^bytes ba) (count ba))
     :cljs (if (some? ba) (or (.-length ba) (.-byteLength ba) (count ba)) 0)))

(defn bytes->u8-vec
  "Converts platform byte array `ba` into a vector of unsigned integers (0..255)."
  [ba]
  (let [n (byte-length ba)]
    #?(:clj (let [^bytes b (if (clojure.core/bytes? ba) ba (bytes-from ba))
                  acc (transient [])]
              (dotimes [i n]
                (conj! acc (bit-and (int (aget b i)) 0xff)))
              (persistent! acc))
       :cljs (let [b (array-buffer->bytes ba)
                   acc (transient [])]
               (dotimes [i n]
                 (conj! acc (bit-and (aget b i) 0xff)))
               (persistent! acc)))))

(defn byte-concat
  "Concatenates zero or more platform byte arrays into a single byte array."
  [& colls]
  (let [arrays (mapv #(if (bytes-buf? %) % (bytes-from %)) (remove nil? colls))
        total (reduce + 0 (map byte-length arrays))]
    #?(:clj (let [out (byte-array total)]
              (loop [xs arrays
                     off 0]
                (when (seq xs)
                  (let [^bytes a (first xs)
                        len (alength a)]
                    (System/arraycopy a 0 out off len)
                    (recur (rest xs) (+ off len)))))
              out)
       :cljs (let [out (js/Uint8Array. total)]
               (loop [xs arrays
                      off 0]
                 (when (seq xs)
                   (let [a (first xs)
                         len (.-length a)]
                     (.set out a off)
                     (recur (rest xs) (+ off len)))))
               out))))

(defn encode-utf8
  "Encodes string `s` to a UTF-8 platform byte array."
  [^String s]
  (let [st (str s)]
    #?(:clj (.getBytes st StandardCharsets/UTF_8)
       :cljs (cond
               (exists? js/TextEncoder) (.encode (js/TextEncoder.) st)
               (exists? js/Buffer) (js/Uint8Array. (.from js/Buffer st "utf8"))
               :else (bytes-from (mapv #(.charCodeAt st %) (range (count st))))))))

(defn decode-utf8
  "Decodes a UTF-8 platform byte array `ba` to a string."
  [ba]
  #?(:clj (String. ^bytes (if (clojure.core/bytes? ba) ba (bytes-from ba)) StandardCharsets/UTF_8)
     :cljs (let [u8 (array-buffer->bytes ba)]
             (cond
               (exists? js/TextDecoder) (.decode (js/TextDecoder. "utf-8") u8)
               (exists? js/Buffer) (.toString (.from js/Buffer u8) "utf8")
               :else (apply str (map #(js/String.fromCharCode %) (bytes->u8-vec u8)))))))

(defn base64-encode
  "Encodes platform byte array `ba` to a standard Base64 string."
  [ba]
  #?(:clj (.encodeToString (Base64/getEncoder)
                           ^bytes (if (clojure.core/bytes? ba) ba (bytes-from ba)))
     :cljs (let [u8 (array-buffer->bytes ba)]
             (if (exists? js/Buffer)
               (.toString (.from js/Buffer u8) "base64")
               (let [chunks (js/Array.)
                     n (.-length u8)]
                 (dotimes [i n]
                   (.push chunks (js/String.fromCharCode (aget u8 i))))
                 (js/btoa (.join chunks "")))))))

(defn base64-decode
  "Decodes standard Base64 string `s` to a platform byte array."
  [s]
  (let [clean (str/trim (str s))]
    #?(:clj (.decode (Base64/getDecoder) clean)
       :cljs (if (exists? js/Buffer)
               (let [buf (.from js/Buffer clean "base64")]
                 (js/Uint8Array. (.-buffer buf) (.-byteOffset buf) (.-byteLength buf)))
               (let [bin (js/atob clean)
                     n (.-length bin)
                     out (js/Uint8Array. n)]
                 (dotimes [i n]
                   (aset out i (.charCodeAt bin i)))
                 out)))))

(defn read-be-u32
  "Reads an unsigned 32-bit big-endian integer from byte array `ba` at `offset`."
  [ba offset]
  (let [off (int offset)]
    #?(:clj (let [^bytes b (if (clojure.core/bytes? ba) ba (bytes-from ba))]
              (bit-or (bit-shift-left (bit-and (long (aget b off)) 0xff) 24)
                      (bit-shift-left (bit-and (long (aget b (+ off 1))) 0xff) 16)
                      (bit-shift-left (bit-and (long (aget b (+ off 2))) 0xff) 8)
                      (bit-and (long (aget b (+ off 3))) 0xff)))
       :cljs (let [u8 (array-buffer->bytes ba)
                   dv (js/DataView. (.-buffer u8) (.-byteOffset u8) (.-byteLength u8))]
               (.getUint32 dv off false)))))

(defn write-u32-be!
  "Writes an unsigned 32-bit big-endian integer `v` into byte array `ba` at `offset`."
  [ba offset v]
  (let [off (int offset)
        val (long v)]
    #?(:clj (let [^bytes b ba]
              (aset b off (unchecked-byte (bit-and (unsigned-bit-shift-right val 24) 0xff)))
              (aset b (+ off 1) (unchecked-byte (bit-and (unsigned-bit-shift-right val 16) 0xff)))
              (aset b (+ off 2) (unchecked-byte (bit-and (unsigned-bit-shift-right val 8) 0xff)))
              (aset b (+ off 3) (unchecked-byte (bit-and val 0xff)))
              b)
       :cljs (let [dv (js/DataView. (.-buffer ba) (.-byteOffset ba) (.-byteLength ba))]
               (.setUint32 dv off val false)
               ba))))

(defn read-u64-be
  "Reads an unsigned 64-bit big-endian integer from `ba` at `offset` as a long/number."
  [ba offset]
  (let [hi (read-be-u32 ba offset)
        lo (read-be-u32 ba (+ (int offset) 4))]
    #?(:clj (bit-or (bit-shift-left (long hi) 32) (bit-and (long lo) 0xffffffff))
       :cljs (js/Number (+ (* (js/BigInt hi) (js/BigInt 4294967296)) (js/BigInt lo))))))

(defn write-u64-be!
  "Writes an unsigned 64-bit big-endian integer `v` into `ba` at `offset`."
  [ba offset v]
  #?(:clj (let [lv (long v)]
            (write-u32-be! ba offset (unsigned-bit-shift-right lv 32))
            (write-u32-be! ba (+ (int offset) 4) (bit-and lv 0xffffffff)))
     :cljs (let [bi (js/BigInt (js/Math.trunc v))
                 hi (js/Number (js* "~{} >> 32n" bi))
                 lo (js/Number (js* "~{} & 0xffffffffn" bi))]
             (write-u32-be! ba offset hi)
             (write-u32-be! ba (+ (int offset) 4) lo))))

;; =============================================================================
;; 2. Exact BigInt Arithmetic & Math
;; =============================================================================

#?(:cljs (defn- trunc-bi [x] (js/BigInt (js/Math.trunc x))))

(defn mul-div-rem
  "Exact `[quotient remainder]` of `(a * b) / d` using BigInt."
  [a b d]
  #?(:clj (let [prod (* (bigint (long a)) (bigint (long b)))
                bd (bigint (long d))]
            [(long (quot prod bd)) (long (rem prod bd))])
     :cljs (let [prod (js* "~{} * ~{}" (trunc-bi a) (trunc-bi b))
                 bd (trunc-bi d)]
             [(js/Number (js* "~{} / ~{}" prod bd)) (js/Number (js* "~{} % ~{}" prod bd))])))

(defn mul-div
  "Exact arbitrary-precision `floor(a * b / d)` without intermediate 53/64-bit overflow."
  [a b d]
  (first (mul-div-rem a b d)))

(defn mul-div-ceil
  "Exact arbitrary-precision `ceil(a * b / d)` for non-negative integers `a, b` and `d > 0`."
  [a b d]
  (let [[q r] (mul-div-rem a b d)]
    (if (pos? r) (inc q) q)))

(defn mul-ge?
  "True iff exact integer `a * b >= c * d` using BigInt (zero overflow)."
  [a b c d]
  #?(:clj (>= (* (bigint (long a)) (bigint (long b)))
              (* (bigint (long c)) (bigint (long d))))
     :cljs (js* "(~{} * ~{}) >= (~{} * ~{})" (trunc-bi a) (trunc-bi b) (trunc-bi c) (trunc-bi d))))

(defn mul3-div
  "Exact `floor(a * b * c / d)` using BigInt."
  [a b c d]
  #?(:clj (long (quot (* (bigint (long a)) (bigint (long b)) (bigint (long c))) (bigint (long d))))
     :cljs (js/Number (js* "(~{} * ~{} * ~{}) / ~{}" (trunc-bi a) (trunc-bi b) (trunc-bi c) (trunc-bi d)))))

(defn cubic-curve-bps
  "Exact `floor((30000 * t^2 - 2 * t^3) / 100000000)` using BigInt (treasury S-curve)."
  [t]
  #?(:clj (let [bt (bigint (long t))]
            (long (quot (- (* 30000N bt bt) (* 2N bt bt bt)) 100000000N)))
     :cljs (let [bt (trunc-bi t)]
             (js/Number (js* "((30000n * ~{} * ~{}) - (2n * ~{} * ~{} * ~{})) / 100000000n" bt bt bt bt bt)))))

(defn isqrt-bigint
  "Exact integer `floor(sqrt(n))` for non-negative `n` using Newton's method on BigInt."
  [n]
  (let [safe-n (max 0 (long n))]
    (if (< safe-n 2)
      safe-n
      #?(:clj (let [bn (bigint safe-n)]
                (loop [x bn y (quot (+ x 1N) 2N)]
                  (if (< y x) (recur y (quot (+ y (quot bn y)) 2N)) (long x))))
         :cljs (let [bn (trunc-bi safe-n)]
                 (loop [x bn y (js* "(~{} + 1n) / 2n" bn)]
                   (if (js* "~{} < ~{}" y x) (recur y (js* "(~{} + (~{} / ~{})) / 2n" y bn y)) (js/Number x))))))))

(defn bigint-add-safe
  "Exact `a + b` returning safe JS Number when <= MAX_SAFE_INTEGER, else BigInt."
  [a b]
  #?(:clj (+ (bigint a) (bigint b))
     :cljs (if (exists? js/BigInt)
             (let [s (js* "BigInt(~{}) + BigInt(~{})" a b)]
               (if (js* "~{} <= BigInt(Number.MAX_SAFE_INTEGER)" s) (js/Number s) s))
             (+ a b))))

(defn bigint-sub-safe
  "Exact `a - b` returning safe JS Number when in safe range, else BigInt."
  [a b]
  #?(:clj (- (bigint a) (bigint b))
     :cljs (if (exists? js/BigInt)
             (let [s (js* "BigInt(~{}) - BigInt(~{})" a b)]
               (if (js* "~{} >= BigInt(Number.MIN_SAFE_INTEGER) && ~{} <= BigInt(Number.MAX_SAFE_INTEGER)" s s)
                 (js/Number s) s))
             (- a b))))

(defn bigint-clamp-safe-int
  "Coerces BigInt/integer `x` to safe integer if <= MAX_SAFE_INTEGER."
  [x]
  #?(:clj x
     :cljs (if (and (exists? js/BigInt) (not (number? x)))
             (if (js* "~{} <= BigInt(Number.MAX_SAFE_INTEGER)" x) (js/Number x) x)
             x)))

(defn bigint-le?
  "Exact `a <= b` across integer/BigInt values."
  [a b]
  #?(:clj (<= (bigint a) (bigint b))
     :cljs (if (exists? js/BigInt)
             (js* "BigInt(~{}) <= BigInt(~{})" a b)
             (<= a b))))

(defn bigint-int-or-big?
  "True iff `x` is a non-negative integer or JS BigInt."
  [x]
  #?(:clj (integer? x)
     :cljs (or (integer? x) (and (exists? js/BigInt) (identical? (type x) js/BigInt)))))

(defn bigint-bps-mul
  "Exact `floor(bal * bps / 10000)` supporting BigInt `bal`."
  [bal bps]
  #?(:clj (quot (* (bigint bal) (bigint bps)) 10000N)
     :cljs (if (exists? js/BigInt)
             (let [q (js* "(BigInt(~{}) * BigInt(~{})) / 10000n" bal bps)]
               (if (js* "~{} <= BigInt(Number.MAX_SAFE_INTEGER)" q) (js/Number q) q))
             (quot (* bal bps) 10000))))

(defn trunc "Truncates `x` toward zero." [x] #?(:clj (long x) :cljs (js/Math.trunc x)))
(defn round "Rounds `x` to nearest integer." [x] #?(:clj (Math/round (double x)) :cljs (js/Math.round x)))
(defn ceil "Ceiling of `x`." [x] #?(:clj (Math/ceil (double x)) :cljs (js/Math.ceil x)))
(defn floor "Floor of `x`." [x] #?(:clj (Math/floor (double x)) :cljs (js/Math.floor x)))
(defn abs "Absolute value of `x`." [x] #?(:clj (if (neg? x) (- x) x) :cljs (js/Math.abs x)))
(defn pow "Computes `a` raised to `b`." [a b] #?(:clj (Math/pow (double a) (double b)) :cljs (js/Math.pow a b)))
(defn log "Natural logarithm of `x`." [x] #?(:clj (Math/log (double x)) :cljs (js/Math.log x)))

;; =============================================================================
;; 3. Number Parsing & Predicates
;; =============================================================================

(defn finite?
  "Returns true iff `x` is a finite number."
  [x]
  #?(:clj (and (number? x) (Double/isFinite (double x)))
     :cljs (and (number? x) (js/Number.isFinite x))))

(defn nan?
  "Returns true iff `x` is NaN."
  [x]
  #?(:clj (and (number? x) (Double/isNaN (double x)))
     :cljs (js/Number.isNaN x)))

(defn int-num?
  "Returns true iff `x` is an integer number (exact integer on JVM, finite JS integer on CLJS)."
  [x]
  #?(:clj (integer? x)
     :cljs (and (number? x) (js/Number.isInteger x) (js/Number.isFinite x))))

(defn safe-int?
  "Returns true iff `x` is a safe integer (`integer?` on JVM, `Number.isSafeInteger` on CLJS)."
  [x]
  #?(:clj (integer? x)
     :cljs (js/Number.isSafeInteger x)))

(defn parse-long
  "Parses string `s` in optional `radix` (default 10) into an integer, returning `nil` on failure."
  ([s] (parse-long s 10))
  ([s radix]
   (when (string? s)
     (let [t (str/trim s)]
       (when-not (str/blank? t)
         #?(:clj (try (Long/parseLong t (int radix)) (catch Exception _ nil))
            :cljs (let [pat (if (= 16 radix) #"^[+-]?[0-9a-fA-F]+$" #"^[+-]?[0-9]+$")]
                    (when (re-matches pat t)
                      (let [v (js/parseInt t radix)]
                        (when-not (js/isNaN v) v))))))))))

(defn parse-double
  "Parses string `s` into a finite double, returning `nil` on failure."
  [s]
  (when (string? s)
    (let [t (str/trim s)]
      (when-not (str/blank? t)
        #?(:clj (try
                  (let [v (Double/parseDouble t)]
                    (when (Double/isFinite v) v))
                  (catch Exception _ nil))
           :cljs (let [v (js/parseFloat t)]
                   (when (js/Number.isFinite v) v)))))))

;; =============================================================================
;; 4. JSON, URL, Time Formatting & Host Probes
;; =============================================================================

(defn json-parse
  "Parses JSON string `s` into Clojure data (string keys preserved). Throws on invalid JSON."
  [s]
  #?(:clj (json/read-str (str s))
     :cljs (js->clj (js/JSON.parse (str s)))))

(defn json-parse-kw
  "Parses JSON string `s` into Clojure data with keywordized keys."
  [s]
  #?(:clj (json/read-str (str s) :key-fn keyword)
     :cljs (js->clj (js/JSON.parse (str s)) :keywordize-keys true)))

(defn json-stringify
  "Serializes Clojure value `v` to a JSON string."
  [v]
  #?(:clj (json/write-str v)
     :cljs (js/JSON.stringify (clj->js v))))

(defn url-decode
  "Decodes percent-encoded URI component `s`."
  [s]
  #?(:clj (URLDecoder/decode (str s) StandardCharsets/UTF_8)
     :cljs (js/decodeURIComponent (str s))))

(defn utc-millis
  "Returns UTC epoch milliseconds for `(year month day hour minute second [ms])` (1-based month/day)."
  ([year month day hour minute second]
   (utc-millis year month day hour minute second 0))
  ([year month day hour minute second ms]
   #?(:clj (.toEpochMilli (.toInstant (ZonedDateTime/of (int year) (int month) (int day)
                                                        (int hour) (int minute) (int second)
                                                        (* (int ms) 1000000) ZoneOffset/UTC)))
      :cljs (js/Date.UTC year (dec month) day hour minute second ms))))

(defn wall-clock-ms
  "Returns current wall-clock epoch milliseconds (host boundary helper; forbidden in pure kernel)."
  []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn env-get
  "Reads environment variable `k` (returns `nil` in browsers or when unset)."
  [k]
  #?(:clj (System/getenv (str k))
     :cljs (when (and (exists? js/process) (.-env js/process))
             (aget (.-env js/process) (str k)))))

(defn webauthn-credentials
  "Returns the browser `navigator.credentials` object when available, else `nil`."
  []
  #?(:clj nil
     :cljs (when (and (exists? js/navigator) (.-credentials js/navigator))
             (.-credentials js/navigator))))

(defn safe-try
  "Evaluates `(f)`, returning `default` (or `nil`) on any JVM Throwable / CLJS error."
  ([f] (safe-try f nil))
  ([f default]
   (try (f) (catch #?(:clj Throwable :cljs :default) _ default))))

(defn unwrap-deref
  "Unwraps `x` if it implements `IDeref` (atom/volatile), otherwise returns `x`."
  [x]
  #?(:clj (if (instance? clojure.lang.IDeref x) (.deref ^clojure.lang.IDeref x) x)
     :cljs (if (satisfies? IDeref x) (-deref x) x)))

(defn u8-at
  "Reads unsigned byte (`0..255`) at `idx` from platform byte array `ba`."
  [ba idx]
  #?(:clj (bit-and (long (aget ^bytes ba (int idx))) 0xff)
     :cljs (bit-and (aget ba idx) 0xff)))

(defn int->hex
  "Formats non-negative integer `n` as a lowercase base-16 string without leading pad."
  [n]
  (str/lower-case
   #?(:clj (Long/toHexString (long n))
      :cljs (.toString (long n) 16))))

(defn bytes->hex
  "Formats platform byte array or byte sequence `ba` as a lowercase hex string."
  [ba]
  (let [u8s (bytes->u8-vec ba)]
    (apply str (map (fn [b] (let [h (int->hex b)] (if (= 1 (count h)) (str "0" h) h))) u8s))))

(defn char-code-at
  "Returns integer UTF-16 code unit at index `idx` of string `s`."
  [s idx]
  (let [st (str s)]
    #?(:clj (int (.charAt st (int idx)))
       :cljs (.charCodeAt st idx))))

(defn js-obj?
  "Returns true on CLJS for non-nil native JS objects (excluding CLJS maps); always false on JVM."
  [_obj]
  #?(:clj false
     :cljs (and (some? _obj) (= "object" (js* "typeof ~{}" _obj)) (not (map? _obj)))))

(defn js-prop
  "Externs-safe property lookup on native JS/DOM objects under Closure `:advanced` (nil on JVM)."
  [_obj _k]
  #?(:clj nil
     :cljs (when (js-obj? _obj) (gobj/get _obj _k))))

(defn js-call-0
  "Externs-safe 0-arg method call on native JS/DOM objects under Closure `:advanced` (nil on JVM)."
  [_obj _method-name]
  #?(:clj nil
     :cljs (when (js-obj? _obj)
             (when-let [f (gobj/get _obj _method-name)]
               (when (fn? f) (.call f _obj))))))

(defn js-ctor-name
  "Externs-safe JS constructor name for native JS objects (nil on JVM)."
  [_obj]
  #?(:clj nil
     :cljs (when (js-obj? _obj)
             (or (when-let [ctor (gobj/get _obj "constructor")]
                   (gobj/get ctor "name"))
                 "Object"))))

#?(:cljs
   (def ^:private hex-lut
     (let [arr (make-array 256)
           chars "0123456789abcdef"]
       (dotimes [i 256]
         (aset arr i (str (.charAt chars (unsigned-bit-shift-right i 4))
                          (.charAt chars (bit-and i 0x0f)))))
       arr)))

(defn fast-bytes->hex
  "Allocation-frugal lowercase hex encoder (`HexFormat` on JVM, 256-entry LUT on CLJS)."
  [bs]
  #?(:clj (.formatHex (HexFormat/of) ^bytes bs)
     :cljs (let [n (.-length bs)
                 parts (make-array n)]
             (loop [i 0]
               (if (< i n)
                 (do (aset parts i (aget hex-lut (aget bs i)))
                     (recur (inc i)))
                 (.join parts ""))))))

(def ^:private merkle-branch-prefix-bytes
  (bytes-from [0x01 0xe7 0xe3 0x18 0x62 0x69 0x74 0x65 0x63 0x68 0x6f 0x2d
               0x6d 0x65 0x72 0x6b 0x6c 0x65 0x2d 0x62 0x72 0x61 0x6e 0x63 0x68 0x2d
               0x76 0x31 0xe3 0x50 0x40]))

(def ^:private merkle-branch-mid-bytes
  (bytes-from [0xe3 0x50 0x40]))

(defn merkle-branch-162-bytes
  "Packs exact 162-byte `0x01 || fressian([\"bitecho-merkle-branch-v1\" left-hash right-hash])`
   when `left-hash` and `right-hash` are 64-char lowercase ASCII hex strings; returns nil otherwise."
  [left-hash right-hash]
  (let [ok64? (fn [s]
                (and (string? s) (= 64 (count s))
                     (loop [i 0]
                       (if (>= i 64)
                         true
                         (let [c (char-code-at s i)]
                           (if (or (<= 48 c 57) (<= 97 c 102)) (recur (inc i)) false))))))]
    (when (and (ok64? left-hash) (ok64? right-hash))
      (let [buf (make-bytes 162)]
        #?(:clj (do (System/arraycopy ^bytes merkle-branch-prefix-bytes 0 buf 0 31)
                    (dotimes [i 64]
                      (aset-byte buf (+ 31 i) (unchecked-byte (int (.charAt ^String left-hash i))))
                      (aset-byte buf (+ 98 i) (unchecked-byte (int (.charAt ^String right-hash i)))))
                    (System/arraycopy ^bytes merkle-branch-mid-bytes 0 buf 95 3))
           :cljs (do (.set buf merkle-branch-prefix-bytes 0)
                     (dotimes [i 64]
                       (aset buf (+ 31 i) (.charCodeAt left-hash i))
                       (aset buf (+ 98 i) (.charCodeAt right-hash i)))
                     (.set buf merkle-branch-mid-bytes 95)))
        buf))))


