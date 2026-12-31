(ns bitecho.storage.app-release
  "Pure Sans-IO core for BIP-017b Atomic `web/app/release` Pointer Resolution,
   detached 2-of-3 quorum signature verification, CID-pinned genesis anchor
   enforcement (zero TOFU), generalized SHA-384 SRI verification, strict `/app/*`
   CSP + COOP/COEP headers validation, LKG retention pinning, and single-authority
   generation-tagged release lifecycle reducer (Rules 1, 2, 4, 5)."
  (:require [bitecho.cap.witness :as witness]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [bitecho.storage.chunk-constants :as cc]
            #?(:clj [clojure.data.json :as json])
            [clojure.string :as str]))

;; =============================================================================
;; 1. Domain Tag, Canonicalization, Release CID, & SHA-384 SRI
;; =============================================================================

(def release-domain-tag
  "Domain separation tag prefixed to RFC 8785 JCS release bytes before SHA-256."
  "bitecho/web-app-release/v1")

(defn canonical-release-bytes
  "Returns UTF-8 byte array of the RFC 8785 JCS canonical serialization of `release`."
  [release]
  (cc/jcs-canonical-bytes release))

(defn release-cid
  "Computes `SHA-256(\"bitecho/web-app-release/v1\" || canonical-release-bytes(release))`
   as a 64-character lowercase hex string. Byte-identical across JVM and CLJS."
  [release]
  (crypto/sha256-hex (str release-domain-tag (cc/jcs-canonicalize release))))

(defn compute-sri-sha384
  "Computes W3C Subresource Integrity string `\"sha384-<base64>\"` for `bytes-or-str`."
  [bytes-or-str]
  (let [h (crypto/sha384 bytes-or-str)]
    (str "sha384-"
         #?(:clj (.encodeToString (java.util.Base64/getEncoder) ^bytes h)
            :cljs (let [u8 (if (instance? js/Uint8Array h) h (js/Uint8Array. h))]
                    (js/btoa (.apply js/String.fromCharCode nil u8)))))))

(defn executable-asset-path?
  "Returns true if `asset-path` or `content-type` identifies an executable JS/WASM asset."
  [asset-path content-type]
  (let [p (str/lower-case (str (or asset-path ""))) ct (str/lower-case (str (or content-type "")))]
    (boolean (or (some #(str/ends-with? p %) [".js" ".mjs" ".cjs" ".wasm"])
                 (str/includes? ct "javascript") (str/includes? ct "wasm")))))

(defn- html-asset-path?
  [asset-path content-type]
  (let [p (str/lower-case (str (or asset-path ""))) ct (str/lower-case (str (or content-type "")))]
    (boolean (or (str/ends-with? p ".html") (str/ends-with? p ".htm") (str/includes? ct "text/html")))))

;; =============================================================================
;; 2. Helpers & Fail-Closed Diagnostics
;; =============================================================================

(defn- ar-hex-string?
  [s]
  (boolean (and (string? s) (pos? (count s)) (even? (count s)) (re-matches #"^[0-9a-f]+$" s))))

(defn- ar-int?
  [x]
  #?(:clj (integer? x)
     :cljs (and (number? x) (js/Number.isInteger x) (js/Number.isFinite x))))

(defn- fail-result
  [kind reason & [extra]]
  {:ok? false
   :error kind
   :reason reason
   :effects [(merge {:fx/type :fx/diagnose :kind kind :reason reason} extra)]})

(defn- parse-json-map
  [s]
  (try
    (let [parsed #?(:clj (json/read-str s)
                    :cljs (js->clj (js/JSON.parse s)))]
      (when (map? parsed) parsed))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn- get-field
  [m & ks]
  (when (map? m)
    (some (fn [k] (when (contains? m k) (get m k))) ks)))

;; =============================================================================
;; 3. Detached 2-of-3 Quorum Signature Envelopes
;; =============================================================================

(defn release-envelope-signing-payload
  "Canonical domain-separated UTF-8 signing payload for a release quorum envelope."
  [rcid]
  (str release-domain-tag ":" rcid))

(defn- norm-lc [x] (some-> x str str/trim str/lower-case))

(defn sign-release-envelope
  "Creates a detached quorum signature envelope `{:release-cid rcid :sigs [{:owner-pubkey hex :sig hex} ...]}`.
   - 2-arity: `(sign-release-envelope rcid signers)` where `signers` is a seq of `{:owner-pubkey :privkey}`.
   - 3-arity: `(sign-release-envelope rcid owner-pubkey-hex privkey)` for a single signer."
  ([rcid signers]
   (let [payload (release-envelope-signing-payload rcid)
         signer-list (if (map? signers) [signers] (vec signers))]
     {:release-cid rcid
      :sigs (mapv (fn [{:keys [owner-pubkey privkey]}]
                    {:owner-pubkey (norm-lc owner-pubkey)
                     :sig (:sig (principal/prove privkey payload))})
                  signer-list)}))
  ([rcid owner-pubkey-hex privkey]
   (sign-release-envelope rcid [{:owner-pubkey owner-pubkey-hex :privkey privkey}])))

(defn- normalize-sig-entry
  [entry]
  (when (map? entry)
    (let [pproof (get-field entry :principal-proof "principal_proof" "principal-proof")]
      (cond-> {:owner-pubkey (norm-lc (get-field entry :owner-pubkey "owner_pubkey" "owner-pubkey"))
               :sig (norm-lc (get-field entry :sig "sig"))}
        (map? pproof) (assoc :principal-proof pproof)))))

(defn- valid-signer-id?
  [s]
  (and (string? s)
       (or (ar-hex-string? s)
           (and (str/starts-with? s "echp1")
                (true? (:ok? (principal/normalize-id s)))))))

(defn verify-release-quorum-envelope
  "Verifies a detached `{:release-cid ... :sigs [{:owner-pubkey ... :sig ... | :principal-proof ...}]}`
   quorum envelope against `release` with `threshold` (default 2) distinct signers from `:trusted-signers`.
   Supports ML-DSA-65 (`0x03`) / `0x04` `:multisig-mldsa65` `:principal-proof` (`:context :pointer`)
   and rejects classical Ed25519 signatures fail-closed when `:require-pqc-identity?` is true."
  [release envelope {:keys [trusted-signers threshold require-pqc-identity?] :or {threshold 2}}]
  (let [thresh (long (or threshold 2))
        allow-v0? (not (boolean require-pqc-identity?))
        trusted (set (map norm-lc trusted-signers))
        fail (fn [r & [ex]] (fail-result :release-sig-invalid r ex))]
    (cond
      (not (map? release)) (fail "release-must-be-map")
      (not (map? envelope)) (fail "envelope-must-be-map")
      (or (empty? trusted) (< thresh 1)) (fail "invalid-quorum-policy")
      :else
      (let [expected-cid (release-cid release)
            env-cid (norm-lc (get-field envelope :release-cid "release_cid" "release-cid"))
            raw-sigs (get-field envelope :sigs "sigs" :signatures "signatures")
            sigs (when (sequential? raw-sigs) (mapv normalize-sig-entry raw-sigs))
            payload (release-envelope-signing-payload expected-cid)]
        (cond
          (not= env-cid expected-cid) (fail "release-cid-mismatch" {:expected expected-cid :actual env-cid})
          (empty? sigs) (fail "no-quorum-signatures")
          (some #(not (and (map? %) (valid-signer-id? (:owner-pubkey %)) (or (map? (:principal-proof %)) (ar-hex-string? (:sig %))))) sigs)
          (fail "malformed-signature-entry")
          (not= (count sigs) (count (distinct (map #(or (some-> (:owner-pubkey %) principal/identity-alias-set sort first) (:owner-pubkey %)) sigs))))
          (fail "duplicate-signer-pubkey")
          (some (fn [{:keys [owner-pubkey]}] (not (some #(principal/principal-equal? owner-pubkey %) trusted))) sigs)
          (fail "unknown-signer-pubkey")
          (< (count sigs) thresh) (fail "quorum-threshold-not-met" {:required thresh :provided (count sigs)})
          :else
          (let [bare-echp1? (some #(and (str/starts-with? (:owner-pubkey %) "echp1") (not (map? (:principal-proof %)))) sigs)
                vt-res (when-not bare-echp1?
                         (principal/verify-threshold
                          trusted (fressian/utf8->bytes payload) sigs (count sigs)
                          {:context :pointer :allow-v0? allow-v0? :pqc-only? (boolean require-pqc-identity?)
                           :dsa-provider (pqc/default-mldsa65-provider) :skip-context-wrap? true}))]
            (if-not (:ok? vt-res)
              (fail "signature-verification-failed")
              {:ok? true :release-cid expected-cid :signers (mapv :owner-pubkey sigs) :threshold thresh :effects []})))))))

;; =============================================================================
;; 4. Strict `/app/*` `headers-config` Validation
;; =============================================================================

(defn default-app-headers-config
  "Returns the canonical BIP-017b strict `/app/*` HTTP security headers map."
  []
  {"Cross-Origin-Opener-Policy" "same-origin"
   "Cross-Origin-Embedder-Policy" "credentialless"
   "Cache-Control" "no-cache"
   "X-Content-Type-Options" "nosniff"
   "Referrer-Policy" "no-referrer"
   "Content-Security-Policy"
   "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self' https: wss: blob:; img-src 'self' data: blob:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"})

(defn- parse-csp-directives
  [csp-str]
  (reduce
   (fn [acc part]
     (let [trimmed (str/trim part)]
       (if (str/blank? trimmed)
         acc
         (let [tokens (str/split trimmed #"\s+")
               dir-name (str/lower-case (first tokens))
               dir-vals (set (rest tokens))]
           (assoc acc dir-name dir-vals)))))
   {}
   (str/split (str csp-str) #";")))

(defn validate-headers-config
  "Purely validates a `/app/*` `headers-config` map against BIP-017b security invariants:
   - `Cross-Origin-Opener-Policy: same-origin`
   - `Cross-Origin-Embedder-Policy: credentialless`
   - `Cache-Control` includes `no-cache`
   - `Content-Security-Policy` has `script-src` with `'self'` and `'wasm-unsafe-eval'`,
     `connect-src` with `blob:`, NO `'unsafe-inline'` in `script-src`, and NO `'unsafe-eval'`."
  [raw-config]
  (let [hdr-map (cond
                  (and (map? raw-config) (map? (get-field raw-config :headers "headers")))
                  (get-field raw-config :headers "headers")
                  (map? raw-config) raw-config
                  :else nil)]
    (if-not (map? hdr-map)
      (fail-result :release-headers-invalid "headers-config-must-be-map")
      (let [norm-str-map (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) (str v)]) hdr-map))
            lower-lookup (into {} (map (fn [[k v]] [(str/lower-case k) (str/trim v)]) norm-str-map))
            coop (get lower-lookup "cross-origin-opener-policy")
            coep (get lower-lookup "cross-origin-embedder-policy")
            cc-hdr (get lower-lookup "cache-control")
            csp (get lower-lookup "content-security-policy")
            cc-tokens (when cc-hdr (set (map #(str/lower-case (str/trim %)) (str/split cc-hdr #","))))
            csp-dirs (when (schema/non-blank-str? csp) (parse-csp-directives csp))
            script-src (get csp-dirs "script-src")
            connect-src (get csp-dirs "connect-src")
            fail (fn [r & [ex]] (fail-result :release-headers-invalid r ex))]
        (cond
          (not= "same-origin" coop) (fail "coop-must-be-same-origin" {:actual coop})
          (not= "credentialless" coep) (fail "coep-must-be-credentialless" {:actual coep})
          (not (contains? cc-tokens "no-cache")) (fail "cache-control-must-contain-no-cache" {:actual cc-hdr})
          (nil? csp-dirs) (fail "missing-content-security-policy")
          (or (nil? script-src) (not (contains? script-src "'self'")) (not (contains? script-src "'wasm-unsafe-eval'")))
          (fail "csp-script-src-must-include-self-and-wasm-unsafe-eval")
          (contains? script-src "'unsafe-inline'") (fail "csp-script-src-forbids-unsafe-inline")
          (some #(contains? % "'unsafe-eval'") (vals csp-dirs)) (fail "csp-forbids-unsafe-eval")
          (or (nil? connect-src) (not (contains? connect-src "blob:"))) (fail "csp-connect-src-must-include-blob")
          :else {:ok? true :headers norm-str-map :effects []})))))

;; =============================================================================
;; 5. HTML `<script>` SRI Cross-Check & Full Release Bundle Validation
;; =============================================================================

(defn- normalize-script-src->asset-key
  [raw-src]
  (let [no-query (first (str/split (str raw-src) #"[?#]" 2))
        trimmed (str/trim no-query)]
    (cond
      (str/starts-with? trimmed "/app/") (subs trimmed 5)
      (str/starts-with? trimmed "./") (subs trimmed 2)
      (str/starts-with? trimmed "/") (subs trimmed 1)
      :else trimmed)))

(defn- extract-html-script-tags
  [html-str]
  (for [[_ attrs] (re-seq #"(?is)<script\b([^>]*)>" (str html-str))]
    (let [src (second (or (re-find #"(?i)\bsrc\s*=\s*\"([^\"]+)\"" attrs)
                          (re-find #"(?i)\bsrc\s*=\s*'([^']+)'" attrs)))
          integrity (second (or (re-find #"(?i)\bintegrity\s*=\s*\"([^\"]+)\"" attrs)
                                (re-find #"(?i)\bintegrity\s*=\s*'([^']+)'" attrs)))]
      {:src src :integrity integrity})))

(defn- normalize-assets-map
  [raw-assets]
  (when (and (map? raw-assets) (pos? (count raw-assets)))
    (into {}
          (map (fn [[k v]]
                 [(if (keyword? k) (name k) (str k))
                  (when (map? v)
                    {:cid (some-> (get-field v :cid "cid") str str/trim str/lower-case)
                     :size (get-field v :size "size")
                     :content-type (or (get-field v :content-type "content_type" "content-type")
                                       "application/octet-stream")
                     :sri (get-field v :sri "sri")})]))
          raw-assets)))

(defn- check-assets-and-sri
  [norm-assets blobs-by-cid declared-bytes-at-rest]
  (let [bad-asset
        (first
         (keep
          (fn [[asset-key meta-map]]
            (cond
              (not (map? meta-map))
              {:err :release-asset-corrupt :reason (str "malformed-asset-meta:" asset-key)}

              (not (schema/valid-cid64-lc? (:cid meta-map)))
              (fail-result :release-asset-corrupt (str "invalid-asset-cid:" asset-key))

              (not (and (ar-int? (:size meta-map)) (>= (long (:size meta-map)) 0)))
              (fail-result :storage-accounting-mismatch (str "invalid-asset-size:" asset-key))

              :else
              (let [cid (:cid meta-map) bs (get blobs-by-cid cid)]
                (cond
                  (nil? bs) (fail-result :release-asset-missing (str "missing-asset-blob:" asset-key) {:cid cid})
                  (not= (long (:size meta-map)) (long (fressian/count-bytes bs)))
                  (fail-result :release-asset-corrupt (str "asset-size-mismatch:" asset-key) {:cid cid})
                  (not= cid (crypto/sha256-hex bs))
                  (fail-result :release-asset-corrupt (str "asset-cid-mismatch:" asset-key) {:cid cid})
                  :else nil))))
          norm-assets))]
    (or bad-asset
        (let [sum-bytes (reduce + 0 (map #(long (:size %)) (vals norm-assets)))]
          (if (not= sum-bytes (long declared-bytes-at-rest))
            (fail-result :storage-accounting-mismatch
                         (str "assets-sum-" sum-bytes "-neq-bytes-at-rest-" declared-bytes-at-rest)
                         {:assets-sum sum-bytes :bytes-at-rest (long declared-bytes-at-rest)})
            (let [sri-by-key
                  (reduce-kv (fn [acc ak mm]
                               (if (executable-asset-path? ak (:content-type mm))
                                 (assoc acc ak (compute-sri-sha384 (get blobs-by-cid (:cid mm))))
                                 acc))
                             {} norm-assets)
                  sri-fail (fn [r ak] (fail-result :release-sri-mismatch r {:asset ak}))]
              (or (some (fn [[ak actual-sri]]
                          (when (not= (get-in norm-assets [ak :sri]) actual-sri)
                            (sri-fail (str "executable-sri-mismatch:" ak) ak)))
                        sri-by-key)
                  (some (fn [[ak mm]]
                          (cond
                            (html-asset-path? ak (:content-type mm))
                            (some (fn [{:keys [src integrity]}]
                                    (when src
                                      (let [tk (normalize-script-src->asset-key src) exp (get sri-by-key tk)]
                                        (when (and exp (not= integrity exp))
                                          (sri-fail (str "html-script-sri-mismatch:" ak "->" tk) ak)))))
                                  (extract-html-script-tags (fressian/bytes->utf8 (get blobs-by-cid (:cid mm)))))

                            (str/ends-with? (str/lower-case ak) ".sri")
                            (when-let [exp (get sri-by-key (subs ak 0 (- (count ak) 4)))]
                              (when-not (contains? (set (map str/trim (str/split-lines (fressian/bytes->utf8 (get blobs-by-cid (:cid mm)))))) exp)
                                (sri-fail (str "sri-file-mismatch:" ak) ak)))

                            :else nil))
                        norm-assets)
                  {:ok? true :assets norm-assets :bytes-at-rest sum-bytes :sri-by-key sri-by-key :effects []})))))))

(def app-release-trust-binding-sunset-policy
  "Documented sunset policy for legacy unbound `web/app/release` descriptors (`Axiom seq 2681 L1`).
   Default toleration allows pre-metadata `app_release` pointers unless `:require-trusted-root-binding?`
   is set; flips to required once `web/app/release` ships with `trusted_root_digest` and `release_generation`."
  {:default-require-bound? false
   :sunset-condition "Flip :require-trusted-root-binding? default to true once web/app/release carries trusted_root_digest and release_generation."
   :diagnostic-when-tolerated :app-release-legacy-unbound-tolerated})

(defn validate-release-bundle
  "Purely validates a complete BIP-017b release descriptor, detached 2-of-3 quorum
   signature envelope, headers-config blob, asset blobs, SHA-384 SRIs, storage
   accounting, and retention/LKG constraints. Fails closed with counted `:diagnose`."
  [release envelope blobs-by-cid opts]
  (let [pinned-genesis (some-> (:genesis-anchor-cid opts) str str/trim str/lower-case)
        rel-genesis (some-> (get-field release :genesis-anchor-cid "genesis_anchor_cid" "genesis-anchor-cid")
                            str str/trim str/lower-case)
        rel-seq (get-field release :seq "seq")
        hdr-cid (some-> (get-field release :headers-config-cid "headers_config_cid" "headers-config-cid")
                        str str/trim str/lower-case)
        bytes-at-rest (get-field release :bytes-at-rest "bytes_at_rest" "bytes-at-rest")
        norm-assets (normalize-assets-map (get-field release :assets "assets"))
        max-bytes (:max-bytes opts)
        lkg-cid (some-> (or (:lkg-release-cid opts)
                            (get-field release :lkg-release-cid "lkg_release_cid" "lkg-release-cid"))
                        str str/trim str/lower-case)
        available-cids (:available-release-cids opts)]
    (cond
      (or (not (schema/valid-cid64-lc? pinned-genesis))
          (not (schema/valid-cid64-lc? rel-genesis))
          (not= pinned-genesis rel-genesis))
      (fail-result :release-genesis-missing "genesis-anchor-cid-missing-or-mismatched")

      (not (and (ar-int? rel-seq) (pos? (long rel-seq))))
      (fail-result :release-seq-non-monotonic "release-seq-must-be-positive-integer")

      (not (schema/valid-cid64-lc? hdr-cid))
      (fail-result :release-headers-invalid "invalid-headers-config-cid")

      (not (and (ar-int? bytes-at-rest) (>= (long bytes-at-rest) 0)))
      (fail-result :storage-accounting-mismatch "invalid-bytes-at-rest")

      (nil? norm-assets)
      (fail-result :release-asset-missing "release-missing-assets-map")

      :else
      (let [sig-res (verify-release-quorum-envelope release envelope opts)]
        (if-not (:ok? sig-res)
          sig-res
          (let [hdr-bytes (get blobs-by-cid hdr-cid)]
            (cond
              (nil? hdr-bytes)
              (fail-result :release-asset-missing "missing-headers-config-blob" {:cid hdr-cid})

              (not= hdr-cid (crypto/sha256-hex hdr-bytes))
              (fail-result :release-asset-corrupt "headers-config-cid-mismatch" {:cid hdr-cid})

              :else
              (let [hdr-map (parse-json-map (fressian/bytes->utf8 hdr-bytes))
                    hdr-res (validate-headers-config hdr-map)]
                (if-not (:ok? hdr-res)
                  hdr-res
                  (let [asset-res (check-assets-and-sri norm-assets blobs-by-cid bytes-at-rest)]
                    (if-not (:ok? asset-res)
                      asset-res
                      (let [active-bytes (:bytes-at-rest asset-res)]
                        (cond
                          (and (some? max-bytes)
                               (< (long max-bytes) (* 2 (long active-bytes))))
                          (fail-result :retention-bound-exceeded
                                       (str "max-bytes-" max-bytes "-lt-2x-active-" active-bytes)
                                       {:max-bytes (long max-bytes) :active-bytes (long active-bytes)})

                          (and (some? available-cids)
                               (schema/valid-cid64-lc? lkg-cid)
                               (not (contains? available-cids lkg-cid)))
                          (fail-result :release-lkg-evicted
                                       (str "lkg-release-evicted:" lkg-cid)
                                       {:lkg-release-cid lkg-cid})

                          :else
                          (let [decl-digest (get-field release :trusted-root-digest "trusted_root_digest" "trusted-root-digest")
                                decl-gen (get-field release :release-generation "release_generation" "release-generation")
                                decl-manifest (get-field release
                                                         :trusted-root-manifest "trusted_root_manifest" "trusted-root-manifest"
                                                         :trusted-root-anchors "trusted_root_anchors" "trusted-root-anchors")
                                exp-rel-cid (:expected-release-cid opts)
                                require-bound? (boolean (or (:require-trusted-root-binding? opts) (:require-bound? opts)))
                                trust-bound? (boolean (some some? [decl-digest decl-gen decl-manifest
                                                                   (:trusted-root-manifest opts) (:active-trust-root-manifest opts) exp-rel-cid]))
                                browser-js-bytes (some-> (get norm-assets "bitecho-browser.js") :cid blobs-by-cid)
                                tr-res (when (or trust-bound? require-bound?)
                                         (witness/verify-app-release-bound-trust-root
                                          (:active-trust-root-manifest opts)
                                          release
                                          (or (:trusted-root-manifest opts) decl-manifest browser-js-bytes)
                                          (cond-> (merge {:mode :pupd1 :computed-release-cid (:release-cid sig-res)
                                                          :require-bound? require-bound?}
                                                         (select-keys opts [:commercial-operators :elapsed-days-since-pin :elapsed-epochs-since-pin]))
                                            exp-rel-cid (assoc :expected-release-cid exp-rel-cid))))]
                            (if (and (or trust-bound? require-bound?) (not (:ok? tr-res)))
                              {:ok? false :error (:error tr-res)
                               :reason (name (or (get-in tr-res [:effects 0 :cause]) (:error tr-res)))
                               :effects (:effects tr-res)}
                              (merge
                               {:ok? true :release-cid (:release-cid sig-res) :seq (long rel-seq)
                                :genesis-anchor-cid rel-genesis :headers-config-cid hdr-cid
                                :headers (:headers hdr-res) :assets (:assets asset-res)
                                :bytes-at-rest active-bytes :signers (:signers sig-res)
                                :lkg-release-cid lkg-cid :trust-bound? trust-bound? :release release
                                :effects (if trust-bound?
                                           []
                                           [{:fx/type :fx/diagnose :code :app-release-legacy-unbound-tolerated
                                             :severity :info :release-cid (:release-cid sig-res)
                                             :sunset-policy app-release-trust-binding-sunset-policy}])}
                               (select-keys tr-res [:trusted-root-digest :release-generation])))))))))))))))))

;; =============================================================================
;; 6. Single-Authority Generation-Tagged Release Reducer (Rules 4 & 5)
;; =============================================================================

(defn init-release-state
  "Initializes a single-authority generation-tagged BIP-017b release resolver state map."
  ([] (init-release-state {}))
  ([opts]
   (let [lkg (norm-lc (:lkg-release-cid opts))
         ok-lkg (when (schema/valid-cid64-lc? lkg) lkg)]
     {:phase :idle
      :generation (long (or (:generation opts) 0))
      :genesis-anchor-cid (norm-lc (:genesis-anchor-cid opts))
      :trusted-signers (set (map norm-lc (:trusted-signers opts)))
      :threshold (long (or (:threshold opts) 2))
      :require-pqc-identity? (boolean (:require-pqc-identity? opts))
      :max-bytes (:max-bytes opts)
      :current-seq (long (or (:current-seq opts) 0))
      :active-release nil
      :lkg-release-cid ok-lkg
      :lkg-release nil
      :pinned-release-cids (if ok-lkg #{ok-lkg} #{})
      :last-error nil
      :diagnostics {:dropped 0 :causes {} :events []}})))

(defn- ar-record-diagnose
  [state diag]
  (let [kind (or (:kind diag) :unknown)]
    (-> state
        (update-in [:diagnostics :dropped] (fnil inc 0))
        (update-in [:diagnostics :causes kind] (fnil inc 0))
        (update-in [:diagnostics :events]
                   (fn [evs] (vec (take-last 64 (conj (vec evs) diag))))))))

(defn transition
  "Pure Sans-IO reducer `(transition state event) -> [new-state effects]`.
   Enforces:
   - Stale generation isolation (`ev-gen < current-gen` -> `:ignored-stale-release`, zero mutation)
   - Strict monotonic `seq` floor (`seq <= current-seq` -> `:release-seq-non-monotonic`, zero mutation)
   - Fail-closed genesis, 2-of-3 quorum, headers-config, asset integrity, SHA-384 SRI,
     storage accounting, retention bound, and atomic LKG pin protection
   - Invariant: `(:dropped (:diagnostics st)) == sum(vals(:causes (:diagnostics st)))`."
  [state event]
  (let [st (merge (init-release-state) state)
        cur-gen (long (:generation st 0))
        ev-gen (:generation event)
        etype (:type event)]
    (cond
      (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:fx/type :fx/diagnose
                  :kind :ignored-stale-release
                  :event-type etype
                  :event-generation (long ev-gen)
                  :current-generation cur-gen
                  :reason "stale-generation-callback"}]
        [(ar-record-diagnose st diag) [diag]])

      (= etype :apply-release)
      (let [release (:release event)
            envelope (:envelope event)
            blobs (or (:blobs event) {})
            rel-seq (get-field release :seq "seq")
            cur-seq (long (:current-seq st 0))
            pinned-genesis (:genesis-anchor-cid st)
            rel-genesis (some-> (get-field release :genesis-anchor-cid "genesis_anchor_cid" "genesis-anchor-cid")
                                str str/trim str/lower-case)]
        (cond
          (or (not (schema/valid-cid64-lc? pinned-genesis))
              (not (schema/valid-cid64-lc? rel-genesis))
              (not= pinned-genesis rel-genesis))
          (let [diag {:fx/type :fx/diagnose
                      :kind :release-genesis-missing
                      :reason "genesis-anchor-cid-missing-or-mismatched"}]
            [(-> st (assoc :last-error :release-genesis-missing) (ar-record-diagnose diag)) [diag]])

          (or (not (ar-int? rel-seq))
              (<= (long rel-seq) cur-seq))
          (let [diag {:fx/type :fx/diagnose
                      :kind :release-seq-non-monotonic
                      :current-seq cur-seq
                      :proposed-seq rel-seq
                      :reason (str "seq-" rel-seq "-lte-current-" cur-seq)}]
            [(-> st (assoc :last-error :release-seq-non-monotonic) (ar-record-diagnose diag)) [diag]])

          :else
          (let [val-res (validate-release-bundle
                         release
                         envelope
                         blobs
                         {:genesis-anchor-cid pinned-genesis
                          :trusted-signers (:trusted-signers st)
                          :threshold (:threshold st)
                          :require-pqc-identity? (boolean (:require-pqc-identity? st))
                          :max-bytes (:max-bytes st)
                          :lkg-release-cid (:lkg-release-cid st)})]
            (if-not (:ok? val-res)
              (let [diag (or (first (:effects val-res))
                             {:fx/type :fx/diagnose :kind (:error val-res) :reason (:reason val-res)})]
                [(-> st
                     (assoc :last-error (:error val-res))
                     (ar-record-diagnose diag))
                 [diag]])
              (let [next-gen (max (inc cur-gen) (long (or ev-gen 0)))
                    rcid (:release-cid val-res)
                    new-seq (:seq val-res)
                    pin-lkg? (or (nil? (:lkg-release-cid st)) (true? (:pin-as-lkg? event)))
                    new-lkg-cid (if pin-lkg? rcid (:lkg-release-cid st))
                    new-lkg-rel (if pin-lkg? val-res (:lkg-release st))
                    pinned (cond-> (set (:pinned-release-cids st))
                             rcid (conj rcid)
                             new-lkg-cid (conj new-lkg-cid))
                    st' (assoc st
                               :phase :active
                               :generation next-gen
                               :current-seq new-seq
                               :active-release val-res
                               :lkg-release-cid new-lkg-cid
                               :lkg-release new-lkg-rel
                               :pinned-release-cids pinned
                               :last-error nil)
                    effs [{:type :persist-release-floor
                           :current-seq new-seq
                           :active-release-cid rcid
                           :lkg-release-cid new-lkg-cid}
                          {:type :emit
                           :event :release-activated
                           :release-cid rcid
                           :seq new-seq
                           :generation next-gen}]]
                [st' effs])))))

      (= etype :pin-lkg)
      (let [cid (some-> (:release-cid event) str str/trim str/lower-case)]
        (if-not (schema/valid-cid64-lc? cid)
          (let [diag {:fx/type :fx/diagnose :kind :release-lkg-evicted :reason "invalid-lkg-cid"}]
            [(-> st (assoc :last-error :release-lkg-evicted) (ar-record-diagnose diag)) [diag]])
          [(-> st
               (assoc :lkg-release-cid cid)
               (update :pinned-release-cids (fnil conj #{}) cid))
           []]))

      (= etype :evict-release)
      (let [cid (some-> (:release-cid event) str str/trim str/lower-case)
            active-cid (get-in st [:active-release :release-cid])
            lkg-cid (:lkg-release-cid st)]
        (if (or (= cid lkg-cid) (= cid active-cid))
          (let [diag {:fx/type :fx/diagnose
                      :kind :release-lkg-evicted
                      :release-cid cid
                      :reason "cannot-evict-pinned-lkg-or-active-release"}]
            [(-> st (assoc :last-error :release-lkg-evicted) (ar-record-diagnose diag)) [diag]])
          [(update st :pinned-release-cids disj cid) []]))

      (= etype :check-retention)
      (let [mb (:max-bytes event)
            active-bytes (long (or (get-in st [:active-release :bytes-at-rest]) 0))]
        (if (and (some? mb) (< (long mb) (* 2 active-bytes)))
          (let [diag {:fx/type :fx/diagnose
                      :kind :retention-bound-exceeded
                      :max-bytes (long mb)
                      :active-bytes active-bytes
                      :reason (str "max-bytes-" mb "-lt-2x-active-" active-bytes)}]
            [(-> st (assoc :last-error :retention-bound-exceeded) (ar-record-diagnose diag)) [diag]])
          [(assoc st :max-bytes mb) []]))

      :else
      (let [diag {:fx/type :fx/diagnose
                  :kind :unknown-release-event
                  :event-type etype
                  :reason "unknown-release-event"}]
        [(ar-record-diagnose st diag) [diag]]))))

;; =============================================================================
;; 7. Atomic `/app/*` Asset Response Resolver
;; =============================================================================

(defn sanitize-app-asset-key
  "Maps `/app`, `/app/`, `/app/<asset>`, or `<asset>` to a safe relative asset key.
   Returns `nil` on path traversal (`..`, null bytes, hidden segments)."
  [raw-path]
  (when (and (string? raw-path) (not (str/includes? raw-path "\u0000")))
    (let [no-query (first (str/split raw-path #"[?#]" 2))
          trimmed (str/trim no-query)
          stripped (cond
                     (or (= trimmed "/app") (= trimmed "/app/") (= trimmed "") (= trimmed "/"))
                     "index.html"

                     (str/starts-with? trimmed "/app/")
                     (subs trimmed 5)

                     (str/starts-with? trimmed "app/")
                     (subs trimmed 4)

                     (str/starts-with? trimmed "/")
                     (subs trimmed 1)

                     :else trimmed)
          segs (remove str/blank? (str/split stripped #"[/\\]"))]
      (when-not (some #(or (= % "..") (and (str/starts-with? % ".") (not= % "."))) segs)
        (if (empty? segs)
          "index.html"
          (str/join "/" segs))))))

(defn resolve-app-asset-response
  "Resolves an HTTP request path under `/app/*` strictly against the active validated
   BIP-017b release in `release-state`, attaching security headers exclusively from the
   resolved `:headers-config` CID."
  [release-state req-path blobs-by-cid]
  (let [active (:active-release release-state)]
    (cond
      (nil? active)
      {:ok? false :status 404 :error :no-active-release :effects []}

      :else
      (if-let [asset-key (sanitize-app-asset-key req-path)]
        (if-let [asset-meta (get-in active [:assets asset-key])]
          (let [cid (:cid asset-meta)
                bs (get blobs-by-cid cid)]
            (cond
              (nil? bs)
              {:ok? false
               :status 503
               :error :release-asset-missing
               :effects [{:fx/type :fx/diagnose
                          :kind :release-asset-missing
                          :asset-key asset-key
                          :cid cid
                          :reason (str "active-release-asset-missing:" asset-key)}]}

              (not= cid (crypto/sha256-hex bs))
              {:ok? false
               :status 503
               :error :release-asset-corrupt
               :effects [{:fx/type :fx/diagnose
                          :kind :release-asset-corrupt
                          :asset-key asset-key
                          :cid cid
                          :reason (str "active-release-asset-corrupt:" asset-key)}]}

              :else
              {:ok? true
               :status 200
               :asset-key asset-key
               :cid cid
               :release-cid (:release-cid active)
               :seq (:seq active)
               :headers (merge (:headers active)
                               {"Content-Type" (:content-type asset-meta)
                                "ETag" (str "\"" cid "\"")
                                "X-Bitecho-Blob-Cid" cid
                                "X-Bitecho-Release-Cid" (:release-cid active)
                                "X-Bitecho-Release-Seq" (str (:seq active))})
               :body bs
               :effects []}))
          {:ok? false :status 404 :error :asset-not-found :effects []})
        {:ok? false :status 403 :error :forbidden :effects []}))))

;; =============================================================================
;; Light Updater, Mesh Chunk Assembly & Control-Plane Router
;; (Extracted from `bitecho.deploy.core` in BIP-060 Wave 1B)
;; =============================================================================

(defn- norm-cid-val [v] (or (schema/normalize-hex v) (str v)))

(defn- manifest-cids-consistent?
  "G-E (`E1` / `Nexus 2745`): Ensures top-level `:*manifest-cid` values match signed `:artifacts`."
  [m]
  (let [arts (:artifacts m)]
    (or (not (map? arts))
        (every? (fn [[k v]] (let [a (get arts k)] (or (nil? a) (= v (norm-cid-val a)))))
                (cc/extract-manifest-cids m)))))

(defn- sorted-map-keys-in [m ks]
  (reduce (fn [acc k] (if-let [v (get m k)] (assoc acc k (into (sorted-map) v)) acc)) {} ks))

(defn canonical-config-pointer-map
  "Normalizes a per-network config pointer manifest map (excluding `:signature`) for deterministic signing.
   G-E (`E1`): Role manifest CIDs (`:light-node-manifest-cid`, etc.) are folded into signed `:artifacts`."
  [pointer-map]
  (let [tm (cc/extract-manifest-cids pointer-map)
        arts (when (or (:artifacts pointer-map) (seq tm))
               (into (sorted-map) (merge tm (:artifacts pointer-map))))]
    (cond-> (merge {:network (str (or (:network pointer-map) "devnet"))
                    :seq (long (or (:seq pointer-map) 1))
                    :activate-at-epoch (schema/long0 (:activate-at-epoch pointer-map))
                    :code-target-cid (str (or (:code-target-cid pointer-map) ""))
                    :domains (into (sorted-map) (or (:domains pointer-map) {}))
                    :policy-theta (into (sorted-map) (or (:policy-theta pointer-map) {}))
                    :author-pubkey (or (schema/normalize-hex (:author-pubkey pointer-map)) "")}
                   (sorted-map-keys-in pointer-map [:node-runtimes :host-target]))
      arts (assoc :artifacts arts)
      (:system-merkle-root pointer-map) (assoc :system-merkle-root (or (schema/normalize-hex (:system-merkle-root pointer-map)) "")))))

(defn canonical-config-pointer-signing-payload
  "Domain-separated canonical payload for signing a config pointer."
  [pointer-map]
  ["bitecho-config-pointer-v1" (canonical-config-pointer-map pointer-map)])

(def ^:private min-safe-long #?(:clj Long/MIN_VALUE :cljs -9007199254740991))
(def ^:private max-safe-long #?(:clj Long/MAX_VALUE :cljs 9007199254740991))

(defn valid-long?
  "Returns true iff `x` is an integer within cross-runtime safe long bounds."
  [x]
  (and (integer? x)
       (<= min-safe-long x max-safe-long)))

(defn- valid-int-or-nil?
  [x]
  (or (nil? x) (valid-long? x)))

(defn- url-path-only
  "Extracts only the case-sensitive URL path component (stripping scheme/authority, protocol-relative
   `//host` authority, query `?.*`, and fragment `#.*`) so hosts, queries, or fragments like
   `//canary/active.edn`, `?next=/canary`, or `#/canary/` cannot spoof channel selection."
  [url]
  (-> (str (or url ""))
      (str/replace #"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^/?#]*" "")
      (str/replace #"[?#].*$" "")))

(def ^:const default-max-config-seq-floor-jump
  "Default maximum single-CRL monotonic `:min-config-seq` floor jump above
   `(max active-config-seq last-applied-seq min-config-seq-floor)` (H2 brick guard)."
  1000000)

(defn- normalize-deploy-channel
  [ch]
  (let [k (cond
            (keyword? ch) ch
            (schema/non-blank-str? ch) (keyword (str/lower-case (str/trim ch)))
            :else nil)]
    (when (contains? #{:canary :active :root} k) k)))

(defn deploy-channel-for-state
  "Infers deploy channel (`:canary` vs `:active`) from explicit `:deploy-channel` or exact case-sensitive
   `:pointer-url` path segment (`canary` or `canary.edn`)."
  [state]
  (let [explicit (normalize-deploy-channel (or (:deploy-channel state)
                                               (get-in state [:config :deploy-channel])))
        path (url-path-only (:pointer-url state))]
    (cond
      explicit explicit
      (boolean (re-find #"/canary(?:\.edn)?(?:/|$)" path)) :canary
      :else :active)))

(defn required-deploy-threshold
  "Returns required distinct deploy-authority signer threshold:
   - `:canary` -> `:canary-quorum-threshold` (default 1, `1-of-N`, still subject to strict CRL + monotonic floor)
   - `:active` / `:root` -> `:active-quorum-threshold` (default 2, `2-of-3`, enforced unconditionally)."
  ([state]
   (required-deploy-threshold state nil))
  ([state _cur-ep]
   (if (= :canary (deploy-channel-for-state state))
     (max 1 (schema/safe-long (:canary-quorum-threshold state) 1))
     (max 2 (schema/safe-long (:active-quorum-threshold state) 2)))))

(defn canonical-crl-signing-payload
  "Canonical signing tuple for a deploy-authority CRL + monotonic floor update."
  [crl]
  ["bitecho-deploy-crl-v1"
   (schema/safe-long (:crl-seq crl) 0)
   (schema/normalize-hex (:author-pubkey crl))
   (vec (sort (keep schema/normalize-hex (or (:revoked crl) #{}))))
   (schema/safe-long (:min-config-seq crl) 0)
   (schema/safe-long (:effective-epoch crl) 0)])

(def ^:private pqc-deploy-algs
  #{:mldsa65 :multisig-mldsa65 :hybrid-ed25519-mldsa65})

(def ^:private single-signer-pqc-algs
  #{:mldsa65 :hybrid-ed25519-mldsa65})

(defn- multisig-proof-shape?
  [pf]
  (and (map? pf)
       (or (= :multisig-mldsa65 (:signer-alg pf))
           (contains? pf :multisig-descriptor)
           (contains? pf :member-proofs))))

(defn verify-deploy-proof-or-sig
  "Verifies a deploy pointer or CRL against `trusted` and `revoked` sets, unconditionally enforcing PQC (`0x03`/`0x04`):
   - Strict CRL: rejects revoked `author` AND any revoked member inside a `0x04` `:multisig-mldsa65`
     proof or `k-of-n` `:principal-proofs` map.
   - Channel threshold (`required-thresh`):
     - `0x04` `:multisig-mldsa65` `:principal-proof` satisfies `threshold >= required-thresh` iff
       no signing member in `(:member-proofs proof)` is in `revoked`.
     - `:principal-proofs` map `{signer-id -> proof}` satisfies iff `>= required-thresh` distinct
       trusted, non-revoked PQC signers verify cleanly (rejecting any nested multisig shape).
     - Single `0x03` `:mldsa65` `:principal-proof` satisfies iff `required-thresh <= 1`.
     - Classical Ed25519 `:signature` without a valid PQC proof is unconditionally rejected."
  [trusted revoked author payload-bytes {:keys [principal-proof principal-proofs]}
   {:keys [required-thresh]}]
  (let [dsa-prov (pqc/default-mldsa65-provider)]
    (cond
      (empty? trusted)
      {:ok? false :error :no-trusted-deploy-authorities}

      (and author (contains? revoked author))
      {:ok? false :error :revoked-deploy-authority}

      (map? principal-proofs)
      (let [revoked-present? (some (fn [[k _]] (contains? revoked (schema/normalize-hex k))) principal-proofs)
            nested-multisig? (some (fn [[_ pf]] (multisig-proof-shape? pf)) principal-proofs)
            ver (principal/verify-threshold
                 trusted payload-bytes principal-proofs required-thresh
                 {:context :pointer
                  :allow-v0? false
                  :pqc-only? true
                  :revoked-ids revoked
                  :dsa-provider dsa-prov
                  :allowed-signer-algs single-signer-pqc-algs
                  :forbid-multisig-proof? true})]
        (cond
          revoked-present? {:ok? false :error :revoked-deploy-authority}
          nested-multisig? {:ok? false :error :nested-multisig-not-allowed}
          (not (:ok? ver)) {:ok? false :error :insufficient-deploy-quorum}
          :else {:ok? true :signers (:verified-signers ver)}))

      (map? principal-proof)
      (let [raw-ms-thresh (get-in principal-proof [:multisig-descriptor :threshold])]
        (cond
          (not (valid-int-or-nil? raw-ms-thresh))
          {:ok? false :error :malformed-config-pointer}

          (not (and author (contains? trusted author)))
          {:ok? false :error :unauthorized-config-authority}

          :else
          (let [member-proofs (when (multisig-proof-shape? principal-proof)
                                (:member-proofs principal-proof))
                revoked-member? (boolean (and (sequential? member-proofs)
                                              (some #(and (map? %)
                                                          (contains? revoked (schema/normalize-hex (:principal-id %))))
                                                    member-proofs)))]
            (if revoked-member?
              {:ok? false :error :revoked-deploy-authority}
              (let [ver (principal/verify-principal-proof
                         author payload-bytes principal-proof dsa-prov
                         {:context :pointer :allow-v0? false})
                    alg (:signer-alg ver)
                    ms-thresh (schema/safe-long raw-ms-thresh 1)
                    effective-thresh (if (= :multisig-mldsa65 alg) ms-thresh 1)]
                (cond
                  (not (true? (:ok? ver)))
                  {:ok? false :error :invalid-config-pointer-signature}

                  (not (contains? pqc-deploy-algs alg))
                  {:ok? false :error :invalid-config-pointer-signature}

                  (< effective-thresh required-thresh)
                  {:ok? false :error :insufficient-deploy-quorum}

                  :else
                  {:ok? true :signers [author]}))))))

      :else
      (if (not (and author (contains? trusted author)))
        {:ok? false :error :unauthorized-config-authority}
        {:ok? false :error :invalid-config-pointer-signature}))))

(defn- safe-seq-or-set
  [x]
  (when (or (set? x) (sequential? x)) x))

(defn effective-revoked-authorities
  "Returns the merged set of normalized revoked deploy authority hex keys from `state`."
  [state]
  (into #{} (keep schema/normalize-hex
                  (mapcat safe-seq-or-set
                          [(:revoked-deploy-authorities state)
                           (get-in state [:config :revoked-deploy-authorities])]))))

(defn- effective-min-config-seq-floor
  [state]
  (apply max (map #(schema/safe-long % 0) [(:min-config-seq-floor state) (get-in state [:config :min-config-seq-floor])])))

(defn- uniform-sortable-map-or-nil?
  [m]
  (or (nil? m)
      (and (map? m)
           (or (empty? m)
               (every? keyword? (keys m))
               (every? string? (keys m))))))

(defn- valid-config-pointer-shape?
  [m]
  (and (map? m)
       (every? #(valid-int-or-nil? (get m %)) [:seq :activate-at-epoch])
       (every? #(uniform-sortable-map-or-nil? (get m %))
               [:domains :policy-theta :node-runtimes :artifacts :host-target])
       (or (nil? (:artifacts m))
           (empty? (cc/extract-manifest-cids m))
           (every? keyword? (keys (:artifacts m))))))

(defn verify-config-pointer
  "Verifies authority membership, strict CRL, monotonic `:min-config-seq-floor`, channel-aware
   `k-of-n` quorum (`active` `2-of-3`, `canary` `1-of-N`), and ML-DSA-65 / `0x04` `:principal-proof`
   (or Ed25519 signature during dual-anchor grace) on `pointer-map`.
   BIP-021 §2.6.2: fails CLOSED when `:trusted-deploy-authorities` is empty.
   Optional `opts` supports `:check-seq?` (default true); monotonic `:min-config-seq-floor` is
   ALWAYS enforced even when `:check-seq?` is false."
  ([state pointer-map]
   (verify-config-pointer state pointer-map nil))
  ([state pointer-map opts]
   (cond
     (not (valid-config-pointer-shape? pointer-map))
     {:ok? false :error :malformed-config-pointer}

     (not (manifest-cids-consistent? pointer-map))
     {:ok? false :error :manifest-cid-mismatch}

     :else
     (let [canon (canonical-config-pointer-map pointer-map)
           author (:author-pubkey canon)
           trusted (set (keep schema/normalize-hex (or (:trusted-deploy-authorities state)
                                                       (get-in state [:config :trusted-deploy-authorities])
                                                       [])))
           revoked (effective-revoked-authorities state)
           check-seq? (not (false? (:check-seq? opts)))
           cur-seq (schema/safe-long (:active-config-seq state) 0)
           floor-seq (effective-min-config-seq-floor state)
           ptr-seq (schema/safe-long (:seq canon) 0)
           seq-ok? (or (not check-seq?) (> ptr-seq cur-seq))
           floor-ok? (>= ptr-seq floor-seq)
           req-thresh (required-deploy-threshold state)
           payload-obj (canonical-config-pointer-signing-payload canon)
           payload-bytes (principal/encode-signing-payload payload-obj)
           auth-res (verify-deploy-proof-or-sig
                     trusted revoked author payload-bytes
                     {:principal-proof (:principal-proof pointer-map)
                      :principal-proofs (:principal-proofs pointer-map)}
                     {:required-thresh req-thresh})]
       (cond
         (not (:ok? auth-res))
         auth-res

         (not floor-ok?)
         {:ok? false :error :below-config-seq-floor :floor floor-seq :actual ptr-seq}

         (not seq-ok?)
         {:ok? false :error :stale-config-pointer-seq}

         :else
         {:ok? true
          :signers (:signers auth-res)
          :pointer (cond-> (assoc canon
                                  :config-hash (or (:config-hash pointer-map) (crypto/sha256-hex canon)))
                     (:signature pointer-map) (assoc :signature (schema/normalize-hex (:signature pointer-map)))
                     (:principal-proof pointer-map) (assoc :principal-proof (:principal-proof pointer-map))
                     (:principal-proofs pointer-map) (assoc :principal-proofs (:principal-proofs pointer-map)))})))))

(defn- valid-crl-shape?
  [crl]
  (and (map? crl)
       (valid-long? (:crl-seq crl))
       (every? #(valid-int-or-nil? (get crl %)) [:min-config-seq :effective-epoch])
       (or (nil? (:revoked crl)) (set? (:revoked crl)) (sequential? (:revoked crl)))))

(defn apply-deploy-authority-crl
  "Pure fail-closed reducer applying a signed deploy-authority CRL & monotonic `:min-config-seq` floor.
   - Fails closed with `:malformed-crl` on non-long / out-of-range `:crl-seq`/`:min-config-seq`/`:effective-epoch`
     or non-set/sequential `:revoked`.
   - Fails closed with `:crl-not-yet-effective` when `:effective-epoch` exceeds known current epoch.
   - Requires monotonic `:crl-seq` (`> (:crl-seq state 0)`).
   - Verifies CRL signature/proof against non-revoked `:trusted-deploy-authorities` using PQC-only active quorum (>= 2).
   - Irreversibly unions `:revoked` into `:revoked-deploy-authorities` and monotonically ratchets
     `:min-config-seq-floor` upward (`max`)."
  ([state crl]
   (apply-deploy-authority-crl state crl nil))
  ([state crl opts]
   (if-not (valid-crl-shape? crl)
     {:ok? false :error :malformed-crl}
     (let [cur-crl-seq (schema/safe-long (:crl-seq state) 0)
           next-crl-seq (long (:crl-seq crl))
           eff-ep (:effective-epoch crl)
           cur-ep (or (:current-epoch opts) (:current-epoch state) (:epoch state))
           trusted (set (keep schema/normalize-hex (or (:trusted-deploy-authorities state)
                                                       (get-in state [:config :trusted-deploy-authorities])
                                                       [])))
           revoked (effective-revoked-authorities state)
           author (schema/normalize-hex (:author-pubkey crl))
           req-thresh (max 2 (required-deploy-threshold (assoc state :deploy-channel :active)))
           payload-obj (canonical-crl-signing-payload crl)
           payload-bytes (principal/encode-signing-payload payload-obj)
           auth-res (verify-deploy-proof-or-sig
                     trusted revoked author payload-bytes
                     {:principal-proof (:principal-proof crl)
                      :principal-proofs (:principal-proofs crl)}
                     {:required-thresh req-thresh})]
       (cond
         (<= next-crl-seq cur-crl-seq)
         {:ok? false :error :stale-crl-seq}

         (and (valid-long? eff-ep) (pos? (long eff-ep)) (not (and (valid-long? cur-ep) (pos? (long cur-ep)))))
         {:ok? false :error :missing-current-epoch :effective-epoch (long eff-ep)}

         (and (valid-long? eff-ep) (valid-long? cur-ep) (> (long eff-ep) (long cur-ep)))
         {:ok? false :error :crl-not-yet-effective :effective-epoch (long eff-ep) :current-epoch (long cur-ep)}

         (not (:ok? auth-res))
         auth-res

         :else
         (let [new-revoked (into revoked (keep schema/normalize-hex (or (:revoked crl) #{})))
               remaining-trusted (remove #(contains? new-revoked %) trusted)
               raw-algs (merge (when (map? (get-in state [:config :trusted-deploy-authority-algs]))
                                 (get-in state [:config :trusted-deploy-authority-algs]))
                               (when (map? (:trusted-deploy-authority-algs state))
                                 (:trusted-deploy-authority-algs state)))
               auth-algs (into {} (keep (fn [[k v]]
                                          (when-let [nk (schema/normalize-hex k)]
                                            [nk (if (keyword? v) v (when (string? v) (keyword (str/lower-case (str/trim v)))))])))
                               raw-algs)
               ms-desc (when (and (map? (:principal-proof crl))
                                  (= :multisig-mldsa65 (:signer-alg (:principal-proof crl))))
                         (:multisig-descriptor (:principal-proof crl)))
               verified-ms-members (when (and (some? ms-desc)
                                              (sequential? (:member-proofs (:principal-proof crl))))
                                     (into #{}
                                           (keep #(when (map? %) (schema/normalize-hex (:principal-id %))))
                                           (:member-proofs (:principal-proof crl))))
               verified-pqc (into #{}
                                  (keep schema/normalize-hex)
                                  (concat (safe-seq-or-set (:verified-pqc-deploy-authorities state))
                                          (safe-seq-or-set (:signers auth-res))
                                          verified-ms-members))
               declared-pqc (into #{} (keep (fn [[k alg]] (when (contains? pqc-deploy-algs alg) k))) auth-algs)
               known-pqc (into verified-pqc declared-pqc)
               surviving-pqc-trusted (filter (fn [id]
                                               (and (contains? known-pqc id)
                                                    (not= :ed25519 (get auth-algs id))))
                                             remaining-trusted)
               ms-members (when (map? ms-desc) (:members ms-desc))
               ms-thresh (when (map? ms-desc) (schema/safe-long (:threshold ms-desc) 1))
               surviving-ms-members (when (sequential? ms-members)
                                      (count (filter (fn [m]
                                                       (let [mid (schema/normalize-hex (if (map? m) (:principal-id m) m))]
                                                         (and mid
                                                              (not (contains? new-revoked mid))
                                                              (contains? known-pqc mid)
                                                              (not= :ed25519 (get auth-algs mid)))))
                                                     ms-members)))
               has-surviving-0x04? (boolean
                                    (and (some? ms-desc)
                                         (some? author)
                                         (contains? (set remaining-trusted) author)
                                         (some? surviving-ms-members)
                                         (some? ms-thresh)
                                         (>= surviving-ms-members ms-thresh)))
               bricks-quorum? (or (empty? remaining-trusted)
                                  (and (some? surviving-ms-members)
                                       (some? ms-thresh)
                                       (< surviving-ms-members ms-thresh))
                                  (and (not has-surviving-0x04?)
                                       (< (count surviving-pqc-trusted) req-thresh)))
               cur-floor (effective-min-config-seq-floor state)
               req-floor (schema/safe-long (:min-config-seq crl) 0)
               base-seq (max 0
                             (schema/safe-long (:active-config-seq state) 0)
                             (schema/safe-long (:last-applied-seq state) 0)
                             cur-floor)
               raw-max-jump (or (:max-config-seq-floor-jump state)
                                (get-in state [:config :max-config-seq-floor-jump]))
               max-jump (if (and (valid-long? raw-max-jump) (pos? (long raw-max-jump)))
                          (long raw-max-jump)
                          default-max-config-seq-floor-jump)
               exceeds-floor-cap? (and (valid-long? (:min-config-seq crl))
                                       (> req-floor base-seq)
                                       (> (- req-floor base-seq) max-jump))
               next-floor (max cur-floor req-floor)]
           (cond
             bricks-quorum?
             {:ok? false :error :crl-would-brick-quorum}

             exceeds-floor-cap?
             {:ok? false
              :error :crl-floor-jump-exceeds-cap
              :base-seq base-seq
              :requested-floor req-floor
              :max-jump max-jump}

             :else
             {:ok? true
              :state (assoc state
                            :crl-seq next-crl-seq
                            :revoked-deploy-authorities new-revoked
                            :verified-pqc-deploy-authorities verified-pqc
                            :min-config-seq-floor next-floor)})))))))

(defn extract-persisted-updater-policy
  "Pure Sans-IO projection of irreversible updater CRL/floor state for atomic persistence across restarts."
  [state]
  {:schema "bitecho.updater-policy/v1"
   :crl-seq (schema/safe-long (:crl-seq state) 0)
   :min-config-seq-floor (effective-min-config-seq-floor state)
   :revoked-deploy-authorities (vec (sort (effective-revoked-authorities state)))})

(defn parse-persisted-updater-policy
  "Pure fail-closed parser for persisted `updater-policy.edn` maps.
   Validates `:schema` (`\"bitecho.updater-policy/v1\"` when present), salvages valid fields when
   another field is partially corrupted (recording `:corrupt-fields`), and returns nil when non-map,
   wrong schema, or zero valid fields exist."
  [m]
  (when (and (map? m)
             (or (not (contains? m :schema))
                 (= "bitecho.updater-policy/v1" (:schema m))))
    (let [has-crl-seq? (contains? m :crl-seq)
          valid-crl-seq? (and has-crl-seq? (valid-long? (:crl-seq m)))
          has-floor? (contains? m :min-config-seq-floor)
          valid-floor? (and has-floor? (valid-long? (:min-config-seq-floor m)))
          has-revoked? (contains? m :revoked-deploy-authorities)
          valid-revoked? (and has-revoked?
                              (or (set? (:revoked-deploy-authorities m))
                                  (sequential? (:revoked-deploy-authorities m))))
          corrupt (cond-> []
                    (and has-crl-seq? (some? (:crl-seq m)) (not valid-crl-seq?)) (conj :crl-seq)
                    (and has-floor? (some? (:min-config-seq-floor m)) (not valid-floor?)) (conj :min-config-seq-floor)
                    (and has-revoked? (some? (:revoked-deploy-authorities m)) (not valid-revoked?)) (conj :revoked-deploy-authorities))
          any-valid? (or valid-crl-seq? valid-floor? valid-revoked?)]
      (when (or any-valid? (empty? corrupt))
        (cond-> {:crl-seq (if valid-crl-seq? (max 0 (long (:crl-seq m))) 0)
                 :min-config-seq-floor (if valid-floor? (max 0 (long (:min-config-seq-floor m))) 0)
                 :revoked-deploy-authorities (if valid-revoked?
                                               (into #{} (keep schema/normalize-hex (:revoked-deploy-authorities m)))
                                               #{})}
          (seq corrupt) (assoc :corrupt-fields corrupt))))))

(defn route-control-plane-envelope
  "Pure control-plane transport router (`P-DEPLOY-7`, `Rule 5`):
   Mirrors a control-plane `envelope` across all available independent `transports`
   (e.g. `[{:id :validator-udp :available? true :send-ok? ...} {:id :https-relay :available? true :send-ok? ...}]`).
   - If at least one transport succeeds, `:delivered?` is `true`.
   - If ALL tried transports fail, increments `[:diagnostics :control-plane-transports-exhausted]`
     and emits a counted `:diagnose` naming `:peer` and `:transports-tried`."
  [state envelope transports]
  (let [avail (filterv #(not= false (:available? %)) transports)
        tried-ids (mapv :id avail)
        succeeded-ids (mapv :id (filter #(true? (:send-ok? %)) avail))
        delivered? (boolean (seq succeeded-ids))
        peer (or (:peer envelope)
                 (:callee envelope)
                 (:recipient envelope)
                 (:target envelope)
                 "broadcast")]
    (if delivered?
      {:delivered? true
       :transports-tried tried-ids
       :succeeded-transports succeeded-ids
       :state (fx/record-diag state :control-plane-mirrored-deliveries)
       :effects (mapv (fn [tid]
                        {:fx/type :fx/send :op :send-transport
                         :transport tid
                         :envelope envelope})
                      tried-ids)}
      (let [diag {:fx/type :fx/diagnose
                  :reason :control-plane-transports-exhausted
                  :peer peer
                  :envelope-type (or (:bitecho/type envelope) (:type envelope))
                  :transports-tried tried-ids}
            st' (fx/record-diag state :control-plane-transports-exhausted)]
        {:delivered? false
         :transports-tried tried-ids
         :succeeded-transports []
         :state st'
         :effects [diag]}))))

(defn- parse-semver-tuple
  [v]
  (let [clean (str/replace (str/trim (str (or v "0.0.0"))) #"^v" "")
        parts (str/split clean #"\.")
        parse-num (fn [s]
                    (let [digits (re-find #"^\d+" (str (or s "0")))]
                      (if digits
                        #?(:clj (Long/parseLong digits) :cljs (js/parseInt digits 10))
                        0)))]
    [(parse-num (nth parts 0 "0"))
     (parse-num (nth parts 1 "0"))
     (parse-num (nth parts 2 "0"))]))

(defn compare-semver
  "Compares two semantic version strings (e.g. `\"0.23.15\"` vs `\"0.23.16\"`).
   Returns -1, 0, or 1."
  [v1 v2]
  (compare (parse-semver-tuple v1) (parse-semver-tuple v2)))

(def ^:private role-target-cid-keys
  {:light-node :light-node-cid :full-node :full-node-cid
   :jvm-jar :jvm-jar-cid :browser :browser-cid})

(defn resolve-bundle-target-cid
  "Selects the role-specific artifact CID (`:light-node-cid`, `:full-node-cid`, `:jvm-jar-cid`,
   `:browser-cid`) from a signed pointer map, falling back to `:code-target-cid` and `:target-cid`."
  [pointer-map artifact-role]
  (when (map? pointer-map)
    (let [rk (get role-target-cid-keys (keyword (or artifact-role :light-node)) :code-target-cid)]
      (some #(schema/normalize-hex (get pointer-map %)) [rk :code-target-cid :target-cid]))))

(defn resolve-bundle-manifest-cid
  "Selects the optional role-specific BIP-017a chunk manifest CID (`:light-node-manifest-cid`,
   `:full-node-manifest-cid`, `:jvm-jar-manifest-cid`, `:browser-manifest-cid`) from a signed
   pointer map, falling back to `:chunk-manifest-cid` / `:manifest-cid`.
   Returns a normalized 64-hex string or `nil`; never overrides the signed final `:target-cid`."
  [pointer-map artifact-role]
  (cc/resolve-role-manifest-cid pointer-map artifact-role))

(def default-update-relay-origins
  "Default ordered multi-relay origins for BIP-022 Stage D.1 HTTP fallback failover."
  ["https://bitecho.org"
   "https://ns1.bitecho.org"
   "https://ns2.bitecho.org"
   "https://ns3.bitecho.org"])

(defn normalize-etag-cid
  "Normalizes an HTTP ETag (quoted `\"<cid>\"`, weak `W/\"<cid>\"`, or unquoted `<cid>`)
   to a lowercase trimmed string so cross-relay `Range` failover (`ns1 -> ns2`) never
   false-rejects identical content-addressed chunks."
  [etag]
  (when (schema/non-blank-str? etag)
    (let [clean (-> etag str/trim (str/replace #"(?i)^W/\s*" "") (str/replace #"^\"(.*)\"$" "$1") str/trim str/lower-case)]
      (when-not (str/blank? clean) clean))))

(defn parse-content-range
  "Parses an HTTP `Content-Range: bytes S-E/T` header into `{:start S :end E :total-bytes T}`.
   Returns nil when malformed or out of bounds."
  [header-val]
  (when (schema/non-blank-str? header-val)
    (when-let [[_ & nums] (re-matches #"(?i)\s*bytes\s+(\d+)-(\d+)/(\d+)\s*" (str/trim header-val))]
      (let [[s e t] (mapv #(#?(:clj Long/parseLong :cljs js/parseInt) % #?@(:cljs [10])) nums)]
        (when (and (>= s 0) (>= e s) (> t 0) (< e t))
          {:start s :end e :total-bytes t})))))

(defn- extract-url-origin
  [raw-url]
  (let [s (str/trim (str (or raw-url "")))]
    (when-not (str/blank? s)
      (when-let [[_ origin] (re-find #"^(https?://[^/]+)" s)]
        (str/replace origin #"/+$" "")))))

(defn build-blob-fetch-url
  "Derives the HTTPS `/artifact/v1/blob/<cid>` fetch URL from a pointer URL and verified CID."
  [pointer-url cid]
  (let [norm-cid (schema/normalize-hex cid)
        raw-url (str/trim (str (or pointer-url "")))]
    (when (and norm-cid (not (str/blank? raw-url)))
      (let [origin (or (extract-url-origin raw-url) "https://bitecho.org")]
        (str origin "/artifact/v1/blob/" norm-cid)))))

(defn build-blob-fetch-urls
  "Derives a deduplicated ordered vector of `/artifact/v1/blob/<cid>` URLs starting
   with the `pointer-url` origin followed by `relay-origins` (`ns1..ns3`)."
  [pointer-url relay-origins cid]
  (let [norm-cid (schema/normalize-hex cid)]
    (if-not norm-cid
      []
      (let [ptr-origin (extract-url-origin pointer-url)
            relays (if (some? relay-origins) relay-origins default-update-relay-origins)
            raw-origins (cond-> []
                          ptr-origin (conj ptr-origin)
                          true (into (keep extract-url-origin relays)))
            deduped (reduce (fn [acc o]
                              (if (some #(= % o) acc) acc (conj acc o)))
                            []
                            raw-origins)
            final-origins (if (seq deduped) deduped ["https://bitecho.org"])]
        (mapv #(str % "/artifact/v1/blob/" norm-cid) final-origins)))))

(def default-mesh-chunk-size-bytes
  "BIP-017a / BIP-021 §2.6.2 chunk size (192 KiB), strictly <= WebRTC SCTP 256 KiB cap."
  196608)

(def default-mesh-probe-timeout-ms
  "Initial probe / TTFB timeout (ms) for mesh-first auto-updater (BIP-021 §2.6.2)."
  3000)

(def default-mesh-chunk-timeout-ms
  "Per-chunk stall timeout (ms) for mesh-first auto-updater (BIP-021 §2.6.2)."
  5000)

(defn compute-mesh-fetch-ceiling-ms
  "Size-scaled total mesh fetch ceiling (BIP-021 §2.6.2, tuned for DTLS-in-CONNECT):
   `clamp(30000, 120000, 10000 + ceil(size_MiB) * 10000)`."
  [size-bytes]
  (let [bytes-val (max 0 (schema/long0 size-bytes))
        mib-ceil (if (zero? bytes-val)
                   1
                   (long (quot (+ bytes-val 1048575) 1048576)))
        raw (+ 10000 (* mib-ceil 10000))]
    (long (max 30000 (min 120000 raw)))))

(def max-mesh-bundle-bytes
  "Hard ceiling (64 MiB) for BIP-017a mesh-assembled bundle blobs."
  (* 64 1024 1024))

(defn- slice-bytes-compact
  "Slices `[offset, end)` from `bs` as an exact-sized compact byte array
   (`byte[]` on JVM, exact-sized `Uint8Array` via `crypto/compact-u8` on CLJS)."
  [bs ^long offset ^long end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int offset) (int end))
     :cljs (crypto/compact-u8 (.subarray bs offset end))))

(defn- concat-byte-chunks
  "Concatenates a vector of byte-array chunks into a single exact-sized compact byte array."
  [chunks ^long total-len]
  #?(:clj (let [out (byte-array (int total-len))]
            (loop [cs chunks
                   pos 0]
              (if-let [^bytes c (first cs)]
                (let [n (alength c)]
                  (System/arraycopy c 0 out (int pos) n)
                  (recur (rest cs) (+ pos n)))
                out)))
     :cljs (let [out (js/Uint8Array. total-len)]
             (loop [cs chunks
                    pos 0]
               (if-let [c (first cs)]
                 (do
                   (.set out c pos)
                   (recur (rest cs) (+ pos (.-byteLength c))))
                 out)))))

(defn build-mesh-chunk-request
  "Builds a BIP-017a mesh blob-chunk request frame (`<= 192 KiB` chunk size)."
  ([cid offset length]
   (build-mesh-chunk-request cid offset length nil))
  ([cid offset length req-id]
   (cond-> {:type :artifact-blob-chunk-req
            :cid (schema/normalize-hex cid)
            :offset (max 0 (schema/long0 offset))
            :length (max 1 (min default-mesh-chunk-size-bytes (long (or length default-mesh-chunk-size-bytes))))}
     req-id (assoc :req-id (str req-id)))))

(defn serve-mesh-blob-chunk
  "Pure BIP-017a server-side blob chunk slicer (BIP-021 §2.6.2).
   Slices `[offset, offset+length)` capped at `192 KiB` using exact-sized compact copies
   (zero 64 KiB `Buffer.poolSize` slab pinning on Node.js)."
  [blob-bytes req]
  (let [cid (schema/normalize-hex (:cid req))
        req-id (:req-id req)
        offset (schema/long0 (:offset req))
        req-len (max 1 (min default-mesh-chunk-size-bytes (long (or (:length req) default-mesh-chunk-size-bytes))))]
    (if-not (and blob-bytes (fressian/bytes? blob-bytes))
      (cond-> {:type :artifact-blob-chunk-res
               :ok? false
               :error :not-found
               :cid cid}
        req-id (assoc :req-id req-id))
      (let [total-len #?(:clj (long (alength ^bytes blob-bytes))
                         :cljs (long (.-byteLength blob-bytes)))]
        (if (or (neg? offset) (and (pos? total-len) (>= offset total-len)))
          (cond-> {:type :artifact-blob-chunk-res
                   :ok? false
                   :error :offset-out-of-range
                   :cid cid
                   :total-bytes total-len}
            req-id (assoc :req-id req-id))
          (let [end (min total-len (+ offset req-len))
                chunk-bs (slice-bytes-compact blob-bytes offset end)
                actual-len (- end offset)]
            (cond-> {:type :artifact-blob-chunk-res
                     :ok? true
                     :cid cid
                     :offset offset
                     :length actual-len
                     :total-bytes total-len
                     :eof? (>= end total-len)
                     :bytes chunk-bs}
              req-id (assoc :req-id req-id))))))))

(defn init-mesh-chunk-assembly
  "Initializes pure client-side BIP-017a mesh chunk reassembly state."
  ([cid] (init-mesh-chunk-assembly cid default-mesh-chunk-size-bytes))
  ([cid chunk-size-bytes]
   {:cid (schema/normalize-hex cid)
    :chunk-size (max 1 (min default-mesh-chunk-size-bytes (long (or chunk-size-bytes default-mesh-chunk-size-bytes))))
    :next-offset 0
    :total-bytes nil
    :chunks []
    :received-bytes 0
    :chunk-idx 0
    :done? false
    :error nil}))

(defn reduce-mesh-chunk-response
  "Pure client-side BIP-017a chunk reassembly reducer.
   Returns `{:done? bool :ok? bool :bytes ... :error ... :next-req ... :state updated-asm}`.
   Verifies `SHA-256 == cid` upon EOF, failing closed with `:mesh-cid-mismatch` on Byzantine peers."
  [asm resp]
  (let [expected-cid (:cid asm)
        resp-cid (schema/normalize-hex (:cid resp))]
    (cond
      (not (map? resp))
      {:done? true :ok? false :error :malformed-chunk-response :state (assoc asm :done? true :error :malformed-chunk-response)}

      (not= expected-cid resp-cid)
      {:done? true :ok? false :error :cid-mismatch-chunk :state (assoc asm :done? true :error :cid-mismatch-chunk)}

      (not (true? (:ok? resp)))
      (let [err (or (:error resp) :mesh-chunk-not-found)]
        {:done? true :ok? false :error err :state (assoc asm :done? true :error err)})

      :else
      (let [off (long (or (:offset resp) -1))
            total (long (or (:total-bytes resp) -1))
            chunk-bs (:bytes resp)
            chunk-len (if (and chunk-bs (fressian/bytes? chunk-bs))
                        #?(:clj (long (alength ^bytes chunk-bs))
                           :cljs (long (.-byteLength chunk-bs)))
                        -1)
            prev-total (:total-bytes asm)]
        (cond
          (or (not= off (long (:next-offset asm)))
              (neg? total)
              (> total max-mesh-bundle-bytes)
              (and (some? prev-total) (not= total (long prev-total)))
              (neg? chunk-len)
              (and (pos? total) (zero? chunk-len))
              (> (+ off chunk-len) total))
          {:done? true :ok? false :error :invalid-chunk-bounds :state (assoc asm :done? true :error :invalid-chunk-bounds)}

          :else
          (let [next-chunks (conj (vec (:chunks asm)) chunk-bs)
                next-off (+ off chunk-len)
                next-idx (inc (long (:chunk-idx asm 0)))
                asm1 (assoc asm
                            :total-bytes total
                            :chunks next-chunks
                            :next-offset next-off
                            :received-bytes next-off
                            :chunk-idx next-idx)]
            (if (or (true? (:eof? resp)) (>= next-off total))
              (let [full-bytes (concat-byte-chunks next-chunks total)
                    actual-cid (crypto/sha256-hex full-bytes)]
                (if (= actual-cid expected-cid)
                  {:done? true :ok? true :cid expected-cid :bytes full-bytes :state (assoc asm1 :done? true)}
                  {:done? true :ok? false :error :mesh-cid-mismatch :state (assoc asm1 :done? true :error :mesh-cid-mismatch)}))
              {:done? false
               :ok? true
               :next-req (build-mesh-chunk-request expected-cid next-off (:chunk-size asm)
                                                   (str (subs expected-cid 0 (min 8 (count expected-cid))) "-" next-idx))
               :state asm1})))))))

(defn- init-http-fallback-state
  [{:keys [max-retries-per-relay backoff-base-ms backoff-max-ms range-chunk-bytes urls]}]
  {:relay-index 0
   :attempt 0
   :max-retries-per-relay (max 1 (long (or max-retries-per-relay 3)))
   :backoff-base-ms (max 100 (long (or backoff-base-ms 1000)))
   :backoff-max-ms (max 1000 (long (or backoff-max-ms 8000)))
   :range-mode? false
   :range-chunk-bytes (max 1024 (min 524288 (long (or range-chunk-bytes 262144))))
   :range-offset 0
   :total-bytes nil
   :received-chunks []
   :etag nil
   :urls (vec (or urls []))})

(defn- reset-http-fallback
  [state urls]
  (let [fb (:http-fallback state)]
    (init-http-fallback-state {:max-retries-per-relay (:max-retries-per-relay fb 3)
                               :backoff-base-ms (:backoff-base-ms fb 1000)
                               :backoff-max-ms (:backoff-max-ms fb 8000)
                               :range-chunk-bytes (:range-chunk-bytes fb 262144)
                               :urls urls})))

(defn- compute-http-backoff-ms
  [attempt base-ms max-ms]
  (let [exp (max 0 (min 10 (dec (long (max 1 attempt)))))
        factor (bit-shift-left 1 exp)]
    (long (min (long max-ms) (* (long base-ms) factor)))))

(defn- next-range-window
  [fb]
  (let [off (long (:range-offset fb 0))
        chunk-sz (long (:range-chunk-bytes fb 262144))
        tot (:total-bytes fb)
        raw-end (+ off chunk-sz -1)
        end (if (and (integer? tot) (pos? (long tot)))
              (min (dec (long tot)) raw-end)
              raw-end)]
    [off (max off end)]))

(defn- record-light-diag
  "Records a counted Rule 5 diagnostic in both `[:diagnostics :causes reason]` (canonical),
   `[:diagnostics reason]` (backward-compatible flat key), `[:diagnostics :dropped]`, and `[:dropped]`."
  [st reason]
  (-> st
      (update :dropped (fnil inc 0))
      (fx/record-diag :dropped)
      (update-in [:diagnostics :causes reason] (fnil inc 0))
      (fx/record-diag reason)))

(defn init-light-updater-state
  "Initializes single-authority generation-tagged P-UPD-1 / BIP-022 Stage D.1 pointer auto-update
   state (`Rule 4`) shared across Node.js, JVM, and Browser light & full nodes."
  [{:keys [node-id artifact-role current-version current-cid trusted-deploy-authorities
           trusted-deploy-authority-algs pinned-version proxy-url pointer-url crl-url relay-origins force-http?
           prefer-manifest-first?
           max-retries-per-relay backoff-base-ms backoff-max-ms range-chunk-bytes
           poll-interval-ms last-applied-seq active-config-seq quarantined-cids
           require-pqc-identity? enforce-deploy-quorum? deploy-channel
           deploy-grace-until-epoch max-config-seq-floor-jump
           active-quorum-threshold canary-quorum-threshold
           revoked-deploy-authorities min-config-seq-floor crl-seq persisted-policy]}]
  (let [init-seq (schema/safe-long (or last-applied-seq active-config-seq) 0)
        pol (parse-persisted-updater-policy persisted-policy)
        pol-corrupt? (boolean (or (seq (:corrupt-fields persisted-policy))
                                  (seq (:corrupt-fields pol))
                                  (and (some? persisted-policy) (nil? pol))))
        eff-crl-seq (max (schema/safe-long crl-seq 0) (schema/safe-long (:crl-seq pol) 0))
        eff-floor (max (schema/safe-long min-config-seq-floor 0) (schema/safe-long (:min-config-seq-floor pol) 0))
        eff-revoked (into #{}
                          (keep schema/normalize-hex
                                (concat (safe-seq-or-set revoked-deploy-authorities)
                                        (safe-seq-or-set (:revoked-deploy-authorities pol)))))]
    (cond-> {:node-id (str (or node-id "light-node"))
             :artifact-role (keyword (or artifact-role :light-node))
             :phase :watching
             :generation 1
             :current-version (str (or current-version config/version))
             :current-cid (schema/normalize-hex current-cid)
             :lkg-version (str (or current-version config/version))
             :lkg-cid (schema/normalize-hex current-cid)
             :pinned-version (when (schema/non-blank-str? pinned-version)
                               (str/trim pinned-version))
             :proxy-url (when (schema/non-blank-str? proxy-url)
                          (str/trim proxy-url))
             :pointer-url (when (schema/non-blank-str? pointer-url)
                            (str/trim pointer-url))
             :crl-url (when (schema/non-blank-str? crl-url)
                        (str/trim crl-url))
             :deploy-channel (normalize-deploy-channel deploy-channel)
             :require-pqc-identity? (boolean require-pqc-identity?)
             :enforce-deploy-quorum? (boolean enforce-deploy-quorum?)
             :relay-origins (if (some? relay-origins)
                              (vec relay-origins)
                              default-update-relay-origins)
             :force-http? (boolean force-http?)
             :prefer-manifest-first? (boolean prefer-manifest-first?)
             :http-fallback (init-http-fallback-state {:max-retries-per-relay max-retries-per-relay
                                                       :backoff-base-ms backoff-base-ms
                                                       :backoff-max-ms backoff-max-ms
                                                       :range-chunk-bytes range-chunk-bytes
                                                       :urls []})
             :poll-interval-ms (max 5000 (schema/safe-long poll-interval-ms 60000))
             :active-config-seq init-seq
             :last-applied-seq init-seq
             :min-config-seq-floor eff-floor
             :crl-seq eff-crl-seq
             :revoked-deploy-authorities eff-revoked
             :pending-update nil
             :quarantined-cids (set (keep schema/normalize-hex (or quarantined-cids #{})))
             :trusted-deploy-authorities (set (keep schema/normalize-hex (or trusted-deploy-authorities #{})))
             :next-obs-seq 1
             :dropped 0
             :last-error (when pol-corrupt? :persisted-updater-policy-corrupt)
             :diagnostics {:causes (if pol-corrupt? {:persisted-updater-policy-corrupt 1} {}) :dropped 0}}
      (map? trusted-deploy-authority-algs)
      (assoc :trusted-deploy-authority-algs trusted-deploy-authority-algs)
      (some? deploy-grace-until-epoch)
      (assoc :deploy-grace-until-epoch (if (valid-long? deploy-grace-until-epoch)
                                         (long deploy-grace-until-epoch)
                                         :invalid-grace-deadline))
      (and (valid-long? max-config-seq-floor-jump) (pos? (long max-config-seq-floor-jump)))
      (assoc :max-config-seq-floor-jump (long max-config-seq-floor-jump))
      (and (valid-long? active-quorum-threshold) (pos? (long active-quorum-threshold)))
      (assoc :active-quorum-threshold (long active-quorum-threshold))
      (and (valid-long? canary-quorum-threshold) (pos? (long canary-quorum-threshold)))
      (assoc :canary-quorum-threshold (long canary-quorum-threshold)))))

(defn- light-update-obs-record
  [st epoch transition data]
  (let [obs-seq (long (:next-obs-seq st 1))]
    [(assoc st :next-obs-seq (inc obs-seq))
     {:fx/type :fx/emit :op :obs-record
      :record {:schema "bitecho-obs-record-v1"
               :node-id (:node-id st)
               :seq obs-seq
               :head-epoch (schema/long0 epoch)
               :finalized-epoch (schema/long0 epoch)
               :step :light-node-auto-update
               :level (if (contains? #{:refused :rolled-back} transition) :warn :info)
               :duration-ms 0
               :delta-summary {:transition transition}
               :data (assoc (or data {}) :transition transition)}}]))

(defn- wrong-phase-result
  [state ev-type cur-gen]
  (let [diag {:fx/type :fx/diagnose
              :reason :light-update-wrong-phase
              :event-type ev-type
              :phase (:phase state)
              :generation cur-gen}]
    [(record-light-diag state :light-update-wrong-phase) [diag]]))

(defn- stage-verified-blob
  [state ep cur-gen pending actual-cid full-bytes]
  (let [next-gen (inc cur-gen)
        st1 (assoc state
                   :phase :health-checking
                   :generation next-gen
                   :pending-update (assoc pending :verified-cid actual-cid))
        [st2 obs-eff] (light-update-obs-record st1 ep :staged {:target-version (:target-version pending)
                                                               :cid actual-cid})]
    [st2 [(cond-> {:fx/type :fx/host :op :stage-light-bundle
                   :cid actual-cid
                   :target-version (:target-version pending)}
            full-bytes (assoc :bytes full-bytes))
          {:fx/type :fx/host :op :atomic-swap-and-restart-light-node
           :cid actual-cid
           :generation next-gen}
          obs-eff]]))

(def max-manifest-update-chunks
  "Hard ceiling on number of BIP-017a chunks accepted during P-UPD-1 auto-update manifest reassembly."
  512)

(defn- parse-and-validate-update-chunk-manifest
  "Pure detector and fail-closed validator for a BIP-017a v1 chunk manifest received during
   P-UPD-1 auto-update. Returns `nil` when `bs` is not a chunk manifest, or a map with
   `:manifest? true :ok? true/false` verifying `total_sha256 == expected-total-cid`,
   chunk-count/size bounds, valid 64-hex chunk CIDs, and exact total-bytes sum."
  [bs expected-total-cid]
  (when (and bs (fressian/bytes? bs))
    (when-let [parsed (cc/try-parse-chunk-manifest-bytes bs)]
      (let [m (:manifest parsed)
            total-sha (schema/normalize-hex (or (get m "total_sha256") (:total-sha256 m)))
            total-bytes (long (or (get m "total_bytes") (:total-bytes m) 0))
            raw-chunks (vec (or (get m "chunks") (:chunks m) []))
            norm-chunks (mapv (fn [c]
                                {:index (long (or (get c "index") (:index c) -1))
                                 :size (long (or (get c "size") (:size c) 0))
                                 :cid (schema/normalize-hex (or (get c "cid") (:cid c)))})
                              raw-chunks)
            chunk-sum (reduce + 0 (map :size norm-chunks))
            chunks-ok? (and (pos? (count norm-chunks))
                            (<= (count norm-chunks) max-manifest-update-chunks)
                            (every? (fn [[idx c]]
                                      (and (= idx (:index c))
                                           (cc/cid64? (:cid c))
                                           (pos? (:size c))
                                           (<= (:size c) cc/max-chunk-bytes)))
                                    (map-indexed vector norm-chunks)))]
        (cond
          (not= total-sha (schema/normalize-hex expected-total-cid))
          {:manifest? true :ok? false :error :manifest-total-sha256-mismatch
           :expected-cid expected-total-cid :manifest-total-sha256 total-sha}

          (or (not (pos? total-bytes)) (> total-bytes max-mesh-bundle-bytes))
          {:manifest? true :ok? false :error :manifest-total-bytes-out-of-bounds
           :total-bytes total-bytes :max-bytes max-mesh-bundle-bytes}

          (not chunks-ok?)
          {:manifest? true :ok? false :error :manifest-chunks-invalid
           :chunks-count (count norm-chunks)}

          (not= chunk-sum total-bytes)
          {:manifest? true :ok? false :error :manifest-size-sum-mismatch
           :total-bytes total-bytes :chunks-sum chunk-sum}

          :else
          {:manifest? true
           :ok? true
           :manifest-cid (crypto/sha256-hex bs)
           :expected-total-cid (schema/normalize-hex expected-total-cid)
           :total-bytes total-bytes
           :chunks norm-chunks})))))

(defn- active-http-fetch-cid
  "Returns the CID currently being fetched over HTTP for `state` (current chunk CID in
   `:fetching-manifest-chunks`, manifest CID when `:fetching-manifest-blob?` is set,
   otherwise `:target-cid`)."
  [state]
  (let [pending (:pending-update state)]
    (cond
      (= :fetching-manifest-chunks (:phase state))
      (let [asm (:manifest-assembly state)
            idx (long (:next-index asm 0))]
        (:cid (nth (:chunks asm) idx nil)))

      (true? (:fetching-manifest-blob? pending))
      (:manifest-cid pending)

      :else
      (:target-cid pending))))

(defn- begin-manifest-chunk-fetch
  "Transitions `state` into `:fetching-manifest-chunks` for a validated BIP-017a chunk
   manifest and emits a counted `:light-update-chunk-manifest-detected` diagnostic plus
   the initial `:fetch-bundle-blob` effect for chunk 0."
  [state cur-gen pending validated-manifest]
  (let [chunks (:chunks validated-manifest)
        chunk0 (first chunks)
        chunk0-cid (:cid chunk0)
        urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) chunk0-cid)
        fb0 (assoc (reset-http-fallback state urls) :attempt 1)
        asm {:manifest-cid (:manifest-cid validated-manifest)
             :expected-total-cid (:expected-total-cid validated-manifest)
             :total-bytes (:total-bytes validated-manifest)
             :chunks chunks
             :next-index 0
             :received-chunks []
             :received-bytes 0}
        diag {:fx/type :fx/diagnose
              :reason :light-update-chunk-manifest-detected
              :manifest-cid (:manifest-cid validated-manifest)
              :expected-cid (:expected-total-cid validated-manifest)
              :chunks-count (count chunks)
              :total-bytes (:total-bytes validated-manifest)
              :generation cur-gen}
        st1 (-> state
                (assoc :phase :fetching-manifest-chunks
                       :http-fallback fb0
                       :pending-update (dissoc pending :fetching-manifest-blob?)
                       :manifest-assembly asm
                       :last-error nil)
                (record-light-diag :light-update-chunk-manifest-detected))
        fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                   :cid chunk0-cid
                   :url (first urls)
                   :attempt 1
                   :range nil
                   :target-version (:target-version pending)
                   :proxy-url (:proxy-url state)
                   :generation cur-gen}]
    [st1 [diag fetch-eff]]))

(defn- reject-invalid-update-manifest
  [state ep cur-gen detail]
  (let [diag (merge {:fx/type :fx/diagnose
                     :reason :light-update-manifest-invalid
                     :generation cur-gen}
                    detail)
        st1 (-> state
                (assoc :phase :watching
                       :pending-update nil
                       :manifest-assembly nil
                       :http-fallback (reset-http-fallback state [])
                       :last-error :light-update-manifest-invalid)
                (update :generation inc)
                (record-light-diag :light-update-manifest-invalid))
        [st2 obs-eff] (light-update-obs-record st1 ep :refused (assoc detail :reason :light-update-manifest-invalid))]
    [st2 [diag obs-eff]]))

(defn- failover-or-exhaust-http
  "Fails over to the next relay origin in `urls` (preserving `range-offset`/`received-chunks`
   unless `reset-range?` is true), triggers optional `:manifest-cid` fallback once when an
   unchunked bundle target exhausts relays, or cleanly returns to `:watching` with
   `:light-update-blob-fetch-failed` when all relays are exhausted."
  [state ep cur-gen cause extra-diags {:keys [reset-range?]}]
  (let [pending (:pending-update state)
        target-cid (:target-cid pending)
        active-cid (or (active-http-fetch-cid state) target-cid)
        target-ver (:target-version pending)
        fb (:http-fallback state)
        urls (vec (or (seq (:urls fb))
                      (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
        relay-idx (long (:relay-index fb 0))
        cur-url (nth urls relay-idx (first urls))
        next-idx (inc relay-idx)]
    (if (< next-idx (count urls))
      (let [next-url (nth urls next-idx)
            range-mode? (= :fetching-https-range (:phase state))
            fb' (cond-> (assoc fb
                               :relay-index next-idx
                               :attempt 1
                               :urls urls)
                  reset-range? (assoc :range-offset 0
                                      :total-bytes nil
                                      :received-chunks []
                                      :etag nil))
            diag-fo {:fx/type :fx/diagnose
                     :reason :light-update-relay-failover
                     :from-url cur-url
                     :to-url next-url
                     :cause cause
                     :generation cur-gen}
            st1 (-> state
                    (assoc :http-fallback fb'
                           :last-error cause)
                    (record-light-diag :light-update-relay-failover))
            fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                       :cid active-cid
                       :url next-url
                       :attempt 1
                       :range (when range-mode? (next-range-window fb'))
                       :target-version target-ver
                       :proxy-url (:proxy-url state)
                       :generation cur-gen}]
        [st1 (conj (vec extra-diags) diag-fo fetch-eff)])
      (let [man-cid (:manifest-cid pending)]
        (cond
          ;; If manifest-first was attempted and 404'd across all relays, fall back cleanly to raw target-cid once!
          (and (contains? #{:fetching-https :fetching-https-range} (:phase state))
               (true? (:fetching-manifest-blob? pending))
               (true? (:manifest-preferred? pending))
               (not (:raw-fallback-attempted? pending))
               (cc/cid64? target-cid))
          (let [next-gen (inc cur-gen)
                raw-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) target-cid)
                fb-raw (assoc (reset-http-fallback state raw-urls) :attempt 1)
                diag-raw {:fx/type :fx/diagnose
                          :reason :light-update-manifest-raw-fallback
                          :manifest-cid man-cid
                          :target-cid target-cid
                          :cause cause
                          :generation next-gen}
                st1 (-> state
                        (assoc :phase :fetching-https
                               :generation next-gen
                               :http-fallback fb-raw
                               :pending-update (assoc pending
                                                      :fetching-manifest-blob? false
                                                      :manifest-fallback-attempted? true
                                                      :raw-fallback-attempted? true)
                               :manifest-assembly nil
                               :last-error cause)
                        (record-light-diag :light-update-manifest-raw-fallback))
                fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                           :cid target-cid
                           :url (first raw-urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}]
            [st1 (conj (vec extra-diags) diag-raw fetch-eff)])

          (and (contains? #{:fetching-https :fetching-https-range} (:phase state))
               (not (:fetching-manifest-blob? pending))
               (not (:manifest-fallback-attempted? pending))
               (cc/cid64? man-cid))
          (let [next-gen (inc cur-gen)
                man-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) man-cid)
                fb-man (assoc (reset-http-fallback state man-urls) :attempt 1)
                diag-man {:fx/type :fx/diagnose
                          :reason :light-update-manifest-fallback
                          :manifest-cid man-cid
                          :target-cid target-cid
                          :cause cause
                          :generation next-gen}
                st1 (-> state
                        (assoc :phase :fetching-https
                               :generation next-gen
                               :http-fallback fb-man
                               :pending-update (assoc pending
                                                      :manifest-fallback-attempted? true
                                                      :fetching-manifest-blob? true)
                               :manifest-assembly nil
                               :last-error cause)
                        (record-light-diag :light-update-manifest-fallback))
                fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                           :cid man-cid
                           :url (first man-urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}]
            [st1 (conj (vec extra-diags) diag-man fetch-eff)])

          :else
          (let [diag-fail {:fx/type :fx/diagnose
                           :reason :light-update-blob-fetch-failed
                           :cause :all-relays-exhausted
                           :detail cause
                           :generation (inc cur-gen)}
                st1 (-> state
                        (assoc :phase :watching
                               :pending-update nil
                               :manifest-assembly nil
                               :http-fallback (reset-http-fallback state [])
                               :last-error cause)
                        (update :generation inc)
                        (record-light-diag :light-update-blob-fetch-failed))
                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :blob-fetch-failed :cause cause})]
            [st2 (conj (vec extra-diags) diag-fail obs-eff)]))))))

(defn- light-update-diag
  [state reason extra]
  [(record-light-diag state reason) [(merge {:fx/type :fx/diagnose :reason reason} extra)]])

(defn- light-update-fail
  ([state ep reason diag-extra obs-extra]
   (light-update-fail state ep reason diag-extra obs-extra nil))
  ([state ep reason diag-extra obs-extra last-err]
   (let [diag (merge {:fx/type :fx/diagnose :reason reason} diag-extra)
         st1 (cond-> (record-light-diag state reason)
               (some? last-err) (assoc :last-error last-err))
         [st2 obs-eff] (light-update-obs-record st1 ep :refused obs-extra)]
     [st2 [diag obs-eff]])))

(defn reduce-light-update-tick
  "Pure P-UPD-1 / BIP-021 §2.6.2 / BIP-022 Stage D.1 pointer auto-update state machine (`Rule 2`, `Rule 4`, `Rule 5`):
   `(reduce-light-update-tick state event) -> [new-state effects]`.
   - Enforces generation tagging (ignores stale callbacks with counted `:diagnose`).
   - Enforces strict phase guards on every phase-specific event (Rule 4 & Rule 5).
   - Enforces `--pin-version` opt-out (`pinned` node stays put) and failed-CID quarantine.
   - Verifies pointer authority signature (fail-closed on empty `:trusted-deploy-authorities`), version monotonicity, and CID == SHA-256.
   - Supports unified waterfall: `:watching -> :fetching-mesh -> :fetching-https -> :fetching-https-range -> :health-checking -> :watching`,
     with bounded exponential-backoff retry, multi-relay failover (`ns1..ns3`), HTTP `206 Range` chunked resume, and cross-relay ETag normalization.
   - Auto-rolls back to LKG bundle on health-check failure and quarantines the failed CID."
  [state event]
  (let [cur-gen (long (:generation state 1))
        ev-gen (:generation event)
        ep (schema/safe-long (:epoch event) 0)]
    (if (and (valid-long? ev-gen) (< (long ev-gen) cur-gen))
      (light-update-diag state :stale-generation-callback {:event-generation (long ev-gen) :current-generation cur-gen})
      (case (:type event)
        :apply-crl
        (let [crl-opts (when (and (valid-long? (:epoch event)) (pos? ep)) {:current-epoch ep})
              res (apply-deploy-authority-crl state (:crl event) crl-opts)
              next-ptr-eff (when (and (true? (:from-poll? event)) (= :watching (:phase state)))
                             {:fx/type :fx/send :op :fetch-pointer
                              :proxy-url (:proxy-url state)
                              :generation cur-gen})]
          (if (:ok? res)
            (let [[st1 obs-eff] (light-update-obs-record
                                 (:state res) ep :crl-applied
                                 {:crl-seq (:crl-seq (:state res))
                                  :min-config-seq-floor (:min-config-seq-floor (:state res))
                                  :revoked-count (count (:revoked-deploy-authorities (:state res)))})
                  persist-eff {:fx/type :fx/persist :op :persist-updater-policy
                               :policy (extract-persisted-updater-policy st1)}]
              [st1 (into (vec (:effects res))
                         (cond-> [persist-eff obs-eff]
                           next-ptr-eff (conj next-ptr-eff)))])
            (let [[st2 effs2] (light-update-fail state ep :light-update-crl-rejected {:cause (:error res)} {:cause (:error res)} (:error res))]
              [st2 (into (vec (:effects res)) (cond-> effs2 next-ptr-eff (conj next-ptr-eff)))])))

        :crl-fetch-failed
        (let [cause (or (:reason event) :fetch-crl-failed)
              [st2 effs2] (light-update-fail state ep :light-update-crl-fetch-failed {:cause cause :url (:url event)} {:cause cause :url (:url event)} cause)
              next-ptr-eff (when (and (true? (:from-poll? event)) (= :watching (:phase st2)))
                             {:fx/type :fx/send :op :fetch-pointer :proxy-url (:proxy-url st2) :generation cur-gen})]
          [st2 (cond-> effs2 next-ptr-eff (conj next-ptr-eff))])

        :poll-tick
        (if (not= :watching (:phase state))
          (light-update-diag state :update-poll-suppressed {:phase (:phase state) :generation cur-gen})
          (let [crl-url (:crl-url state)]
            (if (schema/non-blank-str? crl-url)
              [state [{:fx/type :fx/send :op :fetch-crl :crl-url crl-url :proxy-url (:proxy-url state) :generation cur-gen :from-poll? true}]]
              [state [{:fx/type :fx/send :op :fetch-pointer :proxy-url (:proxy-url state) :generation cur-gen}]])))

        :pointer-seen
        (if (not= :watching (:phase state))
          (light-update-diag state :update-poll-suppressed {:phase (:phase state) :generation cur-gen})
          (let [ptr (:pointer event)
                target-ver (str (or (:target-version ptr) (:version ptr) ""))
                target-cid (resolve-bundle-target-cid ptr (:artifact-role state))]
            (cond
              (some? (:pinned-version state))
              (let [[st1 obs-eff] (light-update-obs-record
                                   state ep :pinned
                                   {:pinned-version (:pinned-version state)
                                    :skipped-version target-ver
                                    :skipped-cid target-cid})]
                [st1 [obs-eff]])

              (and target-cid (contains? (or (:quarantined-cids state) #{}) target-cid))
              (light-update-fail state ep :light-update-quarantined-cid
                                 {:cid target-cid :target-version target-ver}
                                 {:reason :quarantined-cid :cid target-cid})

              :else
              (let [verify-opts (cond-> {:check-seq? false}
                                  (and (valid-long? (:epoch event)) (pos? ep)) (assoc :current-epoch ep))
                    v (verify-config-pointer state ptr verify-opts)]
                (if-not (:ok? v)
                  (light-update-fail state ep :light-update-pointer-rejected {:cause (:error v)} {:cause (:error v)} (:error v))
                  (let [ptr-seq-raw (:seq ptr)
                        has-seq? (integer? ptr-seq-raw)
                        last-seq (long (or (:last-applied-seq state) (:active-config-seq state) 0))
                        cur-cid (schema/normalize-hex (:current-cid state))
                        valid-cid? (cc/cid64? target-cid)
                        force-http? (or (true? (:force-http? state)) (true? (:force-http? event)))
                        mesh-connected? (and (not force-http?) (true? (:mesh-connected? event)))
                        size-bytes (long (or (:artifact-size-bytes ptr) (:size-bytes event) 0))
                        next-phase (if mesh-connected? :fetching-mesh :fetching-https)
                        trigger-fetch (fn [effective-seq]
                                        (let [next-gen (inc cur-gen)
                                              ptr-url (or (:pointer-url event) (:pointer-url state))
                                              manifest-cid (resolve-bundle-manifest-cid ptr (:artifact-role state))
                                              prefer-man? (and (not mesh-connected?)
                                                               (true? (:prefer-manifest-first? state))
                                                               (cc/cid64? manifest-cid)
                                                               (not= manifest-cid target-cid))
                                              init-cid (if prefer-man? manifest-cid target-cid)
                                              urls (build-blob-fetch-urls ptr-url (:relay-origins state) init-cid)
                                              fb0 (cond-> (reset-http-fallback state urls)
                                                    (not mesh-connected?) (assoc :attempt 1))
                                              st1 (cond-> (assoc state
                                                                 :phase next-phase
                                                                 :generation next-gen
                                                                 :http-fallback fb0
                                                                 :manifest-assembly nil
                                                                 :pending-update (cond-> {:pointer ptr
                                                                                          :target-version target-ver
                                                                                          :target-cid target-cid
                                                                                          :size-bytes size-bytes}
                                                                                   (some? effective-seq) (assoc :pointer-seq effective-seq)
                                                                                   (some? manifest-cid) (assoc :manifest-cid manifest-cid)
                                                                                   prefer-man? (assoc :fetching-manifest-blob? true
                                                                                                      :manifest-preferred? true)))
                                                    prefer-man? (record-light-diag :light-update-manifest-preferred))
                                              [st2 obs-eff] (light-update-obs-record
                                                             st1 ep :seen
                                                             (cond-> {:target-version target-ver
                                                                      :target-cid target-cid
                                                                      :fetch-mode (if mesh-connected? :mesh :https)
                                                                      :proxy-url (:proxy-url state)}
                                                               (some? effective-seq) (assoc :pointer-seq effective-seq)))
                                              pref-diag (when prefer-man?
                                                          {:fx/type :fx/diagnose
                                                           :reason :light-update-manifest-preferred
                                                           :manifest-cid manifest-cid
                                                           :target-cid target-cid
                                                           :generation next-gen})
                                              fetch-eff (if mesh-connected?
                                                          (cond-> {:fx/type :fx/send :op :fetch-bundle-mesh-chunks
                                                                   :cid target-cid
                                                                   :target-version target-ver
                                                                   :chunk-size-bytes default-mesh-chunk-size-bytes
                                                                   :probe-timeout-ms default-mesh-probe-timeout-ms
                                                                   :chunk-timeout-ms default-mesh-chunk-timeout-ms
                                                                   :total-timeout-ms (compute-mesh-fetch-ceiling-ms size-bytes)
                                                                   :generation next-gen}
                                                            (some? effective-seq) (assoc :pointer-seq effective-seq))
                                                          (cond-> {:fx/type :fx/send :op :fetch-bundle-blob
                                                                   :cid init-cid
                                                                   :url (first urls)
                                                                   :attempt 1
                                                                   :range nil
                                                                   :target-version target-ver
                                                                   :proxy-url (:proxy-url state)
                                                                   :generation next-gen}
                                                            (some? effective-seq) (assoc :pointer-seq effective-seq)))]
                                          [st2 (cond-> [fetch-eff obs-eff]
                                                 pref-diag (conj pref-diag))]))]
                    (if has-seq?
                      ;; Ratified RELEASE.md §5 monotonic :pointer/seq gate
                      (let [ptr-seq (long ptr-seq-raw)]
                        (cond
                          (< ptr-seq last-seq)
                          (light-update-fail state ep :light-update-non-monotonic-seq
                                             {:current-seq last-seq :pointer-seq ptr-seq :target-version target-ver}
                                             {:reason :non-monotonic-seq :current-seq last-seq :pointer-seq ptr-seq :target-version target-ver})

                          (= ptr-seq last-seq)
                          (if (or (nil? target-cid) (= target-cid cur-cid))
                            [state []]
                            (light-update-fail state ep :light-update-non-monotonic-seq
                                               {:current-seq last-seq :pointer-seq ptr-seq :target-cid target-cid :current-cid cur-cid}
                                               {:reason :non-monotonic-seq :current-seq last-seq :pointer-seq ptr-seq}))

                          (not valid-cid?)
                          (light-update-fail state ep :light-update-pointer-rejected {:cause :invalid-target-cid} {:cause :invalid-target-cid} :invalid-target-cid)

                          (and cur-cid (= target-cid cur-cid))
                          [(assoc state :last-applied-seq ptr-seq :active-config-seq ptr-seq) []]

                          :else
                          (trigger-fetch ptr-seq)))
                      ;; Backward-compatible fallback when a legacy pointer has no :seq
                      (let [cmp (if (str/blank? target-ver)
                                  (if (and valid-cid? (not= target-cid cur-cid)) 1 0)
                                  (let [v-cmp (compare-semver target-ver (:current-version state))]
                                    (if (and (zero? v-cmp) valid-cid? cur-cid (not= target-cid cur-cid)) 1 v-cmp)))]
                        (cond
                          (<= cmp 0)
                          (light-update-fail state ep :light-update-non-monotonic-version
                                             {:current-version (:current-version state) :target-version target-ver}
                                             {:reason :non-monotonic-version :target-version target-ver})

                          (not valid-cid?)
                          (light-update-fail state ep :light-update-pointer-rejected {:cause :invalid-target-cid} {:cause :invalid-target-cid} :invalid-target-cid)

                          :else
                          (trigger-fetch nil))))))))))

        :mesh-fetch-failed
        (if (not= :fetching-mesh (:phase state))
          (wrong-phase-result state :mesh-fetch-failed cur-gen)
          (let [pending (:pending-update state)
                target-cid (:target-cid pending)
                man-cid (:manifest-cid pending)
                prefer-man? (and (true? (:prefer-manifest-first? state))
                                 (cc/cid64? man-cid)
                                 (not= man-cid target-cid))
                init-cid (if prefer-man? man-cid target-cid)
                target-ver (:target-version pending)
                cause (or (:reason event) :mesh-fetch-failed)
                next-gen (inc cur-gen)
                urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) init-cid)
                fb0 (assoc (reset-http-fallback state urls) :attempt 1)
                diag {:fx/type :fx/diagnose
                      :reason :auto-update-mesh-fallback
                      :cause cause
                      :cid init-cid
                      :generation next-gen}
                pref-diag (when prefer-man?
                            {:fx/type :fx/diagnose
                             :reason :light-update-manifest-preferred
                             :manifest-cid man-cid
                             :target-cid target-cid
                             :generation next-gen})
                st1 (cond-> (-> state
                                (assoc :phase :fetching-https
                                       :generation next-gen
                                       :http-fallback fb0
                                       :last-error cause)
                                (record-light-diag :auto-update-mesh-fallback))
                      prefer-man? (-> (assoc :pending-update (assoc pending
                                                                    :fetching-manifest-blob? true
                                                                    :manifest-preferred? true))
                                      (record-light-diag :light-update-manifest-preferred)))
                [st2 obs-eff] (light-update-obs-record st1 ep :mesh-fallback {:cause cause :cid init-cid})]
            [st2 (cond-> [diag
                          {:fx/type :fx/send :op :fetch-bundle-blob
                           :cid init-cid
                           :url (first urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}
                          obs-eff]
                   pref-diag (conj pref-diag))]))

        :blob-fetch-failed
        (if-not (contains? #{:fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :blob-fetch-failed cur-gen)
          (let [pending (:pending-update state)
                active-cid (or (active-http-fetch-cid state) (:target-cid pending))
                cause (or (:reason event) (:error event) :blob-fetch-failed)
                status (:status event)
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))
                attempt (long (:attempt fb 0))
                max-retries (long (:max-retries-per-relay fb 3))
                base-ms (long (:backoff-base-ms fb 1000))
                max-ms (long (:backoff-max-ms fb 8000))
                aborted-mid-body? (true? (:aborted-mid-body? event))
                received-bytes (schema/long0 (:received-bytes event))
                total-bytes (when (and (integer? (:total-bytes event))
                                       (pos? (long (:total-bytes event)))
                                       (<= (long (:total-bytes event)) max-mesh-bundle-bytes))
                              (long (:total-bytes event)))
                retryable? (if (boolean? (:retryable? event))
                             (:retryable? event)
                             (not (contains? #{400 401 403 404 405 410 416} status)))]
            (cond
              ;; Immediate switch to :fetching-https-range on mid-body abort during :fetching-https (unchunked bundle only)
              (and (= :fetching-https (:phase state))
                   (not (:fetching-manifest-blob? pending))
                   retryable?
                   aborted-mid-body?)
              (let [partial-bs (:partial-bytes event)
                    valid-partial? (and partial-bs
                                        (fressian/bytes? partial-bs)
                                        (pos? received-bytes)
                                        total-bytes
                                        (< received-bytes total-bytes)
                                        (= received-bytes #?(:clj (long (alength ^bytes partial-bs))
                                                             :cljs (long (.-byteLength partial-bs)))))
                    next-attempt (inc attempt)
                    delay-ms (compute-http-backoff-ms next-attempt base-ms max-ms)
                    fb' (assoc fb
                               :urls urls
                               :attempt next-attempt
                               :range-mode? true
                               :range-offset (if valid-partial? received-bytes 0)
                               :total-bytes total-bytes
                               :received-chunks (if valid-partial? [partial-bs] [])
                               :etag (when valid-partial? (normalize-etag-cid (:etag event))))
                    diag-range {:fx/type :fx/diagnose
                                :reason :light-update-http-range-fallback
                                :relay cur-url
                                :received-bytes received-bytes
                                :total-bytes total-bytes
                                :cause cause
                                :generation cur-gen}
                    diag-retry {:fx/type :fx/diagnose
                                :reason :light-update-http-retry
                                :attempt next-attempt
                                :relay cur-url
                                :delay-ms delay-ms
                                :cause cause
                                :generation cur-gen}
                    st1 (-> state
                            (assoc :phase :fetching-https-range
                                   :http-fallback fb'
                                   :last-error cause)
                            (record-light-diag :light-update-http-range-fallback)
                            (record-light-diag :light-update-http-retry))]
                [st1 [diag-range
                      diag-retry
                      {:fx/type :fx/timer :op :schedule-http-retry
                       :delay-ms delay-ms
                       :generation cur-gen}]])

              ;; Bounded exponential-backoff retry on current relay
              (and retryable? (< attempt max-retries))
              (let [next-attempt (inc attempt)
                    delay-ms (compute-http-backoff-ms next-attempt base-ms max-ms)
                    fb' (assoc fb :urls urls :attempt next-attempt)
                    diag-retry {:fx/type :fx/diagnose
                                :reason :light-update-http-retry
                                :attempt next-attempt
                                :relay cur-url
                                :delay-ms delay-ms
                                :cause cause
                                :generation cur-gen}
                    st1 (-> state
                            (assoc :http-fallback fb'
                                   :last-error cause)
                            (record-light-diag :light-update-http-retry))]
                [st1 [diag-retry
                      {:fx/type :fx/timer :op :schedule-http-retry
                       :delay-ms delay-ms
                       :generation cur-gen}]])

              ;; Failover to next relay origin (or exhaust cleanly to :watching)
              :else
              (failover-or-exhaust-http state ep cur-gen cause [] {:reset-range? (= 416 status)}))))

        :http-retry-timer-fired
        (if-not (contains? #{:fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :http-retry-timer-fired cur-gen)
          (let [pending (:pending-update state)
                active-cid (or (active-http-fetch-cid state) (:target-cid pending))
                target-ver (:target-version pending)
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))
                range-mode? (= :fetching-https-range (:phase state))]
            [state [{:fx/type :fx/send :op :fetch-bundle-blob
                     :cid active-cid
                     :url cur-url
                     :attempt (max 1 (long (:attempt fb 1)))
                     :range (when range-mode? (next-range-window fb))
                     :target-version target-ver
                     :proxy-url (:proxy-url state)
                     :generation cur-gen}]]))

        :http-range-chunk-fetched
        (if (not= :fetching-https-range (:phase state))
          (wrong-phase-result state :http-range-chunk-fetched cur-gen)
          (let [pending (:pending-update state)
                target-cid (:target-cid pending)
                target-ver (:target-version pending)
                status (schema/long0 (:status event))
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) target-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))]
            (cond
              ;; Origin ignored Range header and sent full 200 OK body
              (= 200 status)
              (let [bs (:bytes event)
                    actual-cid (when (and bs (fressian/bytes? bs)) (crypto/sha256-hex bs))]
                (if (and target-cid actual-cid (= target-cid actual-cid))
                  (stage-verified-blob state ep cur-gen pending actual-cid bs)
                  (let [diag {:fx/type :fx/diagnose
                              :reason :light-update-hash-mismatch
                              :expected-cid target-cid
                              :actual-cid actual-cid
                              :generation cur-gen}
                        st1 (record-light-diag state :light-update-hash-mismatch)]
                    (failover-or-exhaust-http st1 ep cur-gen :light-update-hash-mismatch [diag] {:reset-range? true}))))

              ;; 206 Partial Content chunk
              (= 206 status)
              (let [start (long (or (:start event) -1))
                    end (long (or (:end event) -1))
                    total (long (or (:total-bytes event) -1))
                    chunk-bs (:bytes event)
                    chunk-len (if (and chunk-bs (fressian/bytes? chunk-bs))
                                #?(:clj (long (alength ^bytes chunk-bs))
                                   :cljs (long (.-byteLength chunk-bs)))
                                -1)
                    expected-off (long (:range-offset fb 0))
                    prev-total (:total-bytes fb)
                    norm-etag (normalize-etag-cid (:etag event))
                    prev-etag (normalize-etag-cid (:etag fb))
                    etag-conflict? (or (and prev-etag norm-etag (not= prev-etag norm-etag))
                                       (and norm-etag (cc/cid64? norm-etag) (not= norm-etag target-cid)))
                    bounds-invalid? (or (not= start expected-off)
                                        (< end start)
                                        (<= chunk-len 0)
                                        (not= chunk-len (inc (- end start)))
                                        (<= total 0)
                                        (> total max-mesh-bundle-bytes)
                                        (> (inc end) total)
                                        (and (some? prev-total) (not= total (long prev-total))))]
                (if (or bounds-invalid? etag-conflict?)
                  (let [cause (if etag-conflict? :etag-mismatch :invalid-range-bounds)
                        diag {:fx/type :fx/diagnose
                              :reason :light-update-http-truncated
                              :cause cause
                              :relay cur-url
                              :generation cur-gen}
                        st1 (record-light-diag state :light-update-http-truncated)]
                    (failover-or-exhaust-http st1 ep cur-gen cause [diag] {:reset-range? true}))
                  (let [next-chunks (conj (vec (:received-chunks fb)) chunk-bs)
                        next-off (inc end)
                        fb' (assoc fb
                                   :urls urls
                                   :attempt 0
                                   :range-offset next-off
                                   :total-bytes total
                                   :received-chunks next-chunks
                                   :etag (or norm-etag prev-etag))]
                    (if (= next-off total)
                      (let [full-bytes (concat-byte-chunks next-chunks total)
                            actual-cid (crypto/sha256-hex full-bytes)]
                        (if (= actual-cid target-cid)
                          (stage-verified-blob (assoc state :http-fallback fb') ep cur-gen pending actual-cid full-bytes)
                          (let [diag {:fx/type :fx/diagnose
                                      :reason :light-update-hash-mismatch
                                      :expected-cid target-cid
                                      :actual-cid actual-cid
                                      :generation cur-gen}
                                st1 (-> state
                                        (assoc :http-fallback fb' :last-error :light-update-hash-mismatch)
                                        (record-light-diag :light-update-hash-mismatch))]
                            (failover-or-exhaust-http st1 ep cur-gen :light-update-hash-mismatch [diag] {:reset-range? true}))))
                      [(assoc state :http-fallback fb')
                       [{:fx/type :fx/send :op :fetch-bundle-blob
                         :cid target-cid
                         :url cur-url
                         :attempt 1
                         :range (next-range-window fb')
                         :target-version target-ver
                         :proxy-url (:proxy-url state)
                         :generation cur-gen}]]))))

              :else
              (let [diag {:fx/type :fx/diagnose
                          :reason :light-update-http-truncated
                          :status status
                          :relay cur-url
                          :generation cur-gen}
                    st1 (record-light-diag state :light-update-http-truncated)]
                (failover-or-exhaust-http st1 ep cur-gen :unexpected-range-status [diag] {:reset-range? false})))))

        :blob-fetched
        (if-not (contains? #{:fetching-mesh :fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :blob-fetched cur-gen)
          (let [pending (:pending-update state)
                expected-cid (or (:target-cid pending) (schema/normalize-hex (:cid event)))
                bs (:bytes event)
                actual-cid (when (and bs (fressian/bytes? bs)) (crypto/sha256-hex bs))]
            (cond
              ;; Phase 1: Reassembling individual verified chunks of a BIP-017a chunk manifest
              (= :fetching-manifest-chunks (:phase state))
              (let [asm (:manifest-assembly state)
                    idx (long (:next-index asm 0))
                    chunks (:chunks asm)
                    cur-chunk (nth chunks idx nil)
                    exp-chunk-cid (:cid cur-chunk)
                    exp-chunk-size (schema/long0 (:size cur-chunk))
                    actual-size (long (if (and bs (fressian/bytes? bs)) (fressian/count-bytes bs) -1))]
                (if (and cur-chunk
                         actual-cid
                         (= actual-cid exp-chunk-cid)
                         (= actual-size exp-chunk-size))
                  (let [next-received (conj (vec (:received-chunks asm)) bs)
                        next-bytes (+ (long (:received-bytes asm 0)) actual-size)
                        next-idx (inc idx)
                        total-bytes (long (:total-bytes asm 0))]
                    (if (< next-idx (count chunks))
                      (let [next-chunk (nth chunks next-idx)
                            next-cid (:cid next-chunk)
                            fb (:http-fallback state)
                            next-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) next-cid)
                            cur-relay-idx (long (min (max 0 (long (:relay-index fb 0)))
                                                     (max 0 (dec (count next-urls)))))
                            rotated-urls (if (pos? cur-relay-idx)
                                           (vec (concat (subvec next-urls cur-relay-idx)
                                                        (subvec next-urls 0 cur-relay-idx)))
                                           next-urls)
                            fb' (assoc fb
                                       :urls rotated-urls
                                       :relay-index 0
                                       :attempt 1)
                            asm' (assoc asm
                                        :next-index next-idx
                                        :received-chunks next-received
                                        :received-bytes next-bytes)
                            st1 (assoc state
                                       :manifest-assembly asm'
                                       :http-fallback fb'
                                       :last-error nil)]
                        [st1 [{:fx/type :fx/send :op :fetch-bundle-blob
                               :cid next-cid
                               :url (first rotated-urls)
                               :attempt 1
                               :range nil
                               :target-version (:target-version pending)
                               :proxy-url (:proxy-url state)
                               :generation cur-gen}]])
                      ;; All chunks received: reassemble and verify SHA-256 against signed :target-cid
                      (let [size-ok? (= next-bytes total-bytes)
                            full-bytes (when size-ok? (concat-byte-chunks next-received total-bytes))
                            final-cid (when full-bytes (crypto/sha256-hex full-bytes))
                            exp-final (:expected-total-cid asm)]
                        (if (and size-ok? final-cid (= final-cid exp-final))
                          (stage-verified-blob (assoc state :manifest-assembly nil) ep cur-gen pending final-cid full-bytes)
                          (let [diag {:fx/type :fx/diagnose
                                      :reason :light-update-hash-mismatch
                                      :expected-cid exp-final
                                      :actual-cid final-cid
                                      :expected-bytes total-bytes
                                      :actual-bytes next-bytes
                                      :generation cur-gen}
                                st1 (-> state
                                        (assoc :phase :watching
                                               :pending-update nil
                                               :manifest-assembly nil
                                               :http-fallback (reset-http-fallback state [])
                                               :last-error :light-update-hash-mismatch)
                                        (update :generation inc)
                                        (record-light-diag :light-update-hash-mismatch))
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :light-update-hash-mismatch
                                                                                        :expected-cid exp-final
                                                                                        :actual-cid final-cid})]
                            [st2 [diag obs-eff]])))))
                  (let [diag {:fx/type :fx/diagnose
                              :reason :light-update-manifest-chunk-mismatch
                              :chunk-index idx
                              :expected-cid exp-chunk-cid
                              :actual-cid actual-cid
                              :expected-size exp-chunk-size
                              :actual-size actual-size
                              :generation cur-gen}
                        st1 (-> state
                                (assoc :last-error :light-update-manifest-chunk-mismatch)
                                (record-light-diag :light-update-manifest-chunk-mismatch))]
                    (failover-or-exhaust-http st1 ep cur-gen :manifest-chunk-mismatch [diag] {:reset-range? false}))))

              ;; Phase 2: Explicitly fetched manifest blob via :manifest-cid 404 fallback
              (true? (:fetching-manifest-blob? pending))
              (let [exp-man-cid (:manifest-cid pending)
                    man-res (when (and actual-cid (= actual-cid exp-man-cid))
                              (parse-and-validate-update-chunk-manifest bs expected-cid))]
                (if (and (:manifest? man-res) (:ok? man-res))
                  (begin-manifest-chunk-fetch state cur-gen pending man-res)
                  (reject-invalid-update-manifest
                   state ep cur-gen
                   {:cause (cond
                             (not= actual-cid exp-man-cid) :manifest-cid-mismatch
                             (nil? man-res) :not-a-chunk-manifest
                             :else (:error man-res))
                    :expected-manifest-cid exp-man-cid
                    :actual-cid actual-cid
                    :expected-target-cid expected-cid})))

              ;; Phase 3: Normal direct bundle match (fast path)
              (and expected-cid actual-cid (= expected-cid actual-cid))
              (stage-verified-blob state ep cur-gen pending actual-cid bs)

              ;; Phase 4: Direct response is a BIP-017a chunk manifest JSON blob
              :else
              (if-let [man-res (parse-and-validate-update-chunk-manifest bs expected-cid)]
                (if (:ok? man-res)
                  (begin-manifest-chunk-fetch state cur-gen pending man-res)
                  (reject-invalid-update-manifest state ep cur-gen (dissoc man-res :manifest? :ok?)))
                (light-update-fail
                 (-> state
                     (assoc :phase :watching :pending-update nil :manifest-assembly nil :http-fallback (reset-http-fallback state []))
                     (update :generation inc))
                 ep :light-update-hash-mismatch
                 {:expected-cid expected-cid :actual-cid actual-cid}
                 {:reason :light-update-hash-mismatch :expected-cid expected-cid :actual-cid actual-cid}
                 :light-update-hash-mismatch)))))

        :health-check-result
        (if (not= :health-checking (:phase state))
          (wrong-phase-result state :health-check-result cur-gen)
          (let [pending (:pending-update state)
                healthy? (and (true? (:healthy? event))
                              (not (false? (:connected? event)))
                              (not (false? (:syncing? event)))
                              (not (false? (:finalized-epoch-advancing? event)))
                              (not (false? (:balance-sane? event))))]
            (if healthy?
              (let [new-ver (or (:target-version pending) (:current-version state))
                    new-cid (or (:target-cid pending) (:current-cid state))
                    new-seq (long (or (:pointer-seq pending)
                                      (get-in pending [:pointer :seq])
                                      (:last-applied-seq state)
                                      (:active-config-seq state)
                                      0))
                    st1 (assoc state
                               :phase :watching
                               :current-version new-ver
                               :current-cid new-cid
                               :lkg-version new-ver
                               :lkg-cid new-cid
                               :active-config-seq new-seq
                               :last-applied-seq new-seq
                               :pending-update nil
                               :http-fallback (reset-http-fallback state [])
                               :last-error nil)
                    [st2 obs-eff] (light-update-obs-record st1 ep :verified {:version new-ver :cid new-cid})]
                [st2 [obs-eff]])
              (let [lkg-ver (:lkg-version state)
                    lkg-cid (:lkg-cid state)
                    failed-cid (or (:verified-cid pending) (:target-cid pending))
                    p-floor-gen (:persisted-floor-generation state)
                    lkg-rel-gen (:lkg-release-generation state)
                    lkg-rec? (true? (:lkg-recovery? event))
                    rollback-floor-blocked? (and (integer? p-floor-gen)
                                                 (integer? lkg-rel-gen)
                                                 (> (long p-floor-gen) (long lkg-rel-gen))
                                                 (not lkg-rec?))]
                (if rollback-floor-blocked?
                  (let [diag {:fx/type :fx/diagnose
                              :reason :mode-b-lkg-rollback-blocked
                              :code :mode-b-lkg-rollback-blocked
                              :lkg-version lkg-ver
                              :lkg-cid lkg-cid
                              :persisted-generation (long p-floor-gen)
                              :lkg-generation (long lkg-rel-gen)
                              :quarantined-cid failed-cid}
                        st1 (-> state
                                (assoc :phase :halted
                                       :last-rollback-cid failed-cid
                                       :pending-update nil
                                       :http-fallback (reset-http-fallback state [])
                                       :last-error :mode-b-floor-release-generation-mismatch)
                                (cond-> failed-cid (update :quarantined-cids (fnil conj #{}) failed-cid))
                                (update :generation inc)
                                (record-light-diag :mode-b-lkg-rollback-blocked))
                        [st2 obs-eff] (light-update-obs-record st1 ep :rollback-blocked
                                                               {:persisted-generation (long p-floor-gen)
                                                                :lkg-generation (long lkg-rel-gen)
                                                                :quarantined-cid failed-cid})]
                    [st2 [diag obs-eff]])
                  (let [diag {:fx/type :fx/diagnose
                              :reason :light-update-health-check-failed-rollback
                              :lkg-version lkg-ver
                              :lkg-cid lkg-cid
                              :quarantined-cid failed-cid}
                        st1 (-> state
                                (assoc :phase :watching
                                       :current-version lkg-ver
                                       :current-cid lkg-cid
                                       :last-rollback-cid failed-cid
                                       :pending-update nil
                                       :http-fallback (reset-http-fallback state [])
                                       :last-error :light-update-health-check-failed-rollback)
                                (update :rollback-count (fnil inc 0))
                                (cond-> failed-cid (update :quarantined-cids (fnil conj #{}) failed-cid))
                                (update :generation inc)
                                (record-light-diag :light-update-health-check-failed-rollback))
                        [st2 obs-eff] (light-update-obs-record st1 ep :rolled-back {:lkg-version lkg-ver
                                                                                    :lkg-cid lkg-cid
                                                                                    :quarantined-cid failed-cid})]
                    [st2 [{:fx/type :fx/host :op :restore-lkg-light-bundle
                           :lkg-version lkg-ver
                           :lkg-cid lkg-cid
                           :quarantined-cid failed-cid}
                          diag
                          obs-eff]]))))))

        [state []]))))

;; =============================================================================
;; 12. Shared 3-Shell Auto-Updater Config, Response Classifiers & Dispatcher
;; =============================================================================

(defn parse-persisted-updater-policy-str
  "Parses a persisted `updater-policy.edn` UTF-8 string across Node.js and JVM shells.
   Returns nil when `raw-str` is nil, a validated policy map on success, or
   `{:corrupt-fields [:unparseable|:read-error]}` on failure."
  [raw-str]
  (when (some? raw-str)
    (try
      (let [raw (fressian/read-edn-bounded raw-str)]
        (or (parse-persisted-updater-policy raw)
            {:corrupt-fields [:unparseable]}))
      (catch #?(:clj Exception :cljs :default) _
        {:corrupt-fields [:read-error]}))))

(defn build-updater-init-config
  "Normalizes Node light-node, Node full-node, and JVM updater options into the map
   consumed by `init-light-updater-state`."
  [{:keys [node-id artifact-role force-http? poll-interval-ms crl-url revoked-deploy-authorities] :as opts}]
  (let [base (merge (select-keys opts [:current-version :current-cid :pointer-url :trusted-deploy-authorities :pinned-version])
                    {:node-id (if (keyword? node-id) (name node-id) (str (or node-id "node")))
                     :artifact-role (or artifact-role :light-node)
                     :force-http? (boolean force-http?)
                     :poll-interval-ms (max 5000 (long (or poll-interval-ms 60000)))})
        pass (into {} (remove (comp nil? val))
                   (select-keys opts [:proxy-url :relay-origins :last-applied-seq :deploy-channel
                                      :deploy-grace-until-epoch :max-config-seq-floor-jump
                                      :min-config-seq-floor :persisted-policy]))
        bools (into {} (keep (fn [k] (when (some? (get opts k)) [k (boolean (get opts k))])))
                    [:prefer-manifest-first? :require-pqc-identity? :enforce-deploy-quorum?])]
    (cond-> (merge base pass bools)
      (schema/non-blank-str? crl-url) (assoc :crl-url crl-url)
      (seq revoked-deploy-authorities) (assoc :revoked-deploy-authorities (set revoked-deploy-authorities)))))

(defn build-updater-init-config-from-opts
  "Extracts updater config keys directly from a node config/CLI `opts` map merged with `overrides`."
  [opts overrides]
  (build-updater-init-config
   (merge
    {:pointer-url (:auto-update-pointer opts)
     :force-http? (:auto-update-force-http? opts)
     :pinned-version (:pin-version opts)
     :poll-interval-ms (:auto-update-interval-ms opts)
     :crl-url (:deploy-crl-url opts)}
    (into {}
          (remove (comp nil? val))
          (select-keys opts [:last-applied-seq :require-pqc-identity? :enforce-deploy-quorum?
                             :deploy-channel :deploy-grace-until-epoch :max-config-seq-floor-jump
                             :revoked-deploy-authorities :min-config-seq-floor :relay-origins
                             :force-http? :pinned-version :poll-interval-ms :crl-url :pointer-url
                             :prefer-manifest-first? :proxy-url]))
    overrides)))

(defn classify-updater-pointer-response
  "Pure classifier for `:fetch-pointer` HTTP responses shared across Node light/full and JVM shells."
  [{:keys [res pointer-url trusted-deploy-authorities mesh-connected? epoch generation]}]
  (if (and (:ok? res) (fressian/bytes? (:bytes res)))
    (let [ptr (try (fressian/read-edn-bounded (fressian/bytes->utf8 (:bytes res)))
                   (catch #?(:clj Exception :cljs :default) _ nil))]
      (if (map? ptr)
        {:ok? true
         :pointer ptr
         :verified-config-pointer? (boolean (:ok? (verify-config-pointer
                                                   {:trusted-deploy-authorities trusted-deploy-authorities}
                                                   ptr {:check-seq? false})))
         :event (cond-> {:type :pointer-seen
                         :pointer ptr
                         :pointer-url pointer-url
                         :mesh-connected? (boolean mesh-connected?)
                         :generation generation}
                  (and (integer? epoch) (pos? epoch)) (assoc :epoch epoch))}
        {:ok? false
         :reason :malformed-pointer-edn
         :error-str "malformed-pointer-edn"
         :url pointer-url}))
    {:ok? false
     :reason :fetch-pointer-failed
     :error-str (or (:error res) (str "fetch-pointer-http-" (or (:status res) "err")))
     :status (:status res)
     :error (:error res)
     :url pointer-url}))

(defn classify-updater-crl-response
  "Pure classifier for `:fetch-crl` HTTP responses shared across Node light/full and JVM shells."
  [{:keys [res crl-url from-poll? epoch generation]}]
  (let [fp? (boolean from-poll?)
        with-ep (fn [ev] (cond-> ev (some? epoch) (assoc :epoch epoch)))]
    (if (and (:ok? res) (fressian/bytes? (:bytes res)))
      (let [crl (try (fressian/read-edn-bounded (fressian/bytes->utf8 (:bytes res)))
                     (catch #?(:clj Exception :cljs :default) _ nil))]
        (if (map? crl)
          {:ok? true
           :crl crl
           :event (with-ep {:type :apply-crl
                            :crl crl
                            :from-poll? fp?
                            :generation generation})}
          {:ok? false
           :reason :malformed-crl-edn
           :url crl-url
           :event (with-ep {:type :crl-fetch-failed
                            :reason :malformed-crl-edn
                            :url crl-url
                            :from-poll? fp?
                            :generation generation})}))
      {:ok? false
       :reason :fetch-crl-failed
       :url crl-url
       :status (:status res)
       :error (:error res)
       :event (with-ep {:type :crl-fetch-failed
                        :reason (or (:error res) :fetch-crl-failed)
                        :url crl-url
                        :from-poll? fp?
                        :generation generation})})))

(defn classify-updater-blob-response
  "Pure classifier for `:fetch-bundle-blob` HTTP responses (206 Content-Range, 200 fallback,
   direct blob, or error/mid-body abort) shared across Node light/full and JVM shells."
  [{:keys [res cid range-vec generation url]}]
  (cond
    (and range-vec (:ok? res) (= 206 (:status res)))
    (if-let [cr (parse-content-range (:content-range res))]
      {:ok? true
       :stage-bytes? false
       :event {:type :http-range-chunk-fetched
               :status 206
               :start (:start cr)
               :end (:end cr)
               :total-bytes (:total-bytes cr)
               :bytes (:bytes res)
               :etag (:etag res)
               :generation generation}}
      {:ok? false
       :stage-bytes? false
       :diagnose? false
       :event {:type :blob-fetch-failed
               :cid cid
               :status 206
               :reason :malformed-content-range
               :generation generation}})

    (and range-vec (:ok? res) (= 200 (:status res)))
    {:ok? true
     :stage-bytes? true
     :bytes (:bytes res)
     :event {:type :http-range-chunk-fetched
             :status 200
             :bytes (:bytes res)
             :generation generation}}

    (:ok? res)
    {:ok? true
     :stage-bytes? true
     :bytes (:bytes res)
     :event {:type :blob-fetched
             :cid cid
             :bytes (:bytes res)
             :generation generation}}

    :else
    {:ok? false
     :stage-bytes? false
     :diagnose? true
     :diagnose-detail {:reason :fetch-bundle-blob-failed
                       :cid cid
                       :url url
                       :status (:status res)
                       :error (:error res)}
     :event (cond-> {:type :blob-fetch-failed
                     :cid cid
                     :status (:status res)
                     :reason (or (:error res) :http-fetch-failed)
                     :aborted-mid-body? (true? (:aborted-mid-body? res))
                     :received-bytes (schema/long0 (:received-bytes res))
                     :generation generation}
              (:total-bytes res) (assoc :total-bytes (:total-bytes res))
              (:partial-bytes res) (assoc :partial-bytes (:partial-bytes res))
              (:etag res) (assoc :etag (:etag res)))}))
