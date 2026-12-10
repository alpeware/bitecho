(ns bitecho.core.bip043
  "BIP-043 Pure Verification & Planning Kernel (Sans-IO, CLJ + CLJS):
   - Deterministic GLEP 74 working-tree manifest serialization, parsing, and
     cross-format tree equivalence (`build-glep74-manifest`, `verify-glep74-manifest`).
   - Normative `repo-manifest` EDN validation (`validate-repo-manifest`) across
     `:git-bundle-v2` and `:bitecho-git-v1` (Compulsory Control).
   - Canonical sorted Ed25519 manifest signing & distinct-owner quorum verification
     (`sign-repo-manifest`, `verify-repo-manifest-quorum`).
   - Full-chain `:base-bundle-cid` topological planner (`resolve-repo-fetch-plan`)
     enforcing cycle rejection, intermediate CID verification, and fail-closed
     `:unsupported-storage-format-backend` dispatch for `:bitecho-git-v1`.
   - `Option A` monorepo layout and monotonic `.lkg` rollback planning."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [clojure.set :as set]
            [clojure.string :as str]))

(def ^:const max-bundle-chain-depth
  "Safety cap on `:base-bundle-cid` ancestor chain depth."
  1024)

(def ^:private ed25519-spki-prefix-hex
  "ASN.1 SPKI DER prefix hex for 32-byte Ed25519 public keys."
  "302a300506032b6570032100")

(def supported-storage-formats
  "Recognized `:storage-format` backend keywords in `repo-manifest` EDN."
  #{:git-bundle-v2 :bitecho-git-v1})

(def option-a-monorepo-projects
  "Canonical `Option A` monorepo subdirectories under `alpeware/bitecho`."
  #{"projects/bitecho" "projects/mealy" "projects/hive"})

(def option-a-library-repos
  "Canonical independent library repositories under `Option A`."
  #{"clj-fressian" "clj-datachannel" "clj-datalog" "clj-einsum"})

(def ^:private required-manifest-keys
  "Common mandatory keys on every `repo-manifest` EDN document."
  #{:manifest/version :storage-format :repo :ref :commit-sha :manifest-cid :sigs})

(def ^:private optional-and-required-cid-keys
  "All CID fields verified for lowercase 64-char SHA-256 hex syntax when present."
  [:manifest-cid :bundle-cid :base-bundle-cid :base-manifest-cid
   :tarball-cid :root-tree-cid :deps-manifest-cid])

(defn valid-cid-hex?
  "Returns true iff `s` is a lowercase 64-character SHA-256 hex string."
  [s]
  (and (string? s) (boolean (re-matches #"[0-9a-f]{64}" s))))

(defn valid-commit-sha?
  "Returns true iff `s` is a lowercase 40-char (SHA-1) or 64-char (SHA-256) Git object hex ID."
  [s]
  (and (string? s) (boolean (re-matches #"[0-9a-f]{40}([0-9a-f]{24})?" s))))

(defn normalize-owner-pubkey
  "Normalizes an Ed25519 public key hex string (either 64-char raw or 88-char SPKI-DER)
   into canonical lowercase 64-char raw Ed25519 hex, or returns `nil` if invalid."
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (let [h (str/lower-case (str/trim s))]
      (cond
        (re-matches #"[0-9a-f]{64}" h) h
        (and (re-matches #"[0-9a-f]{88}" h)
             (str/starts-with? h ed25519-spki-prefix-hex))
        (subs h 24)
        :else nil))))

(defn- diagnose-error
  ([reason]
   (diagnose-error reason {}))
  ([reason extra]
   (merge {:ok? false
           :error reason
           :diagnose (merge {:effect :diagnose :reason reason} extra)}
          extra)))

(defn- parse-decimal-long
  [s]
  #?(:clj (Long/parseLong ^String s)
     :cljs (let [n (js/parseInt s 10)]
             (when-not (js/isNaN n) n))))

;; -----------------------------------------------------------------------------
;; GLEP 74 Working-Tree Manifest & Cross-Format Equivalence (§7.3)
;; -----------------------------------------------------------------------------

(defn build-glep74-manifest
  "Serializes a map of `{relative-path -> byte-array}` into a deterministic
   lexicographically sorted `GLEP 74` manifest (`DATA <path> <size> SHA256 <hex>`)."
  [files-map]
  (if-not (map? files-map)
    (diagnose-error :invalid-files-map)
    (let [sorted-items (sort-by (fn [[p _]] (str p)) files-map)]
      (if-let [bad-path (some (fn [[p _]]
                                (let [ps (str p)]
                                  (when (or (str/blank? ps)
                                            (re-find #"[\s\r\n]" ps))
                                    ps)))
                              sorted-items)]
        (diagnose-error :invalid-manifest-path {:path bad-path})
        (let [entries (mapv (fn [[p content]]
                              (let [bs (if (string? content)
                                         (fressian/utf8->bytes content)
                                         content)
                                    sz (fressian/count-bytes bs)
                                    sha (data/compute-cid bs)]
                                {:path (str p) :size-bytes sz :sha256 sha}))
                            sorted-items)
              lines (map (fn [{:keys [path size-bytes sha256]}]
                           (str "DATA " path " " size-bytes " SHA256 " sha256))
                         entries)
              text (if (seq lines)
                     (str (str/join "\n" lines) "\n")
                     "")
              bs (fressian/utf8->bytes text)
              mcid (data/compute-cid bs)]
          {:ok? true
           :entries entries
           :text text
           :bytes bs
           :manifest-cid mcid})))))

(defn parse-glep74-manifest
  "Parses a `GLEP 74` manifest text into structured `{:path :size-bytes :sha256}` entries."
  [text]
  (if-not (string? text)
    (diagnose-error :invalid-glep74-manifest {:detail :not-string})
    (let [raw-lines (if (str/blank? text) [] (str/split-lines text))]
      (loop [remaining raw-lines
             acc []]
        (if (empty? remaining)
          (let [bs (fressian/utf8->bytes text)]
            {:ok? true
             :entries acc
             :manifest-cid (data/compute-cid bs)})
          (let [line (first remaining)
                m (re-matches #"^DATA (\S+) (\d+) SHA256 ([0-9a-f]{64})$" line)]
            (if-not m
              (diagnose-error :invalid-glep74-manifest {:line line})
              (let [[_ path sz-str sha] m
                    sz (parse-decimal-long sz-str)]
                (if (or (not (number? sz)) (neg? sz))
                  (diagnose-error :invalid-glep74-manifest {:line line})
                  (recur (rest remaining)
                         (conj acc {:path path :size-bytes sz :sha256 sha})))))))))))

(defn verify-glep74-manifest
  "Verifies that a parsed `GLEP 74` manifest (or raw text) matches `files-map` byte-for-byte."
  [parsed-or-text files-map]
  (let [parsed (if (string? parsed-or-text)
                 (parse-glep74-manifest parsed-or-text)
                 parsed-or-text)]
    (if-not (and (map? parsed) (true? (:ok? parsed)))
      (if (and (map? parsed) (:error parsed))
        parsed
        (diagnose-error :invalid-glep74-manifest))
      (let [expected (build-glep74-manifest files-map)]
        (if-not (:ok? expected)
          expected
          (if (= (:entries parsed) (:entries expected))
            {:ok? true :manifest-cid (:manifest-cid expected)}
            (diagnose-error :manifest-tree-mismatch
                            {:expected-cid (:manifest-cid expected)
                             :parsed-cid (:manifest-cid parsed)})))))))

(defn tree-equivalent?
  "Verifies cross-format working-tree equivalence (`§7.3`) via `GLEP 74` manifest parity."
  [files-a files-b]
  (let [ma (build-glep74-manifest files-a)
        mb (build-glep74-manifest files-b)]
    (cond
      (not (:ok? ma)) ma
      (not (:ok? mb)) mb
      (= (:manifest-cid ma) (:manifest-cid mb))
      {:ok? true :manifest-cid (:manifest-cid ma)}
      :else
      (diagnose-error :tree-mismatch
                      {:cid-a (:manifest-cid ma)
                       :cid-b (:manifest-cid mb)}))))

;; -----------------------------------------------------------------------------
;; Canonical Manifest Signing, Schema Validation & Quorum Verification
;; -----------------------------------------------------------------------------

(defn- canonicalize-value
  [v]
  (cond
    (map? v)
    (into (sorted-map-by (fn [a b] (compare (pr-str a) (pr-str b))))
          (map (fn [[k val]] [k (canonicalize-value val)]) v))

    (vector? v)
    (mapv canonicalize-value v)

    (set? v)
    (into (sorted-set-by (fn [a b] (compare (pr-str a) (pr-str b))))
          (map canonicalize-value v))

    (sequential? v)
    (mapv canonicalize-value v)

    :else v))

(defn canonical-repo-manifest-signing-str
  "Produces the deterministic canonical string for signing a `repo-manifest` EDN map
   with `:sigs` stripped."
  [manifest]
  (pr-str (canonicalize-value (dissoc manifest :sigs))))

(defn sign-repo-manifest
  "Appends an Ed25519 signature over `(canonical-repo-manifest-signing-str manifest)`
   to `:sigs`, preserving all manifest keys."
  [manifest privkey-bytes pubkey-hex]
  (let [signing-bytes (fressian/utf8->bytes (canonical-repo-manifest-signing-str manifest))
        sig-hex (str/lower-case (basalt/bytes->hex (crypto/sign privkey-bytes signing-bytes)))
        entry {:owner-pubkey (str/lower-case (str/trim (str pubkey-hex)))
               :sig sig-hex}
        existing (vec (or (:sigs manifest) []))]
    (assoc manifest :sigs (conj existing entry))))

(defn sign-repo-manifest-hybrid
  "BIP-047 Phase 2B: Appends an algorithm-tagged hybrid Ed25519 + ML-DSA-65 signature
   over `(canonical-repo-manifest-signing-str manifest)` using an `IHybridKeyProvider`,
   including an Ed25519 key-binding signature (`:mldsa65-pk-sig`) preventing inline key substitution."
  [manifest hybrid-provider]
  (let [signing-bytes (fressian/utf8->bytes (canonical-repo-manifest-signing-str manifest))
        hyb-sig (kp/sign-hybrid hybrid-provider signing-bytes)
        hyb-pk (kp/hybrid-public-key hybrid-provider)
        _ (when-not (:ok? hyb-sig)
            (throw (ex-info "Hybrid repo-manifest signing failed" hyb-sig)))
        owner-hex (str/lower-case (str/trim (str (kp/public-key hybrid-provider))))
        dsa-pk-hex (str/lower-case (basalt/bytes->hex (:mldsa65-pk hyb-pk)))
        bind-bytes (pqc/mldsa65-pk-binding-bytes (kp/normalize-pubkey-hex owner-hex) dsa-pk-hex)
        bind-sig-hex (str/lower-case (basalt/bytes->hex (kp/sign hybrid-provider bind-bytes)))
        entry {:owner-pubkey owner-hex
               :sig-alg :hybrid-ed25519-mldsa65
               :sig (str/lower-case (basalt/bytes->hex (:ed25519-sig hyb-sig)))
               :mldsa65-sig (str/lower-case (basalt/bytes->hex (:mldsa65-sig hyb-sig)))
               :mldsa65-pk dsa-pk-hex
               :mldsa65-pk-sig bind-sig-hex}
        existing (vec (or (:sigs manifest) []))]
    (assoc manifest :sigs (conj existing entry))))

(defn- valid-sig-entry?
  [entry]
  (and (map? entry)
       (some? (normalize-owner-pubkey (:owner-pubkey entry)))
       (string? (:sig entry))
       (boolean (re-matches #"[0-9a-f]{128}" (:sig entry)))
       (let [alg (:sig-alg entry)]
         (cond
           (or (nil? alg) (= :ed25519 alg)) true
           (= :hybrid-ed25519-mldsa65 alg)
           (and (string? (:mldsa65-sig entry))
                (= (* 2 pqc/mldsa65-sig-bytes) (count (:mldsa65-sig entry)))
                (boolean (re-matches #"[0-9a-f]+" (:mldsa65-sig entry)))
                (string? (:mldsa65-pk entry))
                (= (* 2 pqc/mldsa65-pk-bytes) (count (:mldsa65-pk entry)))
                (boolean (re-matches #"[0-9a-f]+" (:mldsa65-pk entry)))
                (string? (:mldsa65-pk-sig entry))
                (boolean (re-matches #"[0-9a-f]{128}" (:mldsa65-pk-sig entry))))
           :else false))))

(defn validate-repo-manifest
  "Validates a `repo-manifest` EDN document fail-closed while preserving reserved/unknown keys."
  [manifest]
  (cond
    (not (map? manifest))
    (diagnose-error :invalid-manifest-type)

    (not (contains? manifest :storage-format))
    (diagnose-error :missing-required-field {:field :storage-format})

    (not (contains? supported-storage-formats (:storage-format manifest)))
    (diagnose-error :unsupported-storage-format {:storage-format (:storage-format manifest)})

    (not (every? #(some? (get manifest %)) required-manifest-keys))
    (let [missing (vec (sort-by name (remove #(some? (get manifest %)) required-manifest-keys)))]
      (diagnose-error :missing-required-field {:missing missing}))

    (and (= :git-bundle-v2 (:storage-format manifest))
         (nil? (:bundle-cid manifest)))
    (diagnose-error :missing-bundle-cid)

    (and (= :bitecho-git-v1 (:storage-format manifest))
         (nil? (:root-tree-cid manifest)))
    (diagnose-error :missing-root-tree-cid)

    (not (pos-int? (:manifest/version manifest)))
    (diagnose-error :invalid-manifest-version {:version (:manifest/version manifest)})

    (or (not (string? (:repo manifest))) (str/blank? (:repo manifest))
        (not (string? (:ref manifest))) (str/blank? (:ref manifest)))
    (diagnose-error :invalid-repo-or-ref)

    (not (valid-commit-sha? (:commit-sha manifest)))
    (diagnose-error :invalid-commit-sha {:commit-sha (:commit-sha manifest)})

    (let [req-cid-keys (case (:storage-format manifest)
                         :git-bundle-v2 #{:manifest-cid :bundle-cid}
                         :bitecho-git-v1 #{:manifest-cid :root-tree-cid}
                         #{:manifest-cid})]
      (not-every? (fn [k]
                    (let [v (get manifest k)]
                      (if (contains? req-cid-keys k)
                        (valid-cid-hex? v)
                        (or (not (contains? manifest k))
                            (nil? v)
                            (valid-cid-hex? v)))))
                  optional-and-required-cid-keys))
    (let [req-cid-keys (case (:storage-format manifest)
                         :git-bundle-v2 #{:manifest-cid :bundle-cid}
                         :bitecho-git-v1 #{:manifest-cid :root-tree-cid}
                         #{:manifest-cid})
          bad-k (some (fn [k]
                        (let [v (get manifest k)]
                          (when (and (or (contains? req-cid-keys k)
                                         (and (contains? manifest k) (some? v)))
                                     (not (valid-cid-hex? v)))
                            k)))
                      optional-and-required-cid-keys)]
      (diagnose-error :invalid-cid {:field bad-k :cid (get manifest bad-k)}))

    (or (not (sequential? (:sigs manifest)))
        (empty? (:sigs manifest))
        (not-every? valid-sig-entry? (:sigs manifest)))
    (diagnose-error :invalid-signatures)

    :else
    {:ok? true
     :manifest manifest
     :effects []}))

(defn verify-repo-manifest-quorum
  "Verifies that `manifest` passes schema validation and carries at least `threshold`
   valid signatures from distinct keys in `trusted-owners`.
   Optional `opts` may provide `:trusted-mldsa65-pubkeys` (`{ed25519-hex -> mldsa65-pk-hex}`):
   whenever a signer has a pinned ML-DSA-65 pubkey, `:hybrid-ed25519-mldsa65` is REQUIRED
   (rejecting v1 downgrade) and `:mldsa65-pk` must match the pinned key exactly."
  ([manifest trusted-owners threshold]
   (verify-repo-manifest-quorum manifest trusted-owners threshold nil))
  ([manifest trusted-owners threshold opts]
   (let [v-res (validate-repo-manifest manifest)]
     (if-not (:ok? v-res)
       v-res
       (let [req-thresh (long (or threshold 1))
             trusted-set (into #{} (keep normalize-owner-pubkey) trusted-owners)
             pinned-dsa-map (into {}
                                  (keep (fn [[k v]]
                                          (when-let [nk (kp/normalize-pubkey-hex k)]
                                            (when (and (string? v) (not (str/blank? v)))
                                              [nk (str/lower-case (str/trim v))]))))
                                  (:trusted-mldsa65-pubkeys opts))]
         (if (or (<= req-thresh 0) (empty? trusted-set))
           (diagnose-error :invalid-quorum-config {:threshold req-thresh
                                                   :trusted-count (count trusted-set)})
           (let [signing-bytes (fressian/utf8->bytes (canonical-repo-manifest-signing-str manifest))
                 verified-signers
                 (reduce (fn [acc {:keys [owner-pubkey sig sig-alg mldsa65-sig mldsa65-pk mldsa65-pk-sig]}]
                           (let [norm-pk (normalize-owner-pubkey owner-pubkey)
                                 norm-ed64 (kp/normalize-pubkey-hex owner-pubkey)
                                 pinned-dsa (get pinned-dsa-map norm-ed64)
                                 verified?
                                 (when (and norm-pk
                                            (contains? trusted-set norm-pk)
                                            (not (contains? acc norm-pk)))
                                   (cond
                                     (or (nil? sig-alg) (= :ed25519 sig-alg))
                                     (and (nil? pinned-dsa)
                                          (boolean (crypto/verify owner-pubkey signing-bytes sig)))

                                     (= :hybrid-ed25519-mldsa65 sig-alg)
                                     (let [norm-dsa (when (string? mldsa65-pk) (str/lower-case (str/trim mldsa65-pk)))
                                           pin-ok? (or (nil? pinned-dsa) (= pinned-dsa norm-dsa))
                                           bind-ok? (and (string? mldsa65-pk-sig)
                                                         (boolean (crypto/verify owner-pubkey
                                                                                 (pqc/mldsa65-pk-binding-bytes norm-ed64 norm-dsa)
                                                                                 mldsa65-pk-sig)))
                                           ed-ok? (and pin-ok? bind-ok?
                                                       (boolean (crypto/verify owner-pubkey signing-bytes sig)))
                                           dsa-pk-b (when ed-ok?
                                                      (try (fressian/hex->bytes norm-dsa)
                                                           (catch #?(:clj Throwable :cljs :default) _ nil)))
                                           dsa-sig-b (when ed-ok?
                                                       (try (fressian/hex->bytes mldsa65-sig)
                                                            (catch #?(:clj Throwable :cljs :default) _ nil)))
                                           dsa-res (when (and ed-ok? dsa-pk-b dsa-sig-b)
                                                     (pqc/mldsa65-verify (pqc/default-mldsa65-provider)
                                                                         dsa-pk-b
                                                                         signing-bytes
                                                                         dsa-sig-b))]
                                       (boolean (and ed-ok? (:ok? dsa-res))))

                                     :else false))]
                             (if verified?
                               (conj acc norm-pk)
                               acc)))
                         #{}
                         (:sigs manifest))]
             (if (>= (count verified-signers) req-thresh)
               {:ok? true
                :verified-signers verified-signers
                :threshold req-thresh
                :manifest manifest
                :effects []}
               (diagnose-error :quorum-not-met
                               {:valid-count (count verified-signers)
                                :threshold req-thresh})))))))))

;; -----------------------------------------------------------------------------
;; Full-Chain Topological Fetch Planner & Format Dispatch (§3.2, §3.3)
;; -----------------------------------------------------------------------------

(defn resolve-repo-fetch-plan
  "Verifies quorum on `tip-manifest`, dispatches on `:storage-format` (returning
   `:unsupported-storage-format-backend` for `:bitecho-git-v1` after quorum), and walks
   the full `:base-bundle-cid` chain topologically from root to tip with strict CID
   and cycle checks."
  [tip-manifest {:keys [trusted-owners quorum-threshold manifest-by-bundle-cid blob-bytes-by-cid trusted-mldsa65-pubkeys]}]
  (let [thresh (long (or quorum-threshold 2))
        q-opts (when (seq trusted-mldsa65-pubkeys)
                 {:trusted-mldsa65-pubkeys trusted-mldsa65-pubkeys})
        tip-q (verify-repo-manifest-quorum tip-manifest trusted-owners thresh q-opts)]
    (if-not (:ok? tip-q)
      tip-q
      (if (= :bitecho-git-v1 (:storage-format tip-manifest))
        (diagnose-error :unsupported-storage-format-backend
                        {:storage-format :bitecho-git-v1
                         :verified-quorum? true
                         :manifest tip-manifest})
        (loop [cur-m tip-manifest
               visited #{(:bundle-cid tip-manifest)}
               acc-rev []
               depth 0]
          (if (>= depth max-bundle-chain-depth)
            (diagnose-error :bundle-chain-depth-exceeded {:depth depth})
            (let [b-cid (:bundle-cid cur-m)
                  b-bytes (get blob-bytes-by-cid b-cid)]
              (if-not b-bytes
                (diagnose-error :missing-bundle-blob {:cid b-cid})
                (let [actual-cid (data/compute-cid b-bytes)]
                  (if (not= actual-cid b-cid)
                    (diagnose-error :cid-mismatch {:cid b-cid :actual-cid actual-cid})
                    (let [step {:bundle-cid b-cid :manifest cur-m :bytes b-bytes}
                          next-acc (conj acc-rev step)
                          base-b-cid (:base-bundle-cid cur-m)]
                      (if-not base-b-cid
                        {:ok? true
                         :apply-order :root-to-tip
                         :bundle-chain (vec (reverse next-acc))
                         :manifest-cid (:manifest-cid tip-manifest)
                         :manifest tip-manifest
                         :verified-quorum? true
                         :effects []}
                        (if (contains? visited base-b-cid)
                          (diagnose-error :bundle-chain-cycle {:bundle-cid base-b-cid})
                          (if-let [parent-m (get manifest-by-bundle-cid base-b-cid)]
                            (let [pq (verify-repo-manifest-quorum parent-m trusted-owners thresh q-opts)]
                              (if-not (:ok? pq)
                                pq
                                (recur parent-m
                                       (conj visited base-b-cid)
                                       next-acc
                                       (inc depth))))
                            (diagnose-error :missing-base-bundle {:bundle-cid base-b-cid})))))))))))))))

;; -----------------------------------------------------------------------------
;; Option A Monorepo Layout & Monotonic .lkg Rollback Planner (§3.1)
;; -----------------------------------------------------------------------------

(defn validate-option-a-layout
  "Validates that the `Option A` repository layout includes all required monorepo
   projects and independent library repositories."
  [{:keys [monorepo-projects library-repos]}]
  (let [proj-set (set monorepo-projects)
        lib-set (set library-repos)
        missing-proj (set/difference option-a-monorepo-projects proj-set)
        missing-libs (set/difference option-a-library-repos lib-set)]
    (if (and (empty? missing-proj) (empty? missing-libs))
      {:ok? true
       :monorepo-projects proj-set
       :library-repos lib-set}
      (diagnose-error :invalid-option-a-layout
                      {:missing-projects (vec (sort missing-proj))
                       :missing-libraries (vec (sort missing-libs))}))))

(defn plan-option-a-rollback
  "Plans a strictly monotonic `:seq`-incremented `.lkg` pointer advance under
   `repo/<repo-name>/verified` (`§3.1`)."
  [repo-name current-seq lkg-manifest-cid]
  (cond
    (or (not (string? repo-name)) (str/blank? repo-name)
        (re-find #"[\s/\\]" repo-name))
    (diagnose-error :invalid-repo-name {:repo repo-name})

    (not (nat-int? current-seq))
    (diagnose-error :invalid-pointer-seq {:seq current-seq})

    (not (valid-cid-hex? lkg-manifest-cid))
    (diagnose-error :invalid-cid {:cid lkg-manifest-cid})

    :else
    {:ok? true
     :next-seq (inc (long current-seq))
     :pointer-path (str "repo/" repo-name "/verified")
     :target-cid lkg-manifest-cid
     :effects []}))
