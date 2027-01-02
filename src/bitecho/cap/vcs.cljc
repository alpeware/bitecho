(ns bitecho.cap.vcs
  "Layer-4 Pure Base Capability: Content-Addressed VCS (`:vcs/tree`, unified-diff & `:edn-tree-v1`
   patch application, checkout planner/materializer, deterministic `git fast-import` exporter,
   and `ctl vcs` parser) (`BIP-052`, `BIP-082-W4a`).
   - 0 atoms/volatiles, 0 wall-clock/RNG, 0 I/O, 0 host interop."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

(def tree-schema
  "Canonical schema identifier for `:vcs/tree` manifests."
  "bitecho.vcs.tree/v1")

(def valid-modes
  "Canonical Git-style string file modes (never JVM-only octal literals)."
  #{"100644" "100755"})

(def default-max-patch-bytes
  "Default maximum unified diff byte length (2 MiB)."
  (* 2 1024 1024))

(def default-max-file-bytes
  "Default maximum single file byte length (4 MiB)."
  (* 4 1024 1024))

(def default-max-tree-entries
  "Default maximum entry count in a `:vcs/tree` (Prism L3)."
  4096)

(def default-max-tree-bytes
  "Default maximum aggregate modified bytes per patch (64 MiB, Axiom M2)."
  (* 64 1024 1024))

(def ^:private allowed-tree-keys #{:schema :entries :tree-cid})
(def ^:private allowed-entry-keys #{:cid :mode})

;; =============================================================================
;; Byte, UTF-8 & Hashing Utilities
;; =============================================================================

(defn utf8-byte-length
  "Returns the UTF-8 byte length of string `s`."
  ^long [s]
  (fressian/count-bytes (fressian/utf8->bytes s)))

(defn blob-cid
  "Computes lowercase 64-hex SHA-256 CID of raw bytes or UTF-8 string."
  [x]
  (let [ba (if (string? x) (fressian/utf8->bytes x) x)]
    (str/lower-case (crypto/sha256-hex ba))))

(defn valid-utf8-text-bytes?
  "Returns true iff `ba` is valid UTF-8 without NUL (`0x00`) bytes."
  [ba]
  (when (fressian/bytes? ba)
    (let [n (fressian/count-bytes ba)]
      (loop [i 0]
        (if (>= i n)
          true
          (let [b0 (fressian/byte-at ba i)]
            (cond
              (zero? b0) false
              (< b0 0x80) (recur (inc i))

              (and (>= b0 0xC2) (<= b0 0xDF))
              (if (< (inc i) n)
                (let [b1 (fressian/byte-at ba (inc i))]
                  (if (= 0x80 (bit-and b1 0xC0))
                    (recur (+ i 2))
                    false))
                false)

              (and (>= b0 0xE0) (<= b0 0xEF))
              (if (< (+ i 2) n)
                (let [b1 (fressian/byte-at ba (+ i 1))
                      b2 (fressian/byte-at ba (+ i 2))]
                  (if (and (= 0x80 (bit-and b1 0xC0))
                           (= 0x80 (bit-and b2 0xC0))
                           (not (and (= b0 0xE0) (< b1 0xA0)))
                           (not (and (= b0 0xED) (>= b1 0xA0))))
                    (recur (+ i 3))
                    false))
                false)

              (and (>= b0 0xF0) (<= b0 0xF4))
              (if (< (+ i 3) n)
                (let [b1 (fressian/byte-at ba (+ i 1))
                      b2 (fressian/byte-at ba (+ i 2))
                      b3 (fressian/byte-at ba (+ i 3))]
                  (if (and (= 0x80 (bit-and b1 0xC0))
                           (= 0x80 (bit-and b2 0xC0))
                           (= 0x80 (bit-and b3 0xC0))
                           (not (and (= b0 0xF0) (< b1 0x90)))
                           (not (and (= b0 0xF4) (>= b1 0x90))))
                    (recur (+ i 4))
                    false))
                false)

              :else false)))))))

;; =============================================================================
;; Strict Path Hygiene & Closed `:vcs/tree` Validation
;; =============================================================================

(defn valid-vcs-path?
  "Validates a relative POSIX path for `:vcs/tree`:
   - non-empty string, <= 4096 UTF-8 bytes
   - no leading or trailing `/`
   - no `\\`, NUL, CR, LF, or empty `//` segments
   - no `.` or `..` segments."
  [p]
  (boolean
   (and (string? p)
        (pos? (count p))
        (<= (utf8-byte-length p) 4096)
        (not (str/starts-with? p "/"))
        (not (str/ends-with? p "/"))
        (not (str/includes? p "\\"))
        (not (str/includes? p "\u0000"))
        (not (str/includes? p "\r"))
        (not (str/includes? p "\n"))
        (not (str/includes? p "//"))
        (let [segs (str/split p #"/" -1)]
          (every? (fn [seg]
                    (and (pos? (count seg))
                         (not= seg ".")
                         (not= seg "..")))
                  segs)))))

(defn- canonical-tree-body
  [tree]
  {:schema tree-schema
   :entries (into (sorted-map)
                  (map (fn [[path {:keys [cid mode]}]]
                         [path {:cid (str/lower-case cid)
                                :mode mode}]))
                  (:entries tree))})

(defn validate-tree
  "Validates a `:vcs/tree` map against the closed schema, strict path hygiene,
   canonical string modes (`\"100644\"`/`\"100755\"`), 64-hex CIDs, and entry-count cap."
  ([tree]
   (validate-tree tree {}))
  ([tree {:keys [max-tree-entries] :or {max-tree-entries default-max-tree-entries}}]
   (cond
     (not (map? tree))
     {:ok? false :error :vcs-invalid-tree-schema}

     (not= (:schema tree) tree-schema)
     {:ok? false :error :vcs-invalid-tree-schema}

     (not (every? allowed-tree-keys (keys tree)))
     {:ok? false :error :vcs-invalid-tree-schema}

     (not (map? (:entries tree)))
     {:ok? false :error :vcs-invalid-tree-schema}

     (> (count (:entries tree)) (long max-tree-entries))
     {:ok? false :error :vcs-tree-too-large
      :detail {:entries (count (:entries tree)) :max-tree-entries max-tree-entries}}

     :else
     (or (some (fn [[path entry]]
                 (cond
                   (not (valid-vcs-path? path))
                   {:ok? false :error :vcs-invalid-path :detail {:path path}}

                   (or (not (map? entry))
                       (not (every? allowed-entry-keys (keys entry)))
                       (not (contains? entry :cid))
                       (not (contains? entry :mode)))
                   {:ok? false :error :vcs-invalid-tree-schema :detail {:path path}}

                   (not (schema/valid-cid64? (:cid entry)))
                   {:ok? false :error :vcs-invalid-cid :detail {:path path :cid (:cid entry)}}

                   (not (contains? valid-modes (:mode entry)))
                   {:ok? false :error :vcs-invalid-mode :detail {:path path :mode (:mode entry)}}

                   :else nil))
               (:entries tree))
         (let [cid (str/lower-case (crypto/sha256-hex (fressian/encode-canonical (canonical-tree-body tree))))]
           (if (and (contains? tree :tree-cid)
                    (some? (:tree-cid tree))
                    (not= cid (str/lower-case (str (:tree-cid tree)))))
             {:ok? false :error :vcs-tree-hash-mismatch
              :detail {:expected (:tree-cid tree) :actual cid}}
             {:ok? true :tree-cid cid}))))))

(defn compute-tree-cid
  "Computes lowercase 64-hex `SHA-256(fressian/encode-canonical (dissoc tree :tree-cid))`
   for a valid closed-schema `:vcs/tree`, or returns `nil` if invalid."
  [tree]
  (let [v (validate-tree (dissoc tree :tree-cid))]
    (when (:ok? v)
      (:tree-cid v))))

;; =============================================================================
;; Exact Line Splitting/Joining (JVM + JS UTF-8 LF Newline Parity, Lumen L2)
;; =============================================================================

(defn split-lines-exact
  "Splits an LF text string into `{:lines [...] :trailing-newline? bool}`."
  [s]
  (if (empty? s)
    {:lines [] :trailing-newline? false}
    (let [trailing? (str/ends-with? s "\n")
          parts (str/split s #"\n" -1)]
      {:lines (if trailing? (vec (butlast parts)) (vec parts))
       :trailing-newline? trailing?})))

(defn join-lines-exact
  "Inverse of `split-lines-exact`."
  [lines trailing-newline?]
  (if (empty? lines)
    ""
    (str (str/join "\n" lines) (when trailing-newline? "\n"))))

;; =============================================================================
;; Pure Unified Diff Parser (`parse-unified-diff`)
;; =============================================================================

(defn- parse-int
  [s]
  (platform/parse-long s 10))

(defn- strip-diff-prefix
  [raw-path prefix]
  (let [p (str/trim raw-path)]
    (cond
      (= p "/dev/null") "/dev/null"
      (str/starts-with? p prefix) (subs p (count prefix))
      :else p)))

(defn- parse-hunk-header
  [line]
  (when-let [[_ os oc ns nc] (re-matches #"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*$" line)]
    {:old-start (parse-int os)
     :old-count (if oc (parse-int oc) 1)
     :new-start (parse-int ns)
     :new-count (if nc (parse-int nc) 1)}))

(defn- finalize-file-record
  [rec]
  (let [{:keys [old-path new-path op mode hunks]} rec
        derived-op (or op
                       (cond
                         (= old-path "/dev/null") :create
                         (= new-path "/dev/null") :delete
                         (and old-path new-path (not= old-path new-path)) :rename
                         :else :modify))
        eff-old (when (not= old-path "/dev/null") old-path)
        eff-new (when (not= new-path "/dev/null") new-path)]
    (cond
      (and mode (not (contains? valid-modes mode)))
      {:ok? false :error :vcs-invalid-mode :detail {:mode mode}}

      (and (#{:modify :delete :rename} derived-op) (not (valid-vcs-path? eff-old)))
      {:ok? false :error :vcs-invalid-path :detail {:path eff-old}}

      (and (#{:create :modify :rename} derived-op) (not (valid-vcs-path? eff-new)))
      {:ok? false :error :vcs-invalid-path :detail {:path eff-new}}

      :else
      {:ok? true
       :file {:op derived-op
              :old-path eff-old
              :new-path eff-new
              :mode mode
              :hunks (vec hunks)}})))

(defn parse-unified-diff
  "Parses a POSIX LF unified diff string into `{:ok? true :files [...]}` or
   `{:ok? false :error kw}`. Enforces `:max-patch-bytes`, rejects CRLF/NUL/binary,
   rejects invalid/symlink modes, and validates all paths and hunk line counts."
  ([diff-str]
   (parse-unified-diff diff-str {}))
  ([diff-str {:keys [max-patch-bytes] :or {max-patch-bytes default-max-patch-bytes}}]
   (cond
     (not (string? diff-str))
     {:ok? false :error :vcs-invalid-diff}

     (> (utf8-byte-length diff-str) (long max-patch-bytes))
     {:ok? false :error :vcs-patch-too-large
      :detail {:bytes (utf8-byte-length diff-str) :max-patch-bytes max-patch-bytes}}

     (str/includes? diff-str "\u0000")
     {:ok? false :error :vcs-binary-or-non-utf8-not-supported}

     (str/includes? diff-str "\r")
     {:ok? false :error :vcs-crlf-not-supported}

     :else
     (let [lines (:lines (split-lines-exact diff-str))
           n (count lines)]
       (loop [i 0
              files []
              cur nil]
         (if (>= i n)
           (if cur
             (let [f (finalize-file-record cur)]
               (if (:ok? f)
                 {:ok? true :files (conj files (:file f))}
                 f))
             {:ok? true :files files})
           (let [line (nth lines i)]
             (cond
               (or (str/starts-with? line "Binary files ")
                   (= line "GIT binary patch"))
               {:ok? false :error :vcs-binary-or-non-utf8-not-supported}

               (str/starts-with? line "diff --git ")
               (let [m (re-matches #"^diff --git a/(.+) b/(.+)$" line)]
                 (if-not m
                   {:ok? false :error :vcs-invalid-diff :detail {:line line}}
                   (let [prev (when cur (finalize-file-record cur))]
                     (if (and prev (not (:ok? prev)))
                       prev
                       (recur (inc i)
                              (if prev (conj files (:file prev)) files)
                              {:old-path (nth m 1)
                               :new-path (nth m 2)
                               :op nil
                               :mode nil
                               :hunks []})))))

               (str/starts-with? line "new file mode ")
               (let [mode (str/trim (subs line (count "new file mode ")))]
                 (if-not (contains? valid-modes mode)
                   {:ok? false :error :vcs-invalid-mode :detail {:mode mode}}
                   (recur (inc i) files (assoc (or cur {:hunks []}) :op :create :mode mode))))

               (str/starts-with? line "deleted file mode ")
               (let [mode (str/trim (subs line (count "deleted file mode ")))]
                 (if-not (contains? valid-modes mode)
                   {:ok? false :error :vcs-invalid-mode :detail {:mode mode}}
                   (recur (inc i) files (assoc (or cur {:hunks []}) :op :delete))))

               (str/starts-with? line "old mode ")
               (let [mode (str/trim (subs line (count "old mode ")))]
                 (if-not (contains? valid-modes mode)
                   {:ok? false :error :vcs-invalid-mode :detail {:mode mode}}
                   (recur (inc i) files (or cur {:hunks []}))))

               (str/starts-with? line "new mode ")
               (let [mode (str/trim (subs line (count "new mode ")))]
                 (if-not (contains? valid-modes mode)
                   {:ok? false :error :vcs-invalid-mode :detail {:mode mode}}
                   (recur (inc i) files (assoc (or cur {:hunks []}) :mode mode))))

               (str/starts-with? line "rename from ")
               (let [p (subs line (count "rename from "))]
                 (recur (inc i) files (assoc (or cur {:hunks []}) :op :rename :old-path p)))

               (str/starts-with? line "rename to ")
               (let [p (subs line (count "rename to "))]
                 (recur (inc i) files (assoc (or cur {:hunks []}) :op :rename :new-path p)))

               (or (str/starts-with? line "index ")
                   (str/starts-with? line "similarity index ")
                   (str/starts-with? line "dissimilarity index "))
               (recur (inc i) files cur)

               (str/starts-with? line "--- ")
               (let [p (strip-diff-prefix (subs line 4) "a/")]
                 (if (and cur (empty? (:hunks cur)) (not (:saw-minus? cur)))
                   (recur (inc i) files (assoc cur :old-path p :saw-minus? true))
                   (let [prev (when cur (finalize-file-record cur))]
                     (if (and prev (not (:ok? prev)))
                       prev
                       (recur (inc i)
                              (if prev (conj files (:file prev)) files)
                              {:old-path p :new-path nil :op nil :mode nil :hunks [] :saw-minus? true})))))

               (str/starts-with? line "+++ ")
               (if-not cur
                 {:ok? false :error :vcs-invalid-diff :detail {:line line}}
                 (let [p (strip-diff-prefix (subs line 4) "b/")]
                   (recur (inc i) files (assoc cur :new-path p))))

               (str/starts-with? line "@@ ")
               (if-not cur
                 {:ok? false :error :vcs-invalid-diff :detail {:line line}}
                 (if-let [hdr (parse-hunk-header line)]
                   (let [target-old (:old-count hdr)
                         target-new (:new-count hdr)
                         hunk-res
                         (loop [j (inc i)
                                ops []
                                seen-old 0
                                seen-new 0
                                old-no-nl? false
                                new-no-nl? false
                                last-tag nil]
                           (let [done? (and (= seen-old target-old) (= seen-new target-new))]
                             (if (>= j n)
                               (if done?
                                 {:ok? true
                                  :next-i j
                                  :hunk (assoc hdr
                                               :ops ops
                                               :old-no-newline? old-no-nl?
                                               :new-no-newline? new-no-nl?)}
                                 {:ok? false :error :vcs-invalid-diff :detail {:reason :truncated-hunk}})
                               (let [hline (nth lines j)]
                                 (cond
                                   (= hline "\\ No newline at end of file")
                                   (recur (inc j)
                                          ops
                                          seen-old
                                          seen-new
                                          (or old-no-nl? (= last-tag :del) (= last-tag :ctx))
                                          (or new-no-nl? (= last-tag :add) (= last-tag :ctx))
                                          last-tag)

                                   done?
                                   {:ok? true
                                    :next-i j
                                    :hunk (assoc hdr
                                                 :ops ops
                                                 :old-no-newline? old-no-nl?
                                                 :new-no-newline? new-no-nl?)}

                                   (str/starts-with? hline " ")
                                   (recur (inc j) (conj ops [:ctx (subs hline 1)]) (inc seen-old) (inc seen-new) old-no-nl? new-no-nl? :ctx)

                                   (str/starts-with? hline "-")
                                   (recur (inc j) (conj ops [:del (subs hline 1)]) (inc seen-old) seen-new old-no-nl? new-no-nl? :del)

                                   (str/starts-with? hline "+")
                                   (recur (inc j) (conj ops [:add (subs hline 1)]) seen-old (inc seen-new) old-no-nl? new-no-nl? :add)

                                   :else
                                   {:ok? false :error :vcs-invalid-diff :detail {:line hline}})))))]
                     (if (:ok? hunk-res)
                       (recur (:next-i hunk-res) files (update cur :hunks conj (:hunk hunk-res)))
                       hunk-res))
                   {:ok? false :error :vcs-invalid-diff :detail {:line line}}))

               (empty? line)
               (recur (inc i) files cur)

               :else
               {:ok? false :error :vcs-invalid-diff :detail {:line line}}))))))))

;; =============================================================================
;; Pure Hunk Applier & `apply-patch`
;; =============================================================================

(defn- apply-hunks-to-text
  [base-text hunks]
  (let [{:keys [lines trailing-newline?]} (split-lines-exact base-text)
        total-old (count lines)]
    (loop [hs hunks
           src-idx 0
           out []
           out-trailing? trailing-newline?]
      (if (empty? hs)
        (let [rem-lines (subvec lines src-idx total-old)]
          {:ok? true
           :text (join-lines-exact (into out rem-lines) out-trailing?)})
        (let [{:keys [old-start old-count ops old-no-newline? new-no-newline?]} (first hs)
              hunk-idx (if (zero? old-count)
                         (long old-start)
                         (dec (long old-start)))]
          (if (or (< hunk-idx src-idx) (> hunk-idx total-old))
            {:ok? false :error :vcs-patch-conflict :detail {:old-start old-start :src-idx src-idx}}
            (let [prefix (subvec lines src-idx hunk-idx)
                  hunk-apply
                  (loop [remaining ops
                         cur-src hunk-idx
                         acc (into out prefix)]
                    (if (empty? remaining)
                      {:ok? true :cur-src cur-src :acc acc}
                      (let [[tag text] (first remaining)]
                        (case tag
                          :ctx
                          (if (and (< cur-src total-old) (= (nth lines cur-src) text))
                            (recur (rest remaining) (inc cur-src) (conj acc text))
                            {:ok? false :error :vcs-patch-conflict :detail {:expected text :line cur-src}})

                          :del
                          (if (and (< cur-src total-old) (= (nth lines cur-src) text))
                            (recur (rest remaining) (inc cur-src) acc)
                            {:ok? false :error :vcs-patch-conflict :detail {:expected text :line cur-src}})

                          :add
                          (recur (rest remaining) cur-src (conj acc text))))))]
              (if-not (:ok? hunk-apply)
                hunk-apply
                (let [next-src (:cur-src hunk-apply)
                      at-eof? (= next-src total-old)
                      ;; Verify old-no-newline? when hunk touches EOF
                      old-nl-ok? (if (and at-eof? (pos? old-count))
                                   (= (boolean old-no-newline?) (not trailing-newline?))
                                   true)]
                  (if-not old-nl-ok?
                    {:ok? false :error :vcs-patch-conflict :detail {:reason :eof-newline-mismatch}}
                    (let [next-trailing? (if at-eof?
                                           (if (empty? (:acc hunk-apply))
                                             false
                                             (not (boolean new-no-newline?)))
                                           trailing-newline?)]
                      (recur (rest hs) next-src (:acc hunk-apply) next-trailing?))))))))))))

(defn- fetch-verified-text-blob
  [blob-lookup-fn expected-cid max-file-bytes]
  (let [raw (blob-lookup-fn expected-cid)]
    (cond
      (nil? raw)
      {:ok? false :error :vcs-missing-base-blob :detail {:cid expected-cid}}

      :else
      (let [ba (if (string? raw) (fressian/utf8->bytes raw) raw)]
        (cond
          (not (fressian/bytes? ba))
          {:ok? false :error :vcs-missing-base-blob :detail {:cid expected-cid}}

          (> (fressian/count-bytes ba) (long max-file-bytes))
          {:ok? false :error :vcs-file-too-large :detail {:cid expected-cid}}

          (not= (blob-cid ba) (str/lower-case expected-cid))
          {:ok? false :error :vcs-base-blob-cid-mismatch :detail {:expected expected-cid :actual (blob-cid ba)}}

          (not (valid-utf8-text-bytes? ba))
          {:ok? false :error :vcs-binary-or-non-utf8-not-supported :detail {:cid expected-cid}}

          :else
          (let [s (fressian/bytes->utf8 ba)]
            (if (str/includes? s "\r")
              {:ok? false :error :vcs-crlf-not-supported :detail {:cid expected-cid}}
              {:ok? true :text s :bytes ba})))))))

(defn- check-no-conflicting-ops
  [file-ops]
  (loop [ops file-ops
         touched #{}]
    (if (empty? ops)
      {:ok? true}
      (let [{:keys [op old-path new-path path]} (first ops)
            paths (case op
                    :create [(or new-path path)]
                    :delete [(or old-path path)]
                    :modify [(or new-path old-path path)]
                    :rename [old-path new-path]
                    [(or new-path old-path path)])
            dup (some #(when (contains? touched %) %) paths)]
        (if dup
          {:ok? false :error :vcs-conflicting-patch-ops :detail {:path dup}}
          (recur (rest ops) (into touched paths)))))))

(defn- apply-edn-tree-ops
  [tree blob-lookup-fn ops {:keys [max-file-bytes max-tree-entries max-tree-bytes]}]
  (let [conflict-check (check-no-conflicting-ops ops)]
    (if-not (:ok? conflict-check)
      conflict-check
      (loop [remaining ops
             entries (:entries tree)
             new-blobs {}
             total-bytes 0]
        (if (empty? remaining)
          (cond
            (> (count entries) (long max-tree-entries))
            {:ok? false :error :vcs-tree-too-large :detail {:entries (count entries)}}

            (> total-bytes (long max-tree-bytes))
            {:ok? false :error :vcs-tree-too-large :detail {:bytes total-bytes}}

            :else
            {:ok? true :entries entries :blobs new-blobs})
          (let [{:keys [op path old-path new-path content mode]} (first remaining)
                eff-mode (or mode "100644")]
            (case op
              :create
              (let [p (or new-path path)]
                (cond
                  (not (valid-vcs-path? p)) {:ok? false :error :vcs-invalid-path :detail {:path p}}
                  (not (contains? valid-modes eff-mode)) {:ok? false :error :vcs-invalid-mode :detail {:mode eff-mode}}
                  (contains? entries p) {:ok? false :error :vcs-create-existing-path :detail {:path p}}
                  (not (or (string? content) (fressian/bytes? content))) {:ok? false :error :vcs-invalid-diff :detail {:path p :reason :invalid-content}}
                  :else
                  (let [ba (if (string? content) (fressian/utf8->bytes content) content)
                        blen (fressian/count-bytes ba)]
                    (cond
                      (not (valid-utf8-text-bytes? ba))
                      {:ok? false :error :vcs-binary-or-non-utf8-not-supported :detail {:path p}}

                      (str/includes? (fressian/bytes->utf8 ba) "\r")
                      {:ok? false :error :vcs-crlf-not-supported :detail {:path p}}

                      (> blen (long max-file-bytes))
                      {:ok? false :error :vcs-file-too-large :detail {:path p :bytes blen}}

                      :else
                      (let [cid (blob-cid ba)]
                        (recur (rest remaining)
                               (assoc entries p {:cid cid :mode eff-mode})
                               (assoc new-blobs cid ba)
                               (+ total-bytes blen)))))))

              :modify
              (let [p (or new-path old-path path)]
                (cond
                  (not (valid-vcs-path? p)) {:ok? false :error :vcs-invalid-path :detail {:path p}}
                  (not (contains? entries p)) {:ok? false :error :vcs-missing-base-path :detail {:path p}}
                  (and mode (not (contains? valid-modes mode))) {:ok? false :error :vcs-invalid-mode :detail {:mode mode}}
                  (not (or (string? content) (fressian/bytes? content))) {:ok? false :error :vcs-invalid-diff :detail {:path p :reason :invalid-content}}
                  :else
                  (let [ba (if (string? content) (fressian/utf8->bytes content) content)
                        blen (fressian/count-bytes ba)]
                    (cond
                      (not (valid-utf8-text-bytes? ba))
                      {:ok? false :error :vcs-binary-or-non-utf8-not-supported :detail {:path p}}

                      (str/includes? (fressian/bytes->utf8 ba) "\r")
                      {:ok? false :error :vcs-crlf-not-supported :detail {:path p}}

                      (> blen (long max-file-bytes))
                      {:ok? false :error :vcs-file-too-large :detail {:path p :bytes blen}}

                      :else
                      (let [cid (blob-cid ba)
                            kept-mode (or mode (get-in entries [p :mode]))]
                        (recur (rest remaining)
                               (assoc entries p {:cid cid :mode kept-mode})
                               (assoc new-blobs cid ba)
                               (+ total-bytes blen)))))))

              :delete
              (let [p (or old-path path)]
                (cond
                  (not (valid-vcs-path? p)) {:ok? false :error :vcs-invalid-path :detail {:path p}}
                  (not (contains? entries p)) {:ok? false :error :vcs-delete-missing-path :detail {:path p}}
                  :else
                  (recur (rest remaining) (dissoc entries p) new-blobs total-bytes)))

              :rename
              (cond
                (not (valid-vcs-path? old-path)) {:ok? false :error :vcs-invalid-path :detail {:path old-path}}
                (not (valid-vcs-path? new-path)) {:ok? false :error :vcs-invalid-path :detail {:path new-path}}
                (not (contains? entries old-path)) {:ok? false :error :vcs-missing-base-path :detail {:path old-path}}
                (contains? entries new-path) {:ok? false :error :vcs-rename-target-exists :detail {:path new-path}}
                :else
                (let [orig (get entries old-path)
                      chk (fetch-verified-text-blob blob-lookup-fn (:cid orig) max-file-bytes)]
                  (if-not (:ok? chk)
                    chk
                    (recur (rest remaining)
                           (-> entries (dissoc old-path) (assoc new-path orig))
                           new-blobs
                           total-bytes))))

              {:ok? false :error :vcs-invalid-diff :detail {:op op}})))))))

(defn- apply-parsed-unified-files
  [tree blob-lookup-fn files {:keys [max-file-bytes max-tree-entries max-tree-bytes]}]
  (let [conflict-check (check-no-conflicting-ops files)]
    (if-not (:ok? conflict-check)
      conflict-check
      (loop [remaining files
             entries (:entries tree)
             new-blobs {}
             total-bytes 0]
        (if (empty? remaining)
          (cond
            (> (count entries) (long max-tree-entries))
            {:ok? false :error :vcs-tree-too-large :detail {:entries (count entries)}}

            (> total-bytes (long max-tree-bytes))
            {:ok? false :error :vcs-tree-too-large :detail {:bytes total-bytes}}

            :else
            {:ok? true :entries entries :blobs new-blobs})
          (let [{:keys [op old-path new-path mode hunks]} (first remaining)]
            (case op
              :create
              (if (contains? entries new-path)
                {:ok? false :error :vcs-create-existing-path :detail {:path new-path}}
                (let [applied (apply-hunks-to-text "" hunks)]
                  (if-not (:ok? applied)
                    applied
                    (let [ba (fressian/utf8->bytes (:text applied))
                          blen (fressian/count-bytes ba)]
                      (if (> blen (long max-file-bytes))
                        {:ok? false :error :vcs-file-too-large :detail {:path new-path :bytes blen}}
                        (let [cid (blob-cid ba)]
                          (recur (rest remaining)
                                 (assoc entries new-path {:cid cid :mode (or mode "100644")})
                                 (assoc new-blobs cid ba)
                                 (+ total-bytes blen))))))))

              :delete
              (if-not (contains? entries old-path)
                {:ok? false :error :vcs-delete-missing-path :detail {:path old-path}}
                (let [orig (get entries old-path)
                      chk (fetch-verified-text-blob blob-lookup-fn (:cid orig) max-file-bytes)]
                  (if-not (:ok? chk)
                    chk
                    (if (seq hunks)
                      (let [applied (apply-hunks-to-text (:text chk) hunks)]
                        (if-not (:ok? applied)
                          applied
                          (if (empty? (:text applied))
                            (recur (rest remaining) (dissoc entries old-path) new-blobs total-bytes)
                            {:ok? false :error :vcs-patch-conflict :detail {:path old-path}})))
                      (recur (rest remaining) (dissoc entries old-path) new-blobs total-bytes)))))

              :modify
              (if-not (contains? entries old-path)
                {:ok? false :error :vcs-missing-base-path :detail {:path old-path}}
                (let [orig (get entries old-path)
                      chk (fetch-verified-text-blob blob-lookup-fn (:cid orig) max-file-bytes)]
                  (if-not (:ok? chk)
                    chk
                    (let [applied (apply-hunks-to-text (:text chk) hunks)]
                      (if-not (:ok? applied)
                        applied
                        (let [ba (fressian/utf8->bytes (:text applied))
                              blen (fressian/count-bytes ba)]
                          (if (> blen (long max-file-bytes))
                            {:ok? false :error :vcs-file-too-large :detail {:path old-path :bytes blen}}
                            (let [cid (blob-cid ba)]
                              (recur (rest remaining)
                                     (assoc entries old-path {:cid cid :mode (or mode (:mode orig))})
                                     (assoc new-blobs cid ba)
                                     (+ total-bytes blen))))))))))

              :rename
              (cond
                (not (contains? entries old-path))
                {:ok? false :error :vcs-missing-base-path :detail {:path old-path}}

                (contains? entries new-path)
                {:ok? false :error :vcs-rename-target-exists :detail {:path new-path}}

                :else
                (let [orig (get entries old-path)
                      chk (fetch-verified-text-blob blob-lookup-fn (:cid orig) max-file-bytes)]
                  (if-not (:ok? chk)
                    chk
                    (if (seq hunks)
                      (let [applied (apply-hunks-to-text (:text chk) hunks)]
                        (if-not (:ok? applied)
                          applied
                          (let [ba (fressian/utf8->bytes (:text applied))
                                blen (fressian/count-bytes ba)]
                            (if (> blen (long max-file-bytes))
                              {:ok? false :error :vcs-file-too-large :detail {:path new-path :bytes blen}}
                              (let [cid (blob-cid ba)]
                                (recur (rest remaining)
                                       (-> entries (dissoc old-path) (assoc new-path {:cid cid :mode (or mode (:mode orig))}))
                                       (assoc new-blobs cid ba)
                                       (+ total-bytes blen)))))))
                      (recur (rest remaining)
                             (-> entries (dissoc old-path) (assoc new-path {:cid (:cid orig) :mode (or mode (:mode orig))}))
                             new-blobs
                             total-bytes)))))

              {:ok? false :error :vcs-invalid-diff :detail {:op op}})))))))

(defn apply-patch
  "Applies a unified diff or `:edn-tree-v1` patch purely in memory against `tree`
   and `blob-lookup-fn`, verifying base blob CIDs, strict hunk context, modes, caps,
   and optional `:expected-result-tree-cid`."
  ([tree blob-lookup-fn patch-spec]
   (apply-patch tree blob-lookup-fn patch-spec {}))
  ([tree blob-lookup-fn patch-spec opts]
   (let [cfg (merge {:max-patch-bytes default-max-patch-bytes
                     :max-file-bytes default-max-file-bytes
                     :max-tree-entries default-max-tree-entries
                     :max-tree-bytes default-max-tree-bytes}
                    opts)
         tv (validate-tree tree cfg)]
     (if-not (:ok? tv)
       tv
       (let [spec (if (string? patch-spec)
                    {:format :unified-diff :diff patch-spec}
                    patch-spec)
             expected-cid (:expected-result-tree-cid spec)
             applied (case (or (:format spec) :unified-diff)
                       :unified-diff
                       (let [parsed (parse-unified-diff (:diff spec) cfg)]
                         (if-not (:ok? parsed)
                           parsed
                           (apply-parsed-unified-files tree blob-lookup-fn (:files parsed) cfg)))

                       :edn-tree-v1
                       (apply-edn-tree-ops tree blob-lookup-fn (:ops spec) cfg)

                       {:ok? false :error :vcs-invalid-diff})]
         (if-not (:ok? applied)
           applied
           (let [next-base {:schema tree-schema
                            :entries (into (sorted-map) (:entries applied))}
                 next-cid (compute-tree-cid next-base)]
             (if (and expected-cid (not= next-cid (str/lower-case (str expected-cid))))
               {:ok? false :error :vcs-tree-hash-mismatch
                :detail {:expected expected-cid :actual next-cid}}
               {:ok? true
                :tree (assoc next-base :tree-cid next-cid)
                :result-tree-cid next-cid
                :blobs (:blobs applied)}))))))))

(defn encode-tree-blob
  "BIP-052 Phase A: Validates `tree` and encodes its canonical Fressian bytes
   (`fressian/encode-canonical (canonical-tree-body tree)`), whose SHA-256 CID equals
   `(compute-tree-cid tree)` bit-identically across JVM, Node, and Browser."
  [tree]
  (let [v (validate-tree tree)]
    (if-not (:ok? v)
      v
      (let [body (canonical-tree-body tree)
            cid (:tree-cid v)
            bs (fressian/encode-canonical body)]
        {:ok? true
         :tree-cid cid
         :bytes bs
         :blob {:blob/cid cid
                :blob/bytes bs
                :blob/media-type "application/x-bitecho-vcs-tree"}
         :tree (assoc body :tree-cid cid)}))))

(defn collect-patch-target-paths
  "BIP-052 Phase A: Purely validates `tree` and parses `patch-spec` (without touching blobs),
   returning `{:ok? true :required-cids [...] :touched-paths [...] :parsed ...}` with every base
   file CID needed by `:delete`, `:modify`, or `:rename` operations (or fail-closed error)."
  ([tree patch-spec]
   (collect-patch-target-paths tree patch-spec {}))
  ([tree patch-spec opts]
   (let [cfg (merge {:max-patch-bytes default-max-patch-bytes
                     :max-file-bytes default-max-file-bytes
                     :max-tree-entries default-max-tree-entries
                     :max-tree-bytes default-max-tree-bytes}
                    opts)
         tv (validate-tree tree cfg)]
     (if-not (:ok? tv)
       tv
       (let [spec (if (string? patch-spec)
                    {:format :unified-diff :diff patch-spec}
                    patch-spec)
             fmt (or (:format spec) :unified-diff)
             entries (:entries tree)]
         (case fmt
           :unified-diff
           (let [parsed (parse-unified-diff (:diff spec) cfg)]
             (if-not (:ok? parsed)
               parsed
               (let [files (:files parsed)
                     chk (check-no-conflicting-ops files)]
                 (if-not (:ok? chk)
                   chk
                   (loop [rem files
                          cids []
                          paths []]
                     (if (empty? rem)
                       {:ok? true
                        :format fmt
                        :parsed parsed
                        :required-cids (vec (distinct cids))
                        :touched-paths (vec (distinct paths))}
                       (let [{:keys [op old-path new-path]} (first rem)]
                         (case op
                           :create
                           (if (contains? entries new-path)
                             {:ok? false :error :vcs-create-existing-path :detail {:path new-path}}
                             (recur (rest rem) cids (conj paths new-path)))

                           :delete
                           (if-let [orig (get entries old-path)]
                             (recur (rest rem) (conj cids (:cid orig)) (conj paths old-path))
                             {:ok? false :error :vcs-delete-missing-path :detail {:path old-path}})

                           :modify
                           (if-let [orig (get entries old-path)]
                             (recur (rest rem) (conj cids (:cid orig)) (conj paths old-path))
                             {:ok? false :error :vcs-missing-base-path :detail {:path old-path}})

                           :rename
                           (cond
                             (not (contains? entries old-path))
                             {:ok? false :error :vcs-missing-base-path :detail {:path old-path}}

                             (contains? entries new-path)
                             {:ok? false :error :vcs-rename-target-exists :detail {:path new-path}}

                             :else
                             (recur (rest rem)
                                    (conj cids (:cid (get entries old-path)))
                                    (-> paths (conj old-path) (conj new-path))))

                           {:ok? false :error :vcs-invalid-diff :detail {:op op}}))))))))

           :edn-tree-v1
           (let [ops (:ops spec)]
             (if-not (sequential? ops)
               {:ok? false :error :vcs-invalid-diff}
               (let [paths (->> ops
                                (keep #(or (:path %) (:old-path %)))
                                distinct
                                vec)
                     cids (->> paths
                               (keep #(get-in entries [% :cid]))
                               distinct
                               vec)]
                 {:ok? true
                  :format fmt
                  :parsed spec
                  :required-cids cids
                  :touched-paths paths})))

           {:ok? false :error :vcs-invalid-diff}))))))

(defn- safe-pos-int? [x] (boolean (and (integer? x) (<= 1 x platform/max-safe-int))))

(def default-max-checkout-bytes
  "Default maximum aggregate checkout size in bytes (`64 MiB`, Prism L2)."
  (* 64 1024 1024))

(def checkout-root-dir-mode
  "Default restrictive directory permission for materialized checkout workspaces."
  "0700")

(defn- vcs-nat-int?
  [x]
  (boolean (and (integer? x) (>= x 0) (<= x platform/max-safe-int))))

(defn plan-checkout
  "Validates a `:vcs/tree` and resolves all blobs in deterministic sorted path order,
   verifying every blob CID and enforcing `:max-checkout-bytes` fail-closed (`Prism L2`)."
  ([tree blob-lookup-fn]
   (plan-checkout tree blob-lookup-fn {}))
  ([tree blob-lookup-fn {:keys [max-checkout-bytes expected-tree-cid]
                         :or {max-checkout-bytes default-max-checkout-bytes}}]
   (if-not (safe-pos-int? max-checkout-bytes)
     {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-checkout-bytes max-checkout-bytes}}
     (let [cap (long max-checkout-bytes)
           tv (validate-tree tree)]
       (if-not (:ok? tv)
         tv
         (let [tree-cid (:tree-cid tv)]
           (if (and expected-tree-cid
                    (not= tree-cid (schema/lower-trim (str expected-tree-cid))))
             {:ok? false
              :error :vcs-tree-hash-mismatch
              :detail {:expected expected-tree-cid :actual tree-cid}}
             (loop [remaining (seq (into (sorted-map) (:entries tree)))
                    files []
                    total-bytes 0]
               (if (empty? remaining)
                 {:ok? true
                  :tree-cid tree-cid
                  :total-bytes total-bytes
                  :files files}
                 (let [[path {:keys [cid mode]}] (first remaining)
                       raw (blob-lookup-fn cid)]
                   (cond
                     (nil? raw)
                     {:ok? false :error :vcs-missing-base-blob :detail {:path path :cid cid}}

                     :else
                     (let [ba (if (string? raw) (fressian/utf8->bytes raw) raw)]
                       (cond
                         (not (fressian/bytes? ba))
                         {:ok? false :error :vcs-missing-base-blob :detail {:path path :cid cid}}

                         (not= (blob-cid ba) (str/lower-case cid))
                         {:ok? false :error :vcs-blob-cid-mismatch
                          :detail {:path path :expected cid :actual (blob-cid ba)}}

                         :else
                         (let [blen (fressian/count-bytes ba)
                               next-total (+ total-bytes blen)]
                           (if (> next-total cap)
                             {:ok? false :error :vcs-checkout-too-large
                              :detail {:bytes next-total :max-checkout-bytes cap}}
                             (recur (rest remaining)
                                    (conj files {:path path :cid (str/lower-case cid) :mode mode :bytes ba})
                                    next-total))))))))))))))))

(defn- join-dest-path
  [dest-dir rel-path]
  (let [clean-dest (str/replace (str dest-dir) #"/+$" "")]
    (str clean-dest "/" rel-path)))

(defn- parent-rel-dir
  [rel-path]
  (let [idx (str/last-index-of rel-path "/")]
    (when (and idx (pos? idx))
      (subs rel-path 0 idx))))

(defn- validate-checkout-plan
  [plan]
  (cond
    (not (and (map? plan) (:ok? plan) (sequential? (:files plan)) (vcs-nat-int? (:total-bytes plan))))
    {:ok? false :error :vcs-invalid-checkout-plan}

    :else
    (loop [remaining (:files plan)
           sum-bytes 0]
      (if (empty? remaining)
        (if (= sum-bytes (long (:total-bytes plan)))
          {:ok? true}
          {:ok? false :error :vcs-invalid-checkout-plan
           :detail {:declared (:total-bytes plan) :actual sum-bytes}})
        (let [{:keys [path mode bytes]} (first remaining)]
          (cond
            (not (valid-vcs-path? path))
            {:ok? false :error :vcs-invalid-path :detail {:path path}}

            (not (contains? valid-modes mode))
            {:ok? false :error :vcs-invalid-mode :detail {:path path :mode mode}}

            (not (fressian/bytes? bytes))
            {:ok? false :error :vcs-invalid-checkout-plan :detail {:path path :reason :non-bytes}}

            :else
            (recur (rest remaining) (+ sum-bytes (fressian/count-bytes bytes)))))))))

(defn materialize-checkout!
  "Materializes a validated `plan-checkout` result into `dest-dir` via an injected
   `fs-ops` port (`{:check-free-space! :mkdir! :write-file!}`), revalidating the plan,
   requiring `check-free-space!` (`Prism L2`), enforcing `0700` root & nested parent dirs,
   exact `\"100644\"`/`\"100755\"` modes, and fail-closed `ENOSPC`."
  [plan dest-dir {:keys [check-free-space! mkdir! write-file!]}]
  (cond
    (and (map? plan) (false? (:ok? plan)))
    plan

    (or (not (string? dest-dir)) (str/blank? dest-dir) (str/includes? dest-dir "\u0000"))
    {:ok? false :error :vcs-invalid-dest-dir :detail {:dest-dir dest-dir}}

    (not (fn? check-free-space!))
    {:ok? false :error :vcs-missing-free-space-check}

    (or (not (fn? mkdir!)) (not (fn? write-file!)))
    {:ok? false :error :vcs-invalid-fs-ops}

    :else
    (let [pv (validate-checkout-plan plan)]
      (if-not (:ok? pv)
        pv
        (let [space-res (check-free-space! dest-dir (long (:total-bytes plan)))]
          (if-not (:ok? space-res)
            space-res
            (let [mk-root (mkdir! dest-dir checkout-root-dir-mode)]
              (if-not (:ok? mk-root)
                mk-root
                (loop [remaining (:files plan)
                       created-dirs #{dest-dir}
                       written 0]
                  (if (empty? remaining)
                    {:ok? true
                     :tree-cid (:tree-cid plan)
                     :dest-dir dest-dir
                     :files-written written
                     :total-bytes (:total-bytes plan)}
                    (let [{:keys [path mode bytes]} (first remaining)
                          p-rel (parent-rel-dir path)
                          p-full (when p-rel (join-dest-path dest-dir p-rel))
                          mk-res (if (and p-full (not (contains? created-dirs p-full)))
                                   (mkdir! p-full checkout-root-dir-mode)
                                   {:ok? true})]
                      (if-not (:ok? mk-res)
                        mk-res
                        (let [full-path (join-dest-path dest-dir path)
                              w-res (write-file! full-path bytes mode)]
                          (if-not (:ok? w-res)
                            w-res
                            (recur (rest remaining)
                                   (if p-full (conj created-dirs p-full) created-dirs)
                                   (inc written))))))))))))))))

(defn- valid-git-ref-name?
  [s]
  (boolean (and (string? s)
                (re-matches #"[A-Za-z0-9._/\-]{1,128}" s)
                (not (str/starts-with? s "/"))
                (not (str/ends-with? s "/"))
                (not (str/includes? s ".."))
                (not (str/includes? s "//"))
                (every? (fn [seg]
                          (and (pos? (count seg))
                               (not (str/starts-with? seg "."))
                               (not (str/ends-with? seg ".lock"))))
                        (str/split s #"/" -1)))))

(defn- single-line-header-safe?
  [s]
  (boolean (and (string? s)
                (pos? (count s))
                (not (str/includes? s "\n"))
                (not (str/includes? s "\r"))
                (not (str/includes? s "\u0000"))
                (not (str/includes? s "<"))
                (not (str/includes? s ">")))))

(defn plan-export-git
  "Produces a deterministic Git `fast-import` stream from a verified `:vcs/tree`
   without invoking `/usr/bin/git` (`0` subprocesses, JVM & CLJS identical)."
  ([tree blob-lookup-fn]
   (plan-export-git tree blob-lookup-fn {}))
  ([tree blob-lookup-fn {:keys [branch commit-message author-name author-email timestamp-sec max-checkout-bytes]
                         :or {branch "main"
                              commit-message "Bitecho VCS export"
                              author-name "Bitecho VCS"
                              author-email "vcs@bitecho.org"
                              timestamp-sec 0
                              max-checkout-bytes default-max-checkout-bytes}}]
   (cond
     (not (valid-git-ref-name? branch))
     {:ok? false :error :vcs-invalid-git-ref :detail {:branch branch}}

     (or (not (single-line-header-safe? author-name))
         (not (single-line-header-safe? author-email))
         (not (string? commit-message))
         (not (vcs-nat-int? timestamp-sec)))
     {:ok? false :error :vcs-invalid-git-header}

     :else
     (let [plan (plan-checkout tree blob-lookup-fn {:max-checkout-bytes max-checkout-bytes})]
       (if-not (:ok? plan)
         plan
         (if-let [bad-file (some #(when-not (valid-utf8-text-bytes? (:bytes %)) %) (:files plan))]
           {:ok? false :error :vcs-binary-or-non-utf8-not-supported :detail {:path (:path bad-file)}}
           (let [msg-bytes (fressian/utf8->bytes commit-message)
                 header (str "commit refs/heads/" branch "\n"
                             "committer " author-name " <" author-email "> " (long timestamp-sec) " +0000\n"
                             "data " (fressian/count-bytes msg-bytes) "\n"
                             commit-message "\n"
                             "deleteall\n")
                 entries-str (apply str
                                    (map (fn [{:keys [path mode bytes]}]
                                           (str "M " mode " inline " path "\n"
                                                "data " (fressian/count-bytes bytes) "\n"
                                                (fressian/bytes->utf8 bytes) "\n"))
                                         (:files plan)))]
             {:ok? true
              :tree-cid (:tree-cid plan)
              :total-bytes (:total-bytes plan)
              :stream (str header entries-str "done\n")})))))))

;; =============================================================================
;; Pure `ctl vcs` Command Parser (BIP-052 §2.3.2, Lumen seq 218 L3)
;; =============================================================================

(defn- parse-safe-pos-long-str
  [s]
  (when (and (string? s) (re-matches #"[0-9]{1,16}" s))
    (let [n (platform/parse-long s 10)]
      (when (and (some? n) (platform/safe-int? n) (safe-pos-int? n)) n))))

(defn- parse-safe-nat-long-str
  [s]
  (when (and (string? s) (re-matches #"[0-9]{1,16}" s))
    (let [n (platform/parse-long s 10)]
      (when (and (some? n) (platform/safe-int? n) (vcs-nat-int? n)) n))))

(defn- normalize-vcs-opt-path
  [raw-path]
  (when (some? raw-path)
    (let [trimmed (str/trim (str raw-path))
          stripped (str/replace trimmed #"^/+" "")]
      (cond
        (or (str/blank? stripped)
            (str/includes? trimmed "..")
            (str/includes? trimmed "\u0000")
            (str/includes? trimmed "\\"))
        {:ok? false :error :vcs-invalid-path :detail {:path raw-path}}

        :else
        {:ok? true :path stripped}))))

(defn decode-and-validate-vcs-tree
  "BIP-052 Phase A: Purely decodes EDN or canonical Fressian `:vcs/tree` bytes and
   validates closed schema, path hygiene, string modes, CIDs, and optional tree-cid."
  ([raw-bytes]
   (decode-and-validate-vcs-tree raw-bytes {}))
  ([raw-bytes opts]
   (if-not raw-bytes
     {:ok? false :error :vcs-invalid-tree-blob}
     (let [tree (or (platform/safe-try #(let [m (fressian/read-edn-bounded (fressian/bytes->utf8 raw-bytes))]
                                          (when (map? m) m)))
                    (let [m (:value (fressian/decode-wire-bounded raw-bytes :large))]
                      (when (map? m) m)))]
       (if-not (map? tree)
         {:ok? false :error :vcs-invalid-tree-blob}
         (let [v (validate-tree tree (or opts {}))]
           (if-not (:ok? v)
             v
             {:ok? true
              :tree tree
              :tree-cid (:tree-cid v)})))))))

(defn build-vcs-tree-from-files
  "BIP-052 Phase A: Purely validates scanned `{:path :bytes :mode}` entries, enforces
   per-file and aggregate size/count caps fail-closed, builds canonical `:vcs/tree`,
   and encodes deterministic Fressian tree blob bytes whose CID equals `:tree-cid`."
  ([file-entries]
   (build-vcs-tree-from-files file-entries {}))
  ([file-entries {:keys [max-file-bytes max-tree-entries max-checkout-bytes]
                  :or {max-file-bytes default-max-file-bytes
                       max-tree-entries default-max-tree-entries
                       max-checkout-bytes default-max-checkout-bytes}}]
   (cond
     (not (safe-pos-int? max-file-bytes))
     {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-file-bytes max-file-bytes}}

     (not (safe-pos-int? max-checkout-bytes))
     {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-checkout-bytes max-checkout-bytes}}

     (not (sequential? file-entries))
     {:ok? false :error :vcs-invalid-source-dir}

     (> (count file-entries) (long max-tree-entries))
     {:ok? false :error :vcs-tree-too-large
      :detail {:entries (count file-entries) :max-tree-entries max-tree-entries}}

     :else
     (let [sorted-entries (sort-by #(str (:path %)) file-entries)
           file-cap (long max-file-bytes)
           total-cap (long max-checkout-bytes)]
       (loop [rem sorted-entries
              entries (sorted-map)
              file-blobs {}
              total-bytes 0]
         (if (empty? rem)
           (let [base-tree {:schema tree-schema
                            :entries entries}
                 enc (encode-tree-blob base-tree)]
             (if-not (:ok? enc)
               enc
               {:ok? true
                :tree (:tree enc)
                :tree-cid (:tree-cid enc)
                :tree-blob (:blob enc)
                :file-blobs file-blobs
                :files-count (count entries)
                :total-bytes total-bytes}))
           (let [{:keys [path bytes mode]} (first rem)
                 eff-mode (or mode "100644")]
             (cond
               (not (valid-vcs-path? path))
               {:ok? false :error :vcs-invalid-path :detail {:path path}}

               (contains? entries path)
               {:ok? false :error :vcs-duplicate-import-path :detail {:path path}}

               (not (contains? valid-modes eff-mode))
               {:ok? false :error :vcs-invalid-mode :detail {:path path :mode eff-mode}}

               (not (fressian/bytes? bytes))
               {:ok? false :error :vcs-invalid-file-bytes :detail {:path path}}

               :else
               (let [sz (fressian/count-bytes bytes)
                     next-total (+ total-bytes sz)]
                 (cond
                   (> sz file-cap)
                   {:ok? false :error :vcs-file-too-large
                    :detail {:path path :bytes sz :max-file-bytes file-cap}}

                   (> next-total total-cap)
                   {:ok? false :error :vcs-checkout-too-large
                    :detail {:total-bytes next-total :max-checkout-bytes total-cap}}

                   :else
                   (let [cid (blob-cid bytes)
                         blob-map {:blob/cid cid
                                   :blob/bytes bytes
                                   :blob/media-type "application/octet-stream"}]
                     (recur (rest rem)
                            (assoc entries path {:cid cid :mode eff-mode})
                            (assoc file-blobs cid blob-map)
                            next-total))))))))))))

(defn- split-vcs-tokens-opts-and-pos
  [rest-toks]
  (loop [xs rest-toks
         opts {}
         pos []
         after-double-dash? false]
    (if (empty? xs)
      {:opts opts :pos pos}
      (let [t (first xs)]
        (cond
          after-double-dash?
          (recur (subvec xs 1) opts (conj pos t) true)

          (= t "--")
          (recur (subvec xs 1) opts pos true)

          (and (str/starts-with? t "--") (str/includes? t "="))
          (let [[k v] (str/split t #"=" 2)]
            (recur (subvec xs 1) (assoc opts k v) pos false))

          (str/starts-with? t "--")
          (let [val-flag? (contains? schema/value-taking-cli-flags t)
                nxt (second xs)
                takes-next? (and (seq (rest xs))
                                 (or (not (str/starts-with? nxt "--"))
                                     (and val-flag?
                                          (= t "--patch")
                                          (not (contains? schema/ctl-allowed-flags-set (first (str/split nxt #"=" 2)))))))]
            (cond
              (and val-flag? takes-next?)
              (recur (subvec xs 2) (assoc opts t nxt) pos false)

              val-flag?
              {:error {:ok? false :error :vcs-missing-flag-value :detail {:flag t}}}

              :else
              (recur (subvec xs 1) (assoc opts t true) pos false)))

          :else
          (recur (subvec xs 1) opts (conj pos t) false))))))

(defn parse-vcs-ctl-command
  "Purely parses `ctl vcs` subcommands (`checkout`, `export-git`, `fetch`, `import`, `apply`),
   validating flags against `bitecho.schema/validate-ctl-flags`, 64-hex CIDs, paths,
   byte caps, burn, and seq fail-closed."
  [tokens]
  (let [toks (vec (map str tokens))]
    (cond
      (or (< (count toks) 2) (not= "vcs" (first toks)))
      {:ok? false :error :vcs-invalid-ctl-command}

      :else
      (let [sub (second toks)
            rest-toks (subvec toks 2)
            flag-chk (schema/validate-ctl-flags "ctl" rest-toks)]
        (if-not (:ok? flag-chk)
          {:ok? false :error :vcs-unknown-cli-flag :detail flag-chk}
          (let [split-res (split-vcs-tokens-opts-and-pos rest-toks)]
            (if-let [split-err (:error split-res)]
              split-err
              (let [{:keys [opts pos]} split-res
                    raw-cap (get opts "--max-checkout-bytes")
                    eff-cap (if (some? raw-cap)
                              (parse-safe-pos-long-str (str raw-cap))
                              default-max-checkout-bytes)
                    raw-sub (schema/kget opts "--subnet-id" "--subnet")
                    subnet-id (when (and (some? raw-sub) (not (str/blank? (str raw-sub))))
                                (str/trim (str raw-sub)))
                    local-only? (boolean (or (true? (get opts "--local-only"))
                                             (= "true" (some-> (get opts "--local-only") str str/trim str/lower-case))))
                    sync? (boolean (or (true? (get opts "--sync"))
                                       (= "true" (some-> (get opts "--sync") str str/trim str/lower-case))))
                    raw-seq (get opts "--seq")
                    parsed-seq (when (some? raw-seq) (parse-safe-pos-long-str (str raw-seq)))
                    raw-burn (get opts "--burn")
                    parsed-burn (when (some? raw-burn) (parse-safe-nat-long-str (str raw-burn)))
                    path-chk (normalize-vcs-opt-path (get opts "--path"))]
                (cond
                  (nil? eff-cap)
                  {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-checkout-bytes raw-cap}}

                  (and (some? raw-seq) (nil? parsed-seq))
                  {:ok? false :error :vcs-invalid-seq :detail {:seq raw-seq}}

                  (and (some? raw-burn) (nil? parsed-burn))
                  {:ok? false :error :vcs-invalid-burn :detail {:burn raw-burn}}

                  (and path-chk (false? (:ok? path-chk)))
                  path-chk

                  (or (= sub "checkout") (= sub "export-git") (= sub "fetch"))
                  (let [raw-cid (or (get opts "--tree-cid")
                                    (when (= sub "fetch") (get opts "--cid"))
                                    (first pos))]
                    (cond
                      (not (schema/valid-cid64? raw-cid))
                      {:ok? false :error :vcs-invalid-cid :detail {:tree-cid raw-cid}}

                      (= sub "fetch")
                      (cond-> {:ok? true
                               :op :vcs/fetch
                               :tree-cid (str/lower-case raw-cid)
                               :max-checkout-bytes eff-cap
                               :local-only? local-only?
                               :sync? sync?}
                        subnet-id (assoc :subnet-id subnet-id))

                      (= sub "checkout")
                      (let [out-dir (or (get opts "--out-dir") (second pos))]
                        (if (or (not (string? out-dir)) (str/blank? out-dir) (str/includes? out-dir "\u0000"))
                          {:ok? false :error :vcs-invalid-dest-dir :detail {:out-dir out-dir}}
                          (cond-> {:ok? true
                                   :op :vcs/checkout
                                   :tree-cid (str/lower-case raw-cid)
                                   :out-dir out-dir
                                   :max-checkout-bytes eff-cap
                                   :local-only? local-only?
                                   :sync? sync?}
                            subnet-id (assoc :subnet-id subnet-id))))

                      (= sub "export-git")
                      (let [out-file (or (get opts "--out") (second pos))]
                        (if (or (not (string? out-file)) (str/blank? out-file) (str/includes? out-file "\u0000"))
                          {:ok? false :error :vcs-invalid-dest-dir :detail {:out out-file}}
                          (cond-> {:ok? true
                                   :op :vcs/export-git
                                   :tree-cid (str/lower-case raw-cid)
                                   :out out-file
                                   :max-checkout-bytes eff-cap
                                   :local-only? local-only?
                                   :sync? sync?}
                            subnet-id (assoc :subnet-id subnet-id))))))

                  (= sub "import")
                  (let [in-dir (or (get opts "--in-dir") (first pos))]
                    (if (or (not (string? in-dir)) (str/blank? in-dir) (str/includes? in-dir "\u0000"))
                      {:ok? false :error :vcs-invalid-source-dir :detail {:in-dir in-dir}}
                      (cond-> {:ok? true
                               :op :vcs/import
                               :in-dir in-dir
                               :max-checkout-bytes eff-cap
                               :local-only? local-only?}
                        subnet-id (assoc :subnet-id subnet-id)
                        path-chk (assoc :path (:path path-chk))
                        (some? parsed-seq) (assoc :seq parsed-seq)
                        (some? parsed-burn) (assoc :burn parsed-burn))))

                  (= sub "apply")
                  (let [raw-base (or (get opts "--base-tree-cid") (get opts "--tree-cid") (first pos))
                        raw-exp (get opts "--expected-result-tree-cid")
                        patch-str (get opts "--patch")
                        patch-file (get opts "--patch-file")
                        has-patch-str? (schema/non-blank-str? patch-str)
                        has-patch-file? (and (string? patch-file)
                                             (not (str/blank? patch-file))
                                             (not (str/includes? patch-file "\u0000")))]
                    (cond
                      (not (schema/valid-cid64? raw-base))
                      {:ok? false :error :vcs-invalid-cid :detail {:base-tree-cid raw-base}}

                      (and (some? raw-exp) (not (schema/valid-cid64? raw-exp)))
                      {:ok? false :error :vcs-invalid-cid :detail {:expected-result-tree-cid raw-exp}}

                      (= has-patch-str? has-patch-file?)
                      {:ok? false :error :vcs-invalid-patch-source
                       :detail {:has-patch has-patch-str? :has-patch-file has-patch-file?}}

                      :else
                      (cond-> {:ok? true
                               :op :vcs/apply
                               :base-tree-cid (str/lower-case raw-base)
                               :max-checkout-bytes eff-cap
                               :local-only? local-only?
                               :sync? sync?}
                        has-patch-str? (assoc :patch patch-str)
                        has-patch-file? (assoc :patch-file patch-file)
                        (some? raw-exp) (assoc :expected-result-tree-cid (str/lower-case raw-exp))
                        subnet-id (assoc :subnet-id subnet-id)
                        path-chk (assoc :path (:path path-chk))
                        (some? parsed-seq) (assoc :seq parsed-seq)
                        (some? parsed-burn) (assoc :burn parsed-burn))))

                  :else
                  {:ok? false :error :vcs-unknown-subcommand :detail {:subcommand sub}})))))))))

;; =============================================================================
;; Pure Datalog Lifecycle Entity Projection (BIP-052 §2.3.1)
;; =============================================================================

;; =============================================================================
;; Kernel Multimethod Mounting (:vcs/apply-patch)
;; =============================================================================

(defn step-vcs-apply-patch
  "Pure Mealy reducer for `:vcs/apply-patch` (`(step-vcs-apply-patch state event) -> [state' effects]`)."
  [state {:keys [base-tree patch opts]}]
  (let [blobs (or (:vcs-blobs state) {})
        res (apply-patch base-tree #(get blobs %) patch (or opts {}))]
    (if (:ok? res)
      [(-> state
           (assoc :vcs-last-tree (:tree res)
                  :vcs-last-tree-cid (:result-tree-cid res))
           (update :vcs-blobs (fnil into {}) (:blobs res)))
       []]
      [state [{:fx/type :fx/diagnose
               :code (or (:error res) :vcs-apply-patch-failed)
               :detail (:detail res)}]])))
