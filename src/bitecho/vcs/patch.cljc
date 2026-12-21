(ns bitecho.vcs.patch
  "Pure Sans-IO `:vcs/tree` canonical hashing, strict path/mode hygiene,
   and unified diff parser/applier (BIP-052 Wave 1).

   Strictly adheres to AGENTS.md Rule 2 (Pure Functions / Sans-IO, 0 atoms)
   and reuses `bitecho.fressian/encode-canonical` + `bitecho.crypto/sha256-hex`
   for bit-identical CIDs across JVM, Node CLJS `:advanced`, and Browser `:advanced`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

;; =============================================================================
;; Constants & Caps (BIP-052 §2.1, Axiom M2, Prism L3)
;; =============================================================================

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

(defn- byte-at
  [ba ^long idx]
  (bit-and 0xff (int #?(:clj (aget ^bytes ba idx)
                        :cljs (aget ba idx)))))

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
          (let [b0 (byte-at ba i)]
            (cond
              (zero? b0) false
              (< b0 0x80) (recur (inc i))

              (and (>= b0 0xC2) (<= b0 0xDF))
              (if (< (inc i) n)
                (let [b1 (byte-at ba (inc i))]
                  (if (= 0x80 (bit-and b1 0xC0))
                    (recur (+ i 2))
                    false))
                false)

              (and (>= b0 0xE0) (<= b0 0xEF))
              (if (< (+ i 2) n)
                (let [b1 (byte-at ba (+ i 1))
                      b2 (byte-at ba (+ i 2))]
                  (if (and (= 0x80 (bit-and b1 0xC0))
                           (= 0x80 (bit-and b2 0xC0))
                           (not (and (= b0 0xE0) (< b1 0xA0)))
                           (not (and (= b0 0xED) (>= b1 0xA0))))
                    (recur (+ i 3))
                    false))
                false)

              (and (>= b0 0xF0) (<= b0 0xF4))
              (if (< (+ i 3) n)
                (let [b1 (byte-at ba (+ i 1))
                      b2 (byte-at ba (+ i 2))
                      b3 (byte-at ba (+ i 3))]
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
  #?(:clj (Long/parseLong s)
     :cljs (js/parseInt s 10)))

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
