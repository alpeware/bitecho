(ns bitecho.bip052-wave1-vcs-patch-and-gate-test
  "Strict-TDD generative & adversarial tests for BIP-052 Wave 1:
   - S-BIP052-R1: Pure `bitecho.vcs.patch` determinism, path/mode hygiene, conflict & newline parity
   - S-BIP052-R2: Stateful `test.check` command-sequence model on `(circle/gate-step s ev)`
                  + cold ledger-replay equivalence + persistence sanitizer contract
   - S-BIP052-R3: Signed `2-of-3 W4_MS` rollback, 1-rollback cap, `.lkg` anchor,
                  and revoked-signer reactivation protection"
  (:require [bitecho.core.circle :as circle]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.state.root :as root]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Helpers
;; =============================================================================

(defn- make-tree
  [entries]
  (let [t {:schema vcs-patch/tree-schema
           :entries entries}]
    (assoc t :tree-cid (vcs-patch/compute-tree-cid t))))

(defn- make-blob-store
  [path->content]
  (reduce-kv (fn [{:keys [entries blobs]} path content]
               (let [b (if (string? content) (fressian/utf8->bytes content) content)
                     cid (vcs-patch/blob-cid b)]
                 {:entries (assoc entries path {:cid cid :mode "100644"})
                  :blobs (assoc blobs cid b)}))
             {:entries {} :blobs {}}
             path->content))

(defn- gen-safe-segment
  []
  (gen/fmap #(str "f" %) (gen/choose 0 999)))

(defn- gen-safe-path
  []
  (gen/fmap (fn [segs] (str/join "/" segs))
            (gen/vector (gen-safe-segment) 1 3)))

(defn- gen-line
  []
  (gen/fmap (fn [n] (str "line-" n)) (gen/choose 0 9999)))

(defn- gen-file-text
  []
  (gen/fmap (fn [[lines trailing-nl?]]
              (if (empty? lines)
                ""
                (str (str/join "\n" lines) (when trailing-nl? "\n"))))
            (gen/tuple (gen/vector (gen-line) 1 6) gen/boolean)))

(defn- make-create-diff
  [path text mode]
  (let [lines (if (empty? text) [] (str/split text #"\n" -1))
        trailing-nl? (and (pos? (count text)) (str/ends-with? text "\n"))
        actual-lines (if trailing-nl? (vec (butlast lines)) (vec lines))
        cnt (count actual-lines)]
    (str "diff --git a/" path " b/" path "\n"
         "new file mode " mode "\n"
         "--- /dev/null\n"
         "+++ b/" path "\n"
         "@@ -0,0 +1," cnt " @@\n"
         (str/join "\n" (map #(str "+" %) actual-lines))
         "\n"
         (when-not trailing-nl? "\\ No newline at end of file\n"))))

(defn- make-replace-diff
  [path old-text new-text]
  (let [old-nl? (and (pos? (count old-text)) (str/ends-with? old-text "\n"))
        new-nl? (and (pos? (count new-text)) (str/ends-with? new-text "\n"))
        old-raw (if (empty? old-text) [] (str/split old-text #"\n" -1))
        new-raw (if (empty? new-text) [] (str/split new-text #"\n" -1))
        old-lines (if old-nl? (vec (butlast old-raw)) (vec old-raw))
        new-lines (if new-nl? (vec (butlast new-raw)) (vec new-raw))]
    (str "diff --git a/" path " b/" path "\n"
         "--- a/" path "\n"
         "+++ b/" path "\n"
         "@@ -1," (count old-lines) " +1," (count new-lines) " @@\n"
         (str/join "\n" (map #(str "-" %) old-lines)) "\n"
         (when-not old-nl? "\\ No newline at end of file\n")
         (str/join "\n" (map #(str "+" %) new-lines)) "\n"
         (when-not new-nl? "\\ No newline at end of file\n"))))

(defn- make-delete-diff
  [path old-text]
  (let [old-nl? (and (pos? (count old-text)) (str/ends-with? old-text "\n"))
        old-raw (if (empty? old-text) [] (str/split old-text #"\n" -1))
        old-lines (if old-nl? (vec (butlast old-raw)) (vec old-raw))]
    (str "diff --git a/" path " b/" path "\n"
         "deleted file mode 100644\n"
         "--- a/" path "\n"
         "+++ /dev/null\n"
         "@@ -1," (count old-lines) " +0,0 @@\n"
         (str/join "\n" (map #(str "-" %) old-lines)) "\n"
         (when-not old-nl? "\\ No newline at end of file\n"))))

(defn- make-rename-diff
  [old-path new-path]
  (str "diff --git a/" old-path " b/" new-path "\n"
       "rename from " old-path "\n"
       "rename to " new-path "\n"))

;; =============================================================================
;; S-BIP052-R1: Pure vcs.patch Determinism, Hygiene & Newline Parity
;; =============================================================================

(deftest test-s-bip052-r1-vcs-patch-determinism-and-hygiene
  (testing "60-trial seeded generative property over create/modify/delete/rename unified diffs"
    (let [res (tc/quick-check
               60
               (prop/for-all
                [p1 (gen-safe-path)
                 p2 (gen-safe-path)
                 p3 (gen-safe-path)
                 p4 (gen-safe-path)
                 t1 (gen-file-text)
                 t1-new (gen-file-text)
                 t2 (gen-file-text)
                 t3 (gen-file-text)
                 t4 (gen-file-text)
                 mode (gen/elements ["100644" "100755"])]
                (let [;; Ensure distinct paths for deterministic multi-op diff
                      path-mod (str "mod/" p1)
                      path-del (str "del/" p2)
                      path-ren-src (str "ren-a/" p3)
                      path-ren-dst (str "ren-b/" p3)
                      path-cre (str "cre/" p4)
                      {:keys [entries blobs]} (make-blob-store
                                               {path-mod t1
                                                path-del t2
                                                path-ren-src t3})
                      base-tree (make-tree entries)
                      diff-str (str (make-replace-diff path-mod t1 t1-new)
                                    (make-delete-diff path-del t2)
                                    (make-rename-diff path-ren-src path-ren-dst)
                                    (make-create-diff path-cre t4 mode))
                      res1 (vcs-patch/apply-patch base-tree #(get blobs %) {:format :unified-diff :diff diff-str})
                      res2 (vcs-patch/apply-patch base-tree #(get blobs %)
                                                  {:format :unified-diff
                                                   :diff diff-str
                                                   :expected-result-tree-cid (:result-tree-cid res1)})
                      ;; Equivalent :edn-tree-v1 fast path must produce identical tree CID
                      res-edn (vcs-patch/apply-patch
                               base-tree
                               #(get blobs %)
                               {:format :edn-tree-v1
                                :ops [{:op :modify :path path-mod :content t1-new}
                                      {:op :delete :path path-del}
                                      {:op :rename :old-path path-ren-src :new-path path-ren-dst}
                                      {:op :create :path path-cre :content t4 :mode mode}]})]
                  (and (:ok? res1)
                       (:ok? res2)
                       (:ok? res-edn)
                       (= (:result-tree-cid res1) (:result-tree-cid res2) (:result-tree-cid res-edn))
                       (= (:result-tree-cid res1) (vcs-patch/compute-tree-cid (:tree res1)))
                       (= mode (get-in res1 [:tree :entries path-cre :mode]))
                       (nil? (get-in res1 [:tree :entries path-del]))
                       (nil? (get-in res1 [:tree :entries path-ren-src]))
                       (= (get-in base-tree [:entries path-ren-src :cid])
                          (get-in res1 [:tree :entries path-ren-dst :cid])))))
               :seed 20261219)]
      (is (:pass? res) (str "S-BIP052-R1 generative property failed: " (pr-str res)))))

  (testing "Path traversal, absolute, backslash, NUL, and invalid/octal/symlink modes fail closed"
    (doseq [bad-path ["" "/etc/passwd" "../secret" "a/../b" "a/./b" "a//b" "a\\b" "a\u0000b" "dir/"]]
      (is (false? (vcs-patch/valid-vcs-path? bad-path)) (str "Should reject path: " (pr-str bad-path))))
    (is (true? (vcs-patch/valid-vcs-path? "src/bitecho/vcs/patch.cljc")))
    (let [bad-tree-mode {:schema vcs-patch/tree-schema
                         :entries {"a.txt" {:cid (vcs-patch/blob-cid "hi") :mode 100644}}}
          bad-tree-symlink {:schema vcs-patch/tree-schema
                            :entries {"a.txt" {:cid (vcs-patch/blob-cid "hi") :mode "120000"}}}
          bad-tree-extra {:schema vcs-patch/tree-schema
                          :entries {}
                          :extra-key :not-allowed}]
      (is (= :vcs-invalid-mode (:error (vcs-patch/validate-tree bad-tree-mode))))
      (is (= :vcs-invalid-mode (:error (vcs-patch/validate-tree bad-tree-symlink))))
      (is (= :vcs-invalid-tree-schema (:error (vcs-patch/validate-tree bad-tree-extra))))))

  (testing "Duplicate/conflicting ops, create-existing, delete-missing, rename-onto-existing, blob CID tamper, CRLF, binary, conflict, hash mismatch, and caps"
    (let [{:keys [entries blobs]} (make-blob-store {"a.txt" "hello\n" "b.txt" "world\n"})
          base-tree (make-tree entries)
          lookup #(get blobs %)]
      ;; Conflicting duplicate ops in single patch
      (let [dup-diff (str (make-replace-diff "a.txt" "hello\n" "x\n")
                          (make-replace-diff "a.txt" "hello\n" "y\n"))
            r (vcs-patch/apply-patch base-tree lookup {:format :unified-diff :diff dup-diff})]
        (is (false? (:ok? r)))
        (is (= :vcs-conflicting-patch-ops (:error r))))
      ;; Create existing path
      (let [r (vcs-patch/apply-patch base-tree lookup {:format :unified-diff :diff (make-create-diff "a.txt" "dup\n" "100644")})]
        (is (= :vcs-create-existing-path (:error r))))
      ;; Delete missing path
      (let [r (vcs-patch/apply-patch base-tree lookup {:format :unified-diff :diff (make-delete-diff "missing.txt" "x\n")})]
        (is (= :vcs-delete-missing-path (:error r))))
      ;; Rename onto existing path
      (let [r (vcs-patch/apply-patch base-tree lookup {:format :unified-diff :diff (make-rename-diff "a.txt" "b.txt")})]
        (is (= :vcs-rename-target-exists (:error r))))
      ;; Base blob CID tamper
      (let [tampered-lookup (fn [_cid] (fressian/utf8->bytes "tampered\n"))
            r (vcs-patch/apply-patch base-tree tampered-lookup {:format :unified-diff :diff (make-replace-diff "a.txt" "hello\n" "x\n")})]
        (is (= :vcs-base-blob-cid-mismatch (:error r))))
      ;; CRLF rejected
      (let [crlf-diff (str/replace (make-replace-diff "a.txt" "hello\n" "x\n") "\n" "\r\n")
            r (vcs-patch/apply-patch base-tree lookup {:format :unified-diff :diff crlf-diff})]
        (is (= :vcs-crlf-not-supported (:error r))))
      ;; Binary patch rejected
      (let [r (vcs-patch/parse-unified-diff "diff --git a/a.bin b/a.bin\nBinary files a/a.bin and b/a.bin differ\n")]
        (is (= :vcs-binary-or-non-utf8-not-supported (:error r))))
      ;; Bad hunk context -> conflict
      (let [r (vcs-patch/apply-patch base-tree lookup {:format :unified-diff :diff (make-replace-diff "a.txt" "WRONG\n" "x\n")})]
        (is (= :vcs-patch-conflict (:error r))))
      ;; Tampered expected CID -> hash mismatch
      (let [r (vcs-patch/apply-patch base-tree lookup
                                     {:format :unified-diff
                                      :diff (make-replace-diff "a.txt" "hello\n" "x\n")
                                      :expected-result-tree-cid (apply str (repeat 64 "0"))})]
        (is (= :vcs-tree-hash-mismatch (:error r))))
      ;; Entry count cap (Prism L3)
      (let [r (vcs-patch/apply-patch base-tree lookup
                                     {:format :unified-diff :diff (make-create-diff "c.txt" "hi\n" "100644")}
                                     {:max-tree-entries 2})]
        (is (= :vcs-tree-too-large (:error r))))
      ;; Max patch bytes cap
      (let [r (vcs-patch/parse-unified-diff (make-create-diff "c.txt" "hello world\n" "100644")
                                            {:max-patch-bytes 16})]
        (is (= :vcs-patch-too-large (:error r))))
      ;; L1: :edn-tree-v1 nil/non-string/non-bytes :content fails closed
      (let [r-cre (vcs-patch/apply-patch base-tree lookup
                                         {:format :edn-tree-v1
                                          :ops [{:op :create :path "bad.txt" :content nil}]})
            r-mod (vcs-patch/apply-patch base-tree lookup
                                         {:format :edn-tree-v1
                                          :ops [{:op :modify :path "a.txt" :content 12345}]})]
        (is (= :vcs-invalid-diff (:error r-cre)))
        (is (= :vcs-invalid-diff (:error r-mod)))))))

;; =============================================================================
;; S-BIP052-R2 & S-BIP052-R3: Stateful gate-step Model, Replay & W4_MS Rollback
;; =============================================================================

(defn- make-seat-keys []
  (let [kps (vec (repeatedly 6 crypto/generate-keypair))]
    (mapv (fn [kp]
            {:sk (:private-key kp)
             :pk (circle/normalize-spki-pubkey (:public-key kp))})
          kps)))

(defn- make-genesis-config [seats]
  (let [active (mapv :pk (subvec seats 0 4))
        w4 (mapv :pk (subvec seats 0 3))
        cfg {:schema "bitecho.vcs.gate-config/v1"
             :config-seq 1
             :active-signers active
             :w4-ms-signers w4
             :revoked-signers []
             :gated-paths ["vcs/bitecho/heads/main"]
             :lkg-targets {"vcs/bitecho/heads/main" [(vcs-patch/blob-cid "lkg-anchor-0")]}}]
    (assoc cfg :config-cid (circle/vcs-gate-config-cid cfg))))

(defn- sign-advance
  [signers {:keys [repo pointer-path seq target-cid config-cid receipt-id simulation?]}]
  (let [payload (circle/vcs-gate-signing-payload
                 {:repo repo
                  :pointer-path pointer-path
                  :seq seq
                  :target-cid target-cid
                  :config-cid config-cid
                  :receipt-id receipt-id})
        sigs (into {}
                   (map (fn [{:keys [pk sk]}]
                          [pk (crypto/sign-canonical sk payload)]))
                   signers)]
    {:simulation? (boolean simulation?)
     :signers (mapv :pk signers)
     :signatures sigs
     :config-cid config-cid
     :target-cid target-cid
     :receipt-id receipt-id}))

(defn- sign-rollback
  [signers {:keys [repo pointer-path seq rollback-target-cid config-cid receipt-id simulation?]}]
  (let [payload (circle/vcs-gate-rollback-signing-payload
                 {:repo repo
                  :pointer-path pointer-path
                  :seq seq
                  :rollback-target-cid rollback-target-cid
                  :config-cid config-cid
                  :receipt-id receipt-id})
        sigs (into {}
                   (map (fn [{:keys [pk sk]}]
                          [pk (crypto/sign-canonical sk payload)]))
                   signers)]
    {:simulation? (boolean simulation?)
     :signers (mapv :pk signers)
     :signatures sigs
     :config-cid config-cid
     :rollback-target-cid rollback-target-cid
     :receipt-id receipt-id}))

(defn- diagnose-conserved? [s]
  (and (= (:dropped s) (get-in s [:diagnostics :total]))
       (= (:dropped s) (reduce + 0 (vals (get-in s [:diagnostics :by-code]))))))

(deftest test-s-bip052-r2-gate-step-command-sequence-and-persistence
  (let [seats (make-seat-keys)
        twin-seat (nth seats 5)
        genesis-cfg (make-genesis-config seats)
        genesis-cid (:config-cid genesis-cfg)
        repo "bitecho"
        main-path "vcs/bitecho/heads/main"
        ungated-path "notes/scratch"]

    (testing "Unsynced refusal across ALL paths (gated and ungated) + zero envelopes + diagnose conservation"
      (let [s0 (circle/init-gate-state {:genesis-gate-config-cid genesis-cid
                                        :advisory-twin-pubkeys #{(:pk twin-seat)}})
            [s1 fx1] (circle/gate-step s0 {:type :gate/advance-pointer
                                           :generation 1
                                           :repo repo
                                           :pointer-path main-path
                                           :seq 1
                                           :target-cid (vcs-patch/blob-cid "c1")})
            [s2 fx2] (circle/gate-step s1 {:type :gate/advance-pointer
                                           :generation 1
                                           :repo repo
                                           :pointer-path ungated-path
                                           :seq 1
                                           :target-cid (vcs-patch/blob-cid "u1")})]
        (is (= :unsynced (:phase s2)))
        (is (empty? (get-in s2 [:record-table :records])))
        (is (= :gate-config-unsynced (:code (first fx1))))
        (is (= :gate-config-unsynced (:code (first fx2))))
        (is (= 2 (:dropped s2)))
        (is (diagnose-conserved? s2))))

    (testing "Stateful test.check command-sequence model + cold ledger-replay equivalence"
      (let [cmds-gen (gen/vector
                      (gen/elements [:sync-genesis
                                     :valid-advance
                                     :simulated-advance
                                     :cross-config-advance
                                     :replay-receipt
                                     :target-mismatch
                                     :insufficient-quorum
                                     :twin-signer
                                     :stale-gen
                                     :future-gen
                                     :valid-rollback
                                     :second-rollback-cap
                                     :unratified-rollback])
                      8 24)
            res (tc/quick-check
                 30
                 (prop/for-all
                  [cmds cmds-gen]
                  (let [init-s (circle/init-gate-state {:genesis-gate-config-cid genesis-cid
                                                        :advisory-twin-pubkeys #{(:pk twin-seat)}})
                        {:keys [state log ok?]}
                        (reduce
                         (fn [{:keys [state log ok? step-n last-receipt]} cmd]
                           (let [cur-seq (record/state-min-seq state "vcs/gate" main-path)
                                 next-seq (inc cur-seq)
                                 cid (vcs-patch/blob-cid (str "commit-" step-n))
                                 rid (str "rcpt-" step-n)
                                 cur-gen (:generation state)
                                 ev (case cmd
                                      :sync-genesis
                                      {:type :gate/sync-genesis-config
                                       :generation cur-gen
                                       :config genesis-cfg}

                                      :valid-advance
                                      {:type :gate/advance-pointer
                                       :generation cur-gen
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid
                                       :receipt (sign-advance (subvec seats 0 3)
                                                              {:repo repo :pointer-path main-path :seq next-seq
                                                               :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false})}

                                      :simulated-advance
                                      {:type :gate/advance-pointer
                                       :generation cur-gen
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid
                                       :receipt (sign-advance (subvec seats 0 3)
                                                              {:repo repo :pointer-path main-path :seq next-seq
                                                               :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? true})}

                                      :cross-config-advance
                                      {:type :gate/advance-pointer
                                       :generation cur-gen
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid
                                       :receipt (sign-advance (subvec seats 0 3)
                                                              {:repo repo :pointer-path main-path :seq next-seq
                                                               :target-cid cid :config-cid (apply str (repeat 64 "a")) :receipt-id rid :simulation? false})}

                                      :replay-receipt
                                      {:type :gate/advance-pointer
                                       :generation cur-gen
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid
                                       :receipt (or last-receipt
                                                    (sign-advance (subvec seats 0 3)
                                                                  {:repo repo :pointer-path main-path :seq next-seq
                                                                   :target-cid cid :config-cid genesis-cid :receipt-id "missing" :simulation? false}))}

                                      :target-mismatch
                                      {:type :gate/advance-pointer
                                       :generation cur-gen
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid (vcs-patch/blob-cid (str "other-" step-n))
                                       :receipt (sign-advance (subvec seats 0 3)
                                                              {:repo repo :pointer-path main-path :seq next-seq
                                                               :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false})}

                                      :insufficient-quorum
                                      {:type :gate/advance-pointer
                                       :generation cur-gen
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid
                                       :receipt (sign-advance (subvec seats 0 2)
                                                              {:repo repo :pointer-path main-path :seq next-seq
                                                               :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false})}

                                      :twin-signer
                                      {:type :gate/advance-pointer
                                       :generation cur-gen
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid
                                       :receipt (sign-advance [(nth seats 0) (nth seats 1) twin-seat]
                                                              {:repo repo :pointer-path main-path :seq next-seq
                                                               :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false})}

                                      :stale-gen
                                      {:type :gate/advance-pointer
                                       :generation 0
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid}

                                      :future-gen
                                      {:type :gate/advance-pointer
                                       :generation (inc cur-gen)
                                       :repo repo
                                       :pointer-path main-path
                                       :seq next-seq
                                       :target-cid cid}

                                      :valid-rollback
                                      (let [target (first (get-in state [:ratified-targets main-path]))
                                            rb-cid (or target (vcs-patch/blob-cid "lkg-anchor-0"))]
                                        {:type :gate/rollback-pointer
                                         :generation cur-gen
                                         :repo repo
                                         :pointer-path main-path
                                         :seq next-seq
                                         :rollback-target-cid rb-cid
                                         :receipt (sign-rollback (subvec seats 0 2)
                                                                 {:repo repo :pointer-path main-path :seq next-seq
                                                                  :rollback-target-cid rb-cid :config-cid genesis-cid :receipt-id rid :simulation? false})})

                                      :second-rollback-cap
                                      (let [rb-cid (vcs-patch/blob-cid "lkg-anchor-0")]
                                        {:type :gate/rollback-pointer
                                         :generation cur-gen
                                         :repo repo
                                         :pointer-path main-path
                                         :seq next-seq
                                         :rollback-target-cid rb-cid
                                         :receipt (sign-rollback (subvec seats 0 2)
                                                                 {:repo repo :pointer-path main-path :seq next-seq
                                                                  :rollback-target-cid rb-cid :config-cid genesis-cid :receipt-id rid :simulation? false})})

                                      :unratified-rollback
                                      (let [rb-cid (vcs-patch/blob-cid (str "unratified-" step-n))]
                                        {:type :gate/rollback-pointer
                                         :generation cur-gen
                                         :repo repo
                                         :pointer-path main-path
                                         :seq next-seq
                                         :rollback-target-cid rb-cid
                                         :receipt (sign-rollback (subvec seats 0 2)
                                                                 {:repo repo :pointer-path main-path :seq next-seq
                                                                  :rollback-target-cid rb-cid :config-cid genesis-cid :receipt-id rid :simulation? false})}))
                                 [s' fx] (circle/gate-step state ev)
                                 accepted? (= :accept-pointer-move (:op (first fx)))
                                 step-ok? (and (diagnose-conserved? s')
                                               (<= (:consecutive-unratified-rollbacks s') 1)
                                               ;; Unsynced phase must never accept any pointer move
                                               (if (not= :synced (:phase state))
                                                 (empty? (get-in s' [:record-table :records]))
                                                 true)
                                               ;; Stale/future gen must never mutate pointers
                                               (if (#{:stale-gen :future-gen} cmd)
                                                 (and (= (:record-table state) (:record-table s'))
                                                      (= :fx/diagnose (:fx/type (first fx))))
                                                 true))]
                             {:state s'
                              :log (conj log ev)
                              :ok? (and ok? step-ok?)
                              :step-n (inc step-n)
                              :last-receipt (if (and (= cmd :valid-advance) accepted?)
                                              (:receipt ev)
                                              last-receipt)}))
                         {:state init-s :log [] :ok? true :step-n 1 :last-receipt nil}
                         cmds)
                        ;; Cold ledger-replay equivalence
                        replayed (reduce (fn [st ev] (first (circle/gate-step st ev))) init-s log)]
                    (and ok?
                         (= state replayed))))
                 :seed 20261219)]
        (is (:pass? res) (str "S-BIP052-R2 command-sequence model failed: " (pr-str res)))))

    (testing "Persistence sanitizer contract (state.root preserves all required receipt fields; stripping fails closed)"
      (let [rcpt (assoc (sign-advance (subvec seats 0 3)
                                      {:repo repo :pointer-path main-path :seq 1
                                       :target-cid (vcs-patch/blob-cid "c1")
                                       :config-cid genesis-cid
                                       :receipt-id "rcpt-persist-1"
                                       :simulation? false})
                        :rollback-target-cid (vcs-patch/blob-cid "lkg-anchor-0"))
            root-res (circle/verify-gate-receipt-persistence-contract
                      rcpt
                      root/sanitize-state-root-for-persistence)
            stripped-res (circle/verify-gate-receipt-persistence-contract
                          rcpt
                          #(dissoc % :simulation? :config-cid))]
        (is (:ok? root-res))
        (is (false? (:ok? stripped-res)))
        (is (= :gate-receipt-fields-stripped (:error stripped-res)))
        (is (= :fx/diagnose (:fx/type (first (:effects stripped-res)))))))))

(deftest test-s-bip052-r3-w4ms-rollback-and-revoked-signer-protection
  (let [seats (make-seat-keys)
        genesis-cfg (make-genesis-config seats)
        genesis-cid (:config-cid genesis-cfg)
        repo "bitecho"
        main-path "vcs/bitecho/heads/main"
        lkg-anchor (vcs-patch/blob-cid "lkg-anchor-0")
        s0 (circle/init-gate-state {:genesis-gate-config-cid genesis-cid})
        [s1 _] (circle/gate-step s0 {:type :gate/sync-genesis-config :generation 1 :config genesis-cfg})
        ;; Normal advance to c1
        c1 (vcs-patch/blob-cid "commit-1")
        [s2 fx2] (circle/gate-step s1 {:type :gate/advance-pointer
                                       :generation 1
                                       :repo repo
                                       :pointer-path main-path
                                       :seq 1
                                       :target-cid c1
                                       :receipt (sign-advance (subvec seats 0 3)
                                                              {:repo repo :pointer-path main-path :seq 1
                                                               :target-cid c1 :config-cid genesis-cid :receipt-id "r1" :simulation? false})})]
    (is (= :accept-pointer-move (:op (first fx2))))
    (is (= c1 (:target (record/resolve-record (:record-table s2) "vcs/gate" main-path))))

    (testing "2-of-3 W4_MS rollback to post-compaction .lkg anchor succeeds, and 2nd consecutive rollback hits 1-rollback cap"
      (let [[s3 fx3] (circle/gate-step s2 {:type :gate/rollback-pointer
                                           :generation 1
                                           :repo repo
                                           :pointer-path main-path
                                           :seq 2
                                           :rollback-target-cid lkg-anchor
                                           :receipt (sign-rollback (subvec seats 0 2)
                                                                   {:repo repo :pointer-path main-path :seq 2
                                                                    :rollback-target-cid lkg-anchor :config-cid genesis-cid :receipt-id "rb1" :simulation? false})})
            [s4 fx4] (circle/gate-step s3 {:type :gate/rollback-pointer
                                           :generation 1
                                           :repo repo
                                           :pointer-path main-path
                                           :seq 3
                                           :rollback-target-cid c1
                                           :receipt (sign-rollback (subvec seats 0 2)
                                                                   {:repo repo :pointer-path main-path :seq 3
                                                                    :rollback-target-cid c1 :config-cid genesis-cid :receipt-id "rb2" :simulation? false})})
            ;; Stale pointer seq fails closed
            [s5 fx5] (circle/gate-step s2 {:type :gate/rollback-pointer
                                           :generation 1
                                           :repo repo
                                           :pointer-path main-path
                                           :seq 1
                                           :rollback-target-cid lkg-anchor
                                           :receipt (sign-rollback (subvec seats 0 2)
                                                                   {:repo repo :pointer-path main-path :seq 1
                                                                    :rollback-target-cid lkg-anchor :config-cid genesis-cid :receipt-id "rb-stale" :simulation? false})})]
        (is (= :accept-rollback-move (:op (first fx3))))
        (is (= lkg-anchor (:target (record/resolve-record (:record-table s3) "vcs/gate" main-path))))
        (is (= 1 (:consecutive-unratified-rollbacks s3)))
        (is (= :rollback-cap-exceeded (:code (first fx4))))
        (is (= :stale-pointer-seq (:code (first fx5))))
        (is (diagnose-conserved? s4))
        (is (diagnose-conserved? s5))
        ;; M1: ungated pointer advance MUST NOT reset :consecutive-unratified-rollbacks OR mint :ratified-targets
        (let [ung-cid (vcs-patch/blob-cid "note-1")
              [s-ung fx-ung] (circle/gate-step s3 {:type :gate/advance-pointer
                                                   :generation 1
                                                   :repo repo
                                                   :pointer-path "notes/scratch"
                                                   :seq 1
                                                   :target-cid ung-cid})
              [s-rb-still-capped fx-cap] (circle/gate-step
                                          s-ung
                                          {:type :gate/rollback-pointer
                                           :generation 1
                                           :repo repo
                                           :pointer-path main-path
                                           :seq 3
                                           :rollback-target-cid c1
                                           :receipt (sign-rollback (subvec seats 0 2)
                                                                   {:repo repo :pointer-path main-path :seq 3
                                                                    :rollback-target-cid c1 :config-cid genesis-cid :receipt-id "rb-after-ungated" :simulation? false})})
              ;; Rollback on ungated path after an ungated advance must refuse :unratified-rollback-target
              [s-ung-fresh _] (circle/gate-step s2 {:type :gate/advance-pointer
                                                    :generation 1
                                                    :repo repo
                                                    :pointer-path "notes/scratch"
                                                    :seq 1
                                                    :target-cid ung-cid})
              [s-ung-rb fx-ung-rb] (circle/gate-step
                                    s-ung-fresh
                                    {:type :gate/rollback-pointer
                                     :generation 1
                                     :repo repo
                                     :pointer-path "notes/scratch"
                                     :seq 2
                                     :rollback-target-cid ung-cid
                                     :receipt (sign-rollback (subvec seats 0 2)
                                                             {:repo repo :pointer-path "notes/scratch" :seq 2
                                                              :rollback-target-cid ung-cid :config-cid genesis-cid :receipt-id "rb-ungated-unratified" :simulation? false})})]
          (is (= :accept-pointer-move (:op (first fx-ung))))
          (is (= 1 (:consecutive-unratified-rollbacks s-ung)))
          (is (= (:ratified-targets s3) (:ratified-targets s-ung)))
          (is (= :rollback-cap-exceeded (:code (first fx-cap))))
          (is (= :unratified-rollback-target (:code (first fx-ung-rb))))
          (is (diagnose-conserved? s-rb-still-capped))
          (is (diagnose-conserved? s-ung-rb)))))

    (testing "Revoking a signer prevents config rollback reactivation, forged :target-config fails closed (H1), and revoked signer cannot sign W4_MS rollback"
      (let [revoked-seat (nth seats 0)
            rotated-cfg-base {:schema "bitecho.vcs.gate-config/v1"
                              :config-seq 2
                              :active-signers (mapv :pk (subvec seats 1 5))
                              :w4-ms-signers (mapv :pk (subvec seats 1 4))
                              :revoked-signers [(:pk revoked-seat)]
                              :gated-paths [main-path]
                              :lkg-targets {main-path [lkg-anchor genesis-cid]}}
            rotated-cfg (assoc rotated-cfg-base :config-cid (circle/vcs-gate-config-cid rotated-cfg-base))
            cfg-rcpt (sign-advance (subvec seats 0 3)
                                   {:repo repo :pointer-path "vcs/gate/config" :seq 2
                                    :target-cid (:config-cid rotated-cfg) :config-cid genesis-cid :receipt-id "cfg-rot-2" :simulation? false})
            [s-rot fx-rot] (circle/gate-step s2 {:type :gate/apply-config-update
                                                 :generation 1
                                                 :repo repo
                                                 :pointer-path "vcs/gate/config"
                                                 :config rotated-cfg
                                                 :receipt cfg-rcpt})
            ;; H1: Forged :target-config whose CID != rollback-target-cid fails closed
            [s-forged fx-forged] (circle/gate-step
                                  s-rot
                                  {:type :gate/rollback-pointer
                                   :generation 1
                                   :repo repo
                                   :pointer-path main-path
                                   :seq 2
                                   :rollback-target-cid lkg-anchor
                                   :target-config genesis-cfg
                                   :receipt (sign-rollback (subvec seats 1 3)
                                                           {:repo repo :pointer-path main-path :seq 2
                                                            :rollback-target-cid lkg-anchor :config-cid (:config-cid rotated-cfg)
                                                            :receipt-id "rb-forged-cfg" :simulation? false})})
            ;; Attempt to rollback to genesis-cfg (CID bound to genesis-cid) which contains revoked-seat
            [s-react fx-react] (circle/gate-step
                                s-rot
                                {:type :gate/rollback-pointer
                                 :generation 1
                                 :repo repo
                                 :pointer-path main-path
                                 :seq 2
                                 :rollback-target-cid genesis-cid
                                 :target-config genesis-cfg
                                 :receipt (sign-rollback (subvec seats 1 3)
                                                         {:repo repo :pointer-path main-path :seq 2
                                                          :rollback-target-cid genesis-cid :config-cid (:config-cid rotated-cfg)
                                                          :receipt-id "rb-reactivate" :simulation? false})})
            ;; H1: Config update with < 3 signers fails closed with :invalid-gate-config
            tiny-cfg-base {:schema "bitecho.vcs.gate-config/v1"
                           :config-seq 3
                           :active-signers (mapv :pk (subvec seats 1 3))
                           :w4-ms-signers (mapv :pk (subvec seats 1 3))
                           :revoked-signers [(:pk revoked-seat)]
                           :gated-paths [main-path]
                           :lkg-targets {main-path [lkg-anchor]}}
            tiny-cfg (assoc tiny-cfg-base :config-cid (circle/vcs-gate-config-cid tiny-cfg-base))
            [s-tiny fx-tiny] (circle/gate-step
                              s-rot
                              {:type :gate/apply-config-update
                               :generation 1
                               :repo repo
                               :pointer-path "vcs/gate/config"
                               :config tiny-cfg
                               :receipt (sign-advance (subvec seats 1 4)
                                                      {:repo repo :pointer-path "vcs/gate/config" :seq 3
                                                       :target-cid (:config-cid tiny-cfg) :config-cid (:config-cid rotated-cfg)
                                                       :receipt-id "cfg-tiny-3" :simulation? false})})
            ;; Attempt to sign W4_MS rollback using revoked-seat + 1 active seat (only 1 valid signer)
            [s-rev-sig fx-rev-sig] (circle/gate-step
                                    s-rot
                                    {:type :gate/rollback-pointer
                                     :generation 1
                                     :repo repo
                                     :pointer-path main-path
                                     :seq 2
                                     :rollback-target-cid lkg-anchor
                                     :receipt (sign-rollback [revoked-seat (nth seats 1)]
                                                             {:repo repo :pointer-path main-path :seq 2
                                                              :rollback-target-cid lkg-anchor :config-cid (:config-cid rotated-cfg)
                                                              :receipt-id "rb-revoked-sig" :simulation? false})})]
        (is (= :accept-config-update (:op (first fx-rot))))
        (is (contains? (:revoked-signers s-rot) (:pk revoked-seat)))
        (is (= :stage2-target-cid-mismatch (:code (first fx-forged))))
        (is (= :revoked-signer-reactivation-rejected (:code (first fx-react))))
        (is (= :invalid-gate-config (:code (first fx-tiny))))
        (is (= :insufficient-w4ms-quorum (:code (first fx-rev-sig))))
        (is (diagnose-conserved? s-forged))
        (is (diagnose-conserved? s-react))
        (is (diagnose-conserved? s-tiny))
        (is (diagnose-conserved? s-rev-sig))))))
