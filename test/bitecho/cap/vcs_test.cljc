(ns bitecho.cap.vcs-test
  "Canonical Layer-4 `bitecho.cap.vcs` test suite (BIP-082-W4a):
   - Pure unified-diff & `:edn-tree-v1` determinism, path/mode/CRLF/NUL hygiene.
   - Generative build -> decode -> patch -> checkout roundtrip & `kernel/handle-event` `:vcs/apply-patch`.
   - Stateful `circle/gate-step` command-sequence model, cold replay, persistence sanitizer, W4_MS rollback.
   - Pure checkout planning, materialization, ENOSPC fail-closed, `plan-export-git`, CLI flags/parser,
     remote mirror/fetch/apply async workflow, and OS filesystem E2E."
  (:require [bitecho.cap.vcs :as vcs]
            [bitecho.core.circle :as circle]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.conn :as light-rt]
            [bitecho.primitive.pointer :as record]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser-shell]
            #?(:clj [bitecho.shell.light-node :as jvm-shell]
               :cljs [bitecho.node-main :as node-main])
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.nio.charset StandardCharsets]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

(defn- make-test-identity [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (:public kp)
        sk (:private kp)]
    {:pubkey pk :privkey sk :privkey-bytes sk :pubkey-hex (fressian/bytes->hex pk)}))

#?(:clj
   (defn- delete-tree-rf! [^java.io.File root-dir]
     (when (and root-dir (.exists root-dir))
       (doseq [^java.io.File f (reverse (file-seq root-dir))]
         (.delete f)))))

(defn- make-tree [entries]
  (let [t {:schema vcs/tree-schema :entries entries}]
    (assoc t :tree-cid (vcs/compute-tree-cid t))))

(defn- make-blob-store [path->content]
  (reduce-kv (fn [{:keys [entries blobs]} path content]
               (let [b (if (string? content) (fressian/utf8->bytes content) content)
                     cid (vcs/blob-cid b)]
                 {:entries (assoc entries path {:cid cid :mode "100644"})
                  :blobs (assoc blobs cid b)}))
             {:entries {} :blobs {}}
             path->content))

(defn- gen-safe-path []
  (gen/fmap #(str/join "/" %) (gen/vector (gen/fmap #(str "f" %) (gen/choose 0 999)) 1 3)))

(defn- gen-file-text []
  (gen/fmap (fn [[lines trailing-nl?]]
              (if (empty? lines) "" (str (str/join "\n" lines) (when trailing-nl? "\n"))))
            (gen/tuple (gen/vector (gen/fmap #(str "line-" %) (gen/choose 0 9999)) 1 6) gen/boolean)))

(defn- split-diff-lines [text]
  (let [nl? (and (pos? (count text)) (str/ends-with? text "\n"))
        raw (if (empty? text) [] (str/split text #"\n" -1))]
    [(if nl? (vec (butlast raw)) (vec raw)) nl?]))

(defn- make-create-diff [path text mode]
  (let [[lines nl?] (split-diff-lines text)]
    (str "diff --git a/" path " b/" path "\nnew file mode " mode "\n--- /dev/null\n+++ b/" path
         "\n@@ -0,0 +1," (count lines) " @@\n" (str/join "\n" (map #(str "+" %) lines)) "\n"
         (when-not nl? "\\ No newline at end of file\n"))))

(defn- make-replace-diff [path old-text new-text]
  (let [[old-lines old-nl?] (split-diff-lines old-text)
        [new-lines new-nl?] (split-diff-lines new-text)]
    (str "diff --git a/" path " b/" path "\n--- a/" path "\n+++ b/" path
         "\n@@ -1," (count old-lines) " +1," (count new-lines) " @@\n"
         (str/join "\n" (map #(str "-" %) old-lines)) "\n"
         (when-not old-nl? "\\ No newline at end of file\n")
         (str/join "\n" (map #(str "+" %) new-lines)) "\n"
         (when-not new-nl? "\\ No newline at end of file\n"))))

(defn- make-delete-diff [path old-text]
  (let [[old-lines old-nl?] (split-diff-lines old-text)]
    (str "diff --git a/" path " b/" path "\ndeleted file mode 100644\n--- a/" path "\n+++ /dev/null"
         "\n@@ -1," (count old-lines) " +0,0 @@\n" (str/join "\n" (map #(str "-" %) old-lines)) "\n"
         (when-not old-nl? "\\ No newline at end of file\n"))))

(defn- make-rename-diff [old-path new-path]
  (str "diff --git a/" old-path " b/" new-path "\nrename from " old-path "\nrename to " new-path "\n"))

(defn- make-seat-keys []
  (mapv (fn [kp] {:sk (:private-key kp) :pk (circle/normalize-spki-pubkey (:public-key kp))})
        (repeatedly 6 crypto/generate-keypair)))

(defn- make-genesis-config [seats]
  (let [cfg {:schema "bitecho.vcs.gate-config/v1"
             :config-seq 1
             :active-signers (mapv :pk (subvec seats 0 4))
             :w4-ms-signers (mapv :pk (subvec seats 0 3))
             :signer-revocations []
             :gated-paths ["vcs/bitecho/heads/main"]
             :lkg-targets {"vcs/bitecho/heads/main" [(vcs/blob-cid "lkg-anchor-0")]}}]
    (assoc cfg :config-cid (circle/vcs-gate-config-cid cfg))))

(defn- sign-advance [signers {:keys [repo pointer-path seq target-cid config-cid receipt-id simulation?]}]
  (let [payload (circle/vcs-gate-signing-payload {:repo repo :pointer-path pointer-path :seq seq :target-cid target-cid :config-cid config-cid :receipt-id receipt-id})]
    {:simulation? (boolean simulation?)
     :signers (mapv :pk signers)
     :signatures (into {} (map (fn [{:keys [pk sk]}] [pk (crypto/sign-canonical sk payload)])) signers)
     :config-cid config-cid :target-cid target-cid :receipt-id receipt-id}))

(defn- sign-rollback [signers {:keys [repo pointer-path seq rollback-target-cid config-cid receipt-id simulation?]}]
  (let [payload (circle/vcs-gate-rollback-signing-payload {:repo repo :pointer-path pointer-path :seq seq :rollback-target-cid rollback-target-cid :config-cid config-cid :receipt-id receipt-id})]
    {:simulation? (boolean simulation?)
     :signers (mapv :pk signers)
     :signatures (into {} (map (fn [{:keys [pk sk]}] [pk (crypto/sign-canonical sk payload)])) signers)
     :config-cid config-cid :rollback-target-cid rollback-target-cid :receipt-id receipt-id}))

(defn- diagnose-conserved? [s]
  (and (= (:dropped s) (get-in s [:diagnostics :total]))
       (= (:dropped s) (reduce + 0 (vals (get-in s [:diagnostics :by-code]))))))

(defn- make-mem-fs [{:keys [free-bytes fail-enospc-on-path]}]
  (let [log (atom {:dirs [] :files {} :modes {}})]
    {:log log
     :fs-ops {:check-free-space! (fn [_dir needed]
                                   (if (and (some? free-bytes) (< (long free-bytes) (long needed)))
                                     {:ok? false :error :vcs-enospc :free-bytes free-bytes :needed-bytes needed}
                                     {:ok? true}))
              :mkdir! (fn [path mode] (swap! log update :dirs conj {:path path :mode mode}) {:ok? true})
              :write-file! (fn [path ba mode]
                             (if (and fail-enospc-on-path (str/ends-with? path fail-enospc-on-path))
                               {:ok? false :error :vcs-enospc :path path}
                               (do (swap! log #(-> % (assoc-in [:files path] ba) (assoc-in [:modes path] mode)))
                                   {:ok? true})))}}))

;; =============================================================================
;; 1. Generative Invariants (4 defspecs)
;; =============================================================================

(defspec ^{:doc "vcs unified-diff and :edn-tree-v1 produce identical deterministic tree CIDs across create/modify/delete/rename."}
  prop-vcs-patch-determinism-and-edn-parity 60
  (prop/for-all
   [p1 (gen-safe-path) p2 (gen-safe-path) p3 (gen-safe-path) p4 (gen-safe-path)
    t1 (gen-file-text) t1-new (gen-file-text) t2 (gen-file-text) t3 (gen-file-text) t4 (gen-file-text)
    mode (gen/elements ["100644" "100755"])]
   (let [path-mod (str "mod/" p1)
         path-del (str "del/" p2)
         path-ren-src (str "ren-a/" p3)
         path-ren-dst (str "ren-b/" p3)
         path-cre (str "cre/" p4)
         {:keys [entries blobs]} (make-blob-store {path-mod t1 path-del t2 path-ren-src t3})
         base-tree (make-tree entries)
         diff-str (str (make-replace-diff path-mod t1 t1-new)
                       (make-delete-diff path-del t2)
                       (make-rename-diff path-ren-src path-ren-dst)
                       (make-create-diff path-cre t4 mode))
         res1 (vcs/apply-patch base-tree #(get blobs %) {:format :unified-diff :diff diff-str})
         res2 (vcs/apply-patch base-tree #(get blobs %) {:format :unified-diff :diff diff-str :expected-result-tree-cid (:result-tree-cid res1)})
         res-edn (vcs/apply-patch base-tree #(get blobs %)
                                  {:format :edn-tree-v1
                                   :ops [{:op :modify :path path-mod :content t1-new}
                                         {:op :delete :path path-del}
                                         {:op :rename :old-path path-ren-src :new-path path-ren-dst}
                                         {:op :create :path path-cre :content t4 :mode mode}]})]
     (and (:ok? res1) (:ok? res2) (:ok? res-edn)
          (= (:result-tree-cid res1) (:result-tree-cid res2) (:result-tree-cid res-edn))
          (= (:result-tree-cid res1) (vcs/compute-tree-cid (:tree res1)))
          (= mode (get-in res1 [:tree :entries path-cre :mode]))
          (nil? (get-in res1 [:tree :entries path-del]))
          (nil? (get-in res1 [:tree :entries path-ren-src]))
          (= (get-in base-tree [:entries path-ren-src :cid]) (get-in res1 [:tree :entries path-ren-dst :cid]))))))

(defspec ^{:doc "BIP-082-W4a: Unified cap/vcs build -> decode -> kernel :vcs/apply-patch -> checkout roundtrip preserves byte-exact files & Rule 5 diagnostics."}
  prop-vcs-roundtrip-build-decode-patch-checkout 40
  (prop/for-all
   [p1 (gen-safe-path) p2 (gen-safe-path)
    t1 (gen-file-text) t2 (gen-file-text)
    mode (gen/elements ["100644" "100755"])
    bad-expected? gen/boolean]
   (let [path-a (str "a/" p1)
         path-b (str "b/" p2)
         built (vcs/build-vcs-tree-from-files [{:path path-a :bytes (fressian/utf8->bytes t1) :mode "100644"}])
         dec-tree (vcs/decode-and-validate-vcs-tree (:blob/bytes (:tree-blob built)))
         base-blobs (update-vals (:file-blobs built) :blob/bytes)
         exp-cid (when bad-expected? "0000000000000000000000000000000000000000000000000000000000000000")
         [st1 fx1] (kernel/handle-event {:vcs-blobs base-blobs}
                                        {:op :vcs/apply-patch
                                         :base-tree (:tree dec-tree)
                                         :patch {:format :edn-tree-v1
                                                 :expected-result-tree-cid exp-cid
                                                 :ops [{:op :create :path path-b :content t2 :mode mode}]}})]
     (if bad-expected?
       (and (some #(= :fx/diagnose (:fx/type %)) fx1)
            (nil? (:vcs-last-tree st1)))
       (let [merged-blobs (:vcs-blobs st1)
             plan (vcs/plan-checkout (:vcs-last-tree st1) #(get merged-blobs %))]
         (and (:ok? built) (:ok? dec-tree) (:ok? plan)
              (= 2 (count (:files plan)))
              (empty? (filter #(= :fx/diagnose (:fx/type %)) fx1))))))))

(defspec ^{:doc "Stateful circle/gate-step command-sequence model preserves diagnose conservation, 1-rollback cap & cold replay."}
  prop-vcs-gate-step-command-sequence-and-replay 30
  (prop/for-all
   [cmds (gen/vector (gen/elements [:sync-genesis :valid-advance :simulated-advance :cross-config-advance
                                    :replay-receipt :target-mismatch :insufficient-quorum :twin-signer
                                    :stale-gen :future-gen :valid-rollback :second-rollback-cap :unratified-rollback])
                     8 24)]
   (let [seats (make-seat-keys)
         twin-seat (nth seats 5)
         genesis-cfg (make-genesis-config seats)
         genesis-cid (:config-cid genesis-cfg)
         repo "bitecho"
         main-path "vcs/bitecho/heads/main"
         init-s (circle/init-gate-state {:genesis-gate-config-cid genesis-cid :advisory-twin-pubkeys #{(:pk twin-seat)}})
         {:keys [state log ok?]}
         (reduce
          (fn [{:keys [state log ok? step-n last-receipt]} cmd]
            (let [next-seq (inc (record/state-min-seq state "vcs/gate" main-path))
                  cid (vcs/blob-cid (str "commit-" step-n))
                  rid (str "rcpt-" step-n)
                  cur-gen (:generation state)
                  adv-base {:type :gate/advance-pointer :generation cur-gen :repo repo :pointer-path main-path :seq next-seq :target-cid cid}
                  ev (case cmd
                       :sync-genesis {:type :gate/sync-genesis-config :generation cur-gen :config genesis-cfg}
                       :valid-advance (assoc adv-base :receipt (sign-advance (subvec seats 0 3) {:repo repo :pointer-path main-path :seq next-seq :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false}))
                       :simulated-advance (assoc adv-base :receipt (sign-advance (subvec seats 0 3) {:repo repo :pointer-path main-path :seq next-seq :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? true}))
                       :cross-config-advance (assoc adv-base :receipt (sign-advance (subvec seats 0 3) {:repo repo :pointer-path main-path :seq next-seq :target-cid cid :config-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :receipt-id rid :simulation? false}))
                       :replay-receipt (assoc adv-base :receipt (or last-receipt (sign-advance (subvec seats 0 3) {:repo repo :pointer-path main-path :seq next-seq :target-cid cid :config-cid genesis-cid :receipt-id "missing" :simulation? false})))
                       :target-mismatch (assoc adv-base :target-cid (vcs/blob-cid (str "other-" step-n)) :receipt (sign-advance (subvec seats 0 3) {:repo repo :pointer-path main-path :seq next-seq :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false}))
                       :insufficient-quorum (assoc adv-base :receipt (sign-advance (subvec seats 0 2) {:repo repo :pointer-path main-path :seq next-seq :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false}))
                       :twin-signer (assoc adv-base :receipt (sign-advance [(nth seats 0) (nth seats 1) twin-seat] {:repo repo :pointer-path main-path :seq next-seq :target-cid cid :config-cid genesis-cid :receipt-id rid :simulation? false}))
                       :stale-gen (assoc adv-base :generation 0)
                       :future-gen (assoc adv-base :generation (inc cur-gen))
                       :valid-rollback (let [rb-cid (or (first (get-in state [:ratified-targets main-path])) (vcs/blob-cid "lkg-anchor-0"))]
                                         {:type :gate/rollback-pointer :generation cur-gen :repo repo :pointer-path main-path :seq next-seq :rollback-target-cid rb-cid
                                          :receipt (sign-rollback (subvec seats 0 2) {:repo repo :pointer-path main-path :seq next-seq :rollback-target-cid rb-cid :config-cid genesis-cid :receipt-id rid :simulation? false})})
                       :second-rollback-cap (let [rb-cid (vcs/blob-cid "lkg-anchor-0")]
                                              {:type :gate/rollback-pointer :generation cur-gen :repo repo :pointer-path main-path :seq next-seq :rollback-target-cid rb-cid
                                               :receipt (sign-rollback (subvec seats 0 2) {:repo repo :pointer-path main-path :seq next-seq :rollback-target-cid rb-cid :config-cid genesis-cid :receipt-id rid :simulation? false})})
                       :unratified-rollback (let [rb-cid (vcs/blob-cid (str "unratified-" step-n))]
                                              {:type :gate/rollback-pointer :generation cur-gen :repo repo :pointer-path main-path :seq next-seq :rollback-target-cid rb-cid
                                               :receipt (sign-rollback (subvec seats 0 2) {:repo repo :pointer-path main-path :seq next-seq :rollback-target-cid rb-cid :config-cid genesis-cid :receipt-id rid :simulation? false})}))
                  [s' fx] (circle/gate-step state ev)
                  step-ok? (and (diagnose-conserved? s')
                                (<= (:consecutive-unratified-rollbacks s') 1)
                                (if (not= :synced (:phase state)) (empty? (get-in s' [:record-table :records])) true)
                                (if (#{:stale-gen :future-gen} cmd)
                                  (and (= (:record-table state) (:record-table s')) (= :fx/diagnose (:fx/type (first fx))))
                                  true))]
              {:state s' :log (conj log ev) :ok? (and ok? step-ok?) :step-n (inc step-n)
               :last-receipt (if (and (= cmd :valid-advance) (= :accept-pointer-move (:kind (first fx)))) (:receipt ev) last-receipt)}))
          {:state init-s :log [] :ok? true :step-n 1 :last-receipt nil}
          cmds)]
     (and ok? (= state (reduce (fn [st ev] (first (circle/gate-step st ev))) init-s log))))))

(defspec ^{:doc "vcs plan-checkout, materialize-checkout! (0700 dir, exact file modes) and plan-export-git preserve tree invariants."}
  prop-vcs-checkout-materialize-and-export-git 50
  (prop/for-all
   [items (gen/vector (gen/tuple (gen/fmap #(str/join "/" %) (gen/vector (gen/fmap #(str "p" %) (gen/choose 0 99)) 1 3))
                                 (gen/fmap #(str "body-" % "\n") (gen/choose 0 9999))
                                 (gen/elements ["100644" "100755"])) 1 6)]
   (let [{:keys [entries blobs]}
         (reduce (fn [acc [p text mode]]
                   (let [ba (fressian/utf8->bytes text)
                         cid (vcs/blob-cid ba)]
                     (-> acc (assoc-in [:entries p] {:cid cid :mode mode}) (assoc-in [:blobs cid] ba))))
                 {:entries {} :blobs {}} items)
         tree (make-tree entries)
         tcid (:tree-cid tree)
         plan (vcs/plan-checkout tree #(get blobs %) {:expected-tree-cid tcid})
         {:keys [log fs-ops]} (make-mem-fs {:free-bytes (* 10 1024 1024)})
         mat (vcs/materialize-checkout! plan "/tmp/sandbox-ws" fs-ops)
         git-exp (vcs/plan-export-git tree #(get blobs %) {:branch "main" :commit-message "wave2" :timestamp-sec 1700000000})
         st @log]
     (and (:ok? plan) (= tcid (:tree-cid plan)) (= (count entries) (count (:files plan)))
          (:ok? mat) (= "0700" (:mode (first (:dirs st))))
          (every? (fn [[p {:keys [mode]}]] (= mode (get-in st [:modes (str "/tmp/sandbox-ws/" p)]))) entries)
          (:ok? git-exp) (str/includes? (:stream git-exp) "commit refs/heads/main\n")))))

;; =============================================================================
;; 2. VCS Patch Hygiene, Gate Rollback, Revocation & Persistence Sanitizers
;; =============================================================================

(deftest vcs-patch-hygiene-and-gate-rollback-test
  (testing "Path traversal, mode/schema/conflict/CRLF/binary/CID/cap rejections for unified-diff & :edn-tree-v1"
    (doseq [bad-path ["" "/etc/passwd" "../secret" "a/../b" "a/./b" "a//b" "a\\b" "a\u0000b" "dir/"]]
      (is (false? (vcs/valid-vcs-path? bad-path))))
    (is (and (true? (vcs/valid-vcs-path? "src/bitecho/cap/vcs.cljc"))
             (= :vcs-invalid-mode (:error (vcs/validate-tree {:schema vcs/tree-schema :entries {"a.txt" {:cid (vcs/blob-cid "hi") :mode 100644}}})))
             (= :vcs-invalid-mode (:error (vcs/validate-tree {:schema vcs/tree-schema :entries {"a.txt" {:cid (vcs/blob-cid "hi") :mode "120000"}}})))
             (= :vcs-invalid-tree-schema (:error (vcs/validate-tree {:schema vcs/tree-schema :entries {} :extra-key :not-allowed})))))
    (let [{:keys [entries blobs]} (make-blob-store {"a.txt" "hello\n" "b.txt" "world\n"})
          base-tree (make-tree entries)
          lookup #(get blobs %)
          nul-bytes (fressian/utf8->bytes "abc\u0000def")]
      (is (and (= :vcs-binary-or-non-utf8-not-supported (:error (vcs/parse-unified-diff "diff --git a/a.bin b/a.bin\nBinary files a/a.bin and b/a.bin differ\n")))
               (= :vcs-patch-too-large (:error (vcs/parse-unified-diff (make-create-diff "c.txt" "hello world\n" "100644") {:max-patch-bytes 16})))
               (= :vcs-base-blob-cid-mismatch (:error (vcs/apply-patch base-tree (fn [_] (fressian/utf8->bytes "tampered\n")) {:format :unified-diff :diff (make-replace-diff "a.txt" "hello\n" "x\n")})))
               (= :vcs-tree-too-large (:error (vcs/apply-patch base-tree lookup {:format :unified-diff :diff (make-create-diff "c.txt" "hi\n" "100644")} {:max-tree-entries 2})))
               (every? (fn [[spec exp]] (= exp (:error (vcs/apply-patch base-tree lookup spec))))
                       [[{:format :unified-diff :diff (str (make-replace-diff "a.txt" "hello\n" "x\n") (make-replace-diff "a.txt" "hello\n" "y\n"))} :vcs-conflicting-patch-ops]
                        [{:format :unified-diff :diff (make-create-diff "a.txt" "dup\n" "100644")} :vcs-create-existing-path]
                        [{:format :unified-diff :diff (make-delete-diff "missing.txt" "x\n")} :vcs-delete-missing-path]
                        [{:format :unified-diff :diff (make-rename-diff "a.txt" "b.txt")} :vcs-rename-target-exists]
                        [{:format :unified-diff :diff (str/replace (make-replace-diff "a.txt" "hello\n" "x\n") "\n" "\r\n")} :vcs-crlf-not-supported]
                        [{:format :unified-diff :diff (make-replace-diff "a.txt" "WRONG\n" "x\n")} :vcs-patch-conflict]
                        [{:format :unified-diff :diff (make-replace-diff "a.txt" "hello\n" "x\n") :expected-result-tree-cid (apply str (repeat 64 "0"))} :vcs-tree-hash-mismatch]
                        [{:format :edn-tree-v1 :ops [{:op :create :path "bad.txt" :content nil}]} :vcs-invalid-diff]
                        [{:format :edn-tree-v1 :ops [{:op :modify :path "a.txt" :content 12345}]} :vcs-invalid-diff]
                        [{:format :edn-tree-v1 :ops [{:op :create :path "c.txt" :content "a\r\nb"}]} :vcs-crlf-not-supported]
                        [{:format :edn-tree-v1 :ops [{:op :modify :path "a.txt" :content "a\r\nb"}]} :vcs-crlf-not-supported]
                        [{:format :edn-tree-v1 :ops [{:op :create :path "c.bin" :content nul-bytes}]} :vcs-binary-or-non-utf8-not-supported]
                        [{:format :edn-tree-v1 :ops [{:op :modify :path "a.txt" :content nul-bytes}]} :vcs-binary-or-non-utf8-not-supported]])))))

  (testing "Unsynced refusal, persistence sanitizer contract, W4_MS rollback & revoked-signer protection"
    (let [seats (make-seat-keys)
          twin-seat (nth seats 5)
          genesis-cfg (make-genesis-config seats)
          genesis-cid (:config-cid genesis-cfg)
          repo "bitecho"
          main-path "vcs/bitecho/heads/main"
          lkg-anchor (vcs/blob-cid "lkg-anchor-0")
          s0 (circle/init-gate-state {:genesis-gate-config-cid genesis-cid :advisory-twin-pubkeys #{(:pk twin-seat)}})
          [su1 fxu1] (circle/gate-step s0 {:type :gate/advance-pointer :generation 1 :repo repo :pointer-path main-path :seq 1 :target-cid (vcs/blob-cid "c1")})
          [su2 fxu2] (circle/gate-step su1 {:type :gate/advance-pointer :generation 1 :repo repo :pointer-path "notes/scratch" :seq 1 :target-cid (vcs/blob-cid "u1")})
          [s1 _] (circle/gate-step s0 {:type :gate/sync-genesis-config :generation 1 :config genesis-cfg})
          c1 (vcs/blob-cid "commit-1")
          rcpt1 (assoc (sign-advance (subvec seats 0 3) {:repo repo :pointer-path main-path :seq 1 :target-cid c1 :config-cid genesis-cid :receipt-id "r1" :simulation? false}) :rollback-target-cid lkg-anchor)
          [s2 fx2] (circle/gate-step s1 {:type :gate/advance-pointer :generation 1 :repo repo :pointer-path main-path :seq 1 :target-cid c1 :receipt rcpt1})
          [s3 fx3] (circle/gate-step s2 {:type :gate/rollback-pointer :generation 1 :repo repo :pointer-path main-path :seq 2 :rollback-target-cid lkg-anchor :receipt (sign-rollback (subvec seats 0 2) {:repo repo :pointer-path main-path :seq 2 :rollback-target-cid lkg-anchor :config-cid genesis-cid :receipt-id "rb1" :simulation? false})})
          [s4 fx4] (circle/gate-step s3 {:type :gate/rollback-pointer :generation 1 :repo repo :pointer-path main-path :seq 3 :rollback-target-cid c1 :receipt (sign-rollback (subvec seats 0 2) {:repo repo :pointer-path main-path :seq 3 :rollback-target-cid c1 :config-cid genesis-cid :receipt-id "rb2" :simulation? false})})
          [s5 fx5] (circle/gate-step s2 {:type :gate/rollback-pointer :generation 1 :repo repo :pointer-path main-path :seq 1 :rollback-target-cid lkg-anchor :receipt (sign-rollback (subvec seats 0 2) {:repo repo :pointer-path main-path :seq 1 :rollback-target-cid lkg-anchor :config-cid genesis-cid :receipt-id "rb-stale" :simulation? false})})
          revoked-seat (nth seats 0)
          rotated-base {:schema "bitecho.vcs.gate-config/v1" :config-seq 2 :active-signers (mapv :pk (subvec seats 1 5)) :w4-ms-signers (mapv :pk (subvec seats 1 4)) :signer-revocations [(:pk revoked-seat)] :gated-paths [main-path] :lkg-targets {main-path [lkg-anchor genesis-cid]}}
          rotated-cfg (assoc rotated-base :config-cid (circle/vcs-gate-config-cid rotated-base))
          [s-rot fx-rot] (circle/gate-step s2 {:type :gate/apply-config-update :generation 1 :repo repo :pointer-path "vcs/gate/config" :config rotated-cfg :receipt (sign-advance (subvec seats 0 3) {:repo repo :pointer-path "vcs/gate/config" :seq 2 :target-cid (:config-cid rotated-cfg) :config-cid genesis-cid :receipt-id "cfg-rot-2" :simulation? false})})]
      (is (and (= [:unsynced :gate-config-unsynced :gate-config-unsynced 2] [(:phase su2) (:code (first fxu1)) (:code (first fxu2)) (:dropped su2)])
               (diagnose-conserved? su2)
               (:ok? (circle/verify-gate-receipt-persistence-contract rcpt1 kernel/sanitize-state-root-for-persistence))
               (:ok? (circle/verify-gate-receipt-persistence-contract rcpt1 browser-shell/sanitize-state-for-persistence))
               (= :accept-pointer-move (:kind (first fx2)))
               (= c1 (:target (record/resolve-record (:record-table s2) "vcs/gate" main-path)))
               (= [:accept-rollback-move lkg-anchor 1 :rollback-cap-exceeded :stale-pointer-seq]
                  [(:kind (first fx3)) (:target (record/resolve-record (:record-table s3) "vcs/gate" main-path)) (:consecutive-unratified-rollbacks s3) (:code (first fx4)) (:code (first fx5))])
               (= :accept-config-update (:kind (first fx-rot)))
               (contains? (:signer-revocations s-rot) (:pk revoked-seat))
               (every? diagnose-conserved? [s4 s5 s-rot]))))))

;; =============================================================================
;; 3. Checkout Safety, CLI Flags, Parser & Hub Wiring
;; =============================================================================

(deftest vcs-checkout-cli-flags-parser-and-hub-wiring-test
  (testing "Rule 6 CLI flag parity, parse-vcs-ctl-command, tree encoding & patch target planner"
    (doseq [flag ["--tree-cid" "--out-dir" "--max-checkout-bytes"
                  "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid"]]
      (is (and (contains? schema/value-taking-cli-flags flag)
               (some #(= flag (:flag %)) schema/flag-registry)
               (contains? (set schema/known-command-flags) flag)
               (contains? schema/ctl-allowed-flags-set flag)))
      (is (true? (:ok? (schema/validate-cli-flags "ctl" [flag "--- a/x.txt"] schema/ctl-allowed-flags-set)))))
    (is (contains? schema/all-recognized-cli-verbs-set "vcs"))
    (let [cid-a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          cid-b "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          diff-str "--- a/src/app.txt\n+++ b/src/app.txt\n@@ -1 +1 @@\n-old\n+new\n"
          p-fetch (vcs/parse-vcs-ctl-command ["vcs" "fetch" "--tree-cid" cid-a "--subnet-id" "bitecho.org/dev"])
          p-import (vcs/parse-vcs-ctl-command ["vcs" "import" "--in-dir" "/tmp/repo" "--subnet-id" "bitecho.org/dev" "--path" "/vcs/app/main" "--seq" "2" "--burn" "10"])
          p-apply (vcs/parse-vcs-ctl-command ["vcs" "apply" "--base-tree-cid" cid-a "--patch" diff-str "--expected-result-tree-cid" cid-b "--local-only"])
          cm-apply (schema/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" cid-a "--patch" diff-str "--subnet-id" "bitecho.org/dev"])
          p-chk (vcs/parse-vcs-ctl-command ["vcs" "checkout" "--tree-cid" cid-a "--out-dir" "/tmp/out" "--max-checkout-bytes" "1048576"])
          p-pos (vcs/parse-vcs-ctl-command ["vcs" "checkout" cid-a "/tmp/out"])
          p-git (vcs/parse-vcs-ctl-command ["vcs" "export-git" "--tree-cid" cid-a "--out" "/tmp/out.fi"])
          hp (schema/public-help-payload "vcs")
          a-bs (fressian/utf8->bytes "alpha\n")
          b-bs (fressian/utf8->bytes "beta\n")
          c-bs (fressian/utf8->bytes "untouched\n")
          built (vcs/build-vcs-tree-from-files [{:path "z/untouched.txt" :bytes c-bs :mode "100644"} {:path "a/one.txt" :bytes a-bs :mode "100644"} {:path "bin/run.sh" :bytes b-bs :mode "100755"}])
          decoded (vcs/decode-and-validate-vcs-tree (:blob/bytes (:tree-blob built)))
          plan (vcs/collect-patch-target-paths (:tree built) "--- a/a/one.txt\n+++ b/a/one.txt\n@@ -1 +1 @@\n-alpha\n+alpha2\n")]
      (is (and (= [:vcs/fetch cid-a "bitecho.org/dev"] [(:op p-fetch) (:tree-cid p-fetch) (:subnet-id p-fetch)])
               (= [:vcs/import "/tmp/repo" "vcs/app/main" 2 10] [(:op p-import) (:in-dir p-import) (:path p-import) (:seq p-import) (:burn p-import)])
               (= [:vcs/apply cid-a cid-b diff-str true] [(:op p-apply) (:base-tree-cid p-apply) (:expected-result-tree-cid p-apply) (:patch p-apply) (:local-only? p-apply)])
               (= diff-str (get cm-apply "patch") (:patch (vcs/parse-vcs-ctl-command (hub-ops/vcs-cmd-tokens cm-apply))))
               (true? (:vcs-verb? (light-rt/classify-command-execution "vcs" cm-apply {} nil)))
               (every? #(str/includes? (get hp "usage") %) ["import" "apply" "fetch"])
               (= [:vcs/checkout cid-a "/tmp/out" 1048576] [(:op p-chk) (:tree-cid p-chk) (:out-dir p-chk) (:max-checkout-bytes p-chk)])
               (= cid-a (:tree-cid p-pos))
               (= :vcs/export-git (:op p-git))
               (every? (fn [[argv exp]] (= exp (:error (vcs/parse-vcs-ctl-command argv))))
                       [[["vcs" "apply" "--base-tree-cid" cid-a] :vcs-invalid-patch-source]
                        [["vcs" "apply" "--base-tree-cid" cid-a "--patch" "x" "--patch-file" "/tmp/p"] :vcs-invalid-patch-source]
                        [["vcs" "import" "--in-dir" "/tmp/r" "--seq" "0"] :vcs-invalid-seq]
                        [["vcs" "import" "--in-dir" "/tmp/r" "--burn" "-1"] :vcs-invalid-burn]
                        [["vcs" "import" "--in-dir" "/tmp/r" "--path" "../secret"] :vcs-invalid-path]
                        [["vcs" "apply" "--base-tree-cid" cid-a "--patch" "--local-only"] :vcs-missing-flag-value]])
               (not-any? #(:ok? (vcs/parse-vcs-ctl-command %))
                         [["vcs" "checkout" "--tree-cid" cid-a "--out-dir" "/tmp/out" "--bogus" "1"]
                          ["vcs" "checkout" "--tree-cid" "not-a-cid" "--out-dir" "/tmp/out"]])
               (= [true 3 (:tree-cid built) true (:tree-cid built)] [(:ok? built) (:files-count built) (vcs/blob-cid (:blob/bytes (:tree-blob built))) (:ok? decoded) (:tree-cid decoded)])
               (= [[(vcs/blob-cid a-bs)] ["a/one.txt"]] [(:required-cids plan) (:touched-paths plan)])
               (= :vcs-invalid-path (:error (vcs/build-vcs-tree-from-files [{:path "../escape" :bytes a-bs :mode "100644"}])))
               (= :vcs-invalid-mode (:error (vcs/build-vcs-tree-from-files [{:path "a.txt" :bytes a-bs :mode "0777"}])))))
      (is (= :vcs-checkout-too-large (:error (vcs/build-vcs-tree-from-files [{:path "a.txt" :bytes a-bs :mode "100644"}] {:max-checkout-bytes 3}))))))

  (testing "Checkout caps, ENOSPC, plan revalidation, git-ref/header validation & hub-dispatch E2E"
    (let [ba (fressian/utf8->bytes "hello world\n")
          cid (vcs/blob-cid ba)
          tree (make-tree {"nested/dir/run.sh" {:cid cid :mode "100755"}})
          lookup (fn [c] (when (= c cid) ba))
          plan-ok (vcs/plan-checkout tree lookup)
          {:keys [log fs-ops]} (make-mem-fs {:free-bytes 4096})
          huge-val #?(:clj 99999999999999999999N :cljs 9007199254740992)
          bin-ba (fressian/utf8->bytes "abc\u0000def")
          bin-cid (vcs/blob-cid bin-ba)
          kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (or (:public-key kp) (:public kp)))
          priv-bytes (or (:private-key kp) (:private kp))
          tree-bytes (fressian/utf8->bytes (pr-str {:schema vcs/tree-schema :entries {"README.md" {:cid cid :mode "100644"}}}))
          tree-cid-hub (vcs/blob-cid tree-bytes)
          st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "bitecho.org/dev"})
                  (assoc-in [:artifact-blobs tree-cid-hub] {:blob/cid tree-cid-hub :blob/bytes tree-bytes})
                  (assoc-in [:artifact-blobs cid] {:blob/cid cid :blob/bytes ba}))
          written (atom {})
          sa (atom st0)
          cm-chk (schema/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" tree-cid-hub "--out-dir" "/tmp/vcs-out" "--max-checkout-bytes" "4096"])
          r-chk (hub-dispatch/handle-command st0 cm-chk priv-bytes "bitecho.org/dev")
          cm-git (schema/build-cmd-map "vcs" ["vcs" "export-git" "--tree-cid" tree-cid-hub "--out" "/tmp/vcs.fi"])
          r-git (hub-dispatch/handle-command st0 cm-git priv-bytes "bitecho.org/dev")
          out-git (ln-shared/maybe-write-artifact-out-file! "vcs" cm-git (hub-common/fx-reply r-git) sa {:write-bytes-atomic! (fn [p bs] (swap! written assoc p bs))})
          out-chk (ln-shared/maybe-write-artifact-out-file! "vcs" cm-chk (hub-common/fx-reply r-chk) sa {:materialize-vcs-checkout! (fn [pl dest] (swap! written assoc dest (count (:files pl))) {:ok? true :files-written (count (:files pl))})})]
      (is (and (= :vcs-checkout-too-large (:error (vcs/plan-checkout tree lookup {:max-checkout-bytes 4})))
               (= :vcs-blob-cid-mismatch (:error (vcs/plan-checkout tree (fn [_] (fressian/utf8->bytes "evil\n")))))
               (= :vcs-invalid-path (:error (vcs/plan-checkout {:schema vcs/tree-schema :entries {"../escape.sh" {:cid cid :mode "100644"}}} lookup)))
               (= :vcs-enospc (:error (vcs/materialize-checkout! plan-ok "/tmp/ws" (:fs-ops (make-mem-fs {:free-bytes 2})))))
               (= :vcs-enospc (:error (vcs/materialize-checkout! plan-ok "/tmp/ws" (:fs-ops (make-mem-fs {:free-bytes 1000 :fail-enospc-on-path "run.sh"})))))
               (= :vcs-invalid-checkout-cap (:error (vcs/plan-checkout tree lookup {:max-checkout-bytes nil})))
               (= :vcs-invalid-checkout-cap (:error (vcs/plan-checkout tree lookup {:max-checkout-bytes "bad"})))
               (= :vcs-invalid-checkout-cap (:error (vcs/plan-checkout tree lookup {:max-checkout-bytes huge-val})))
               (= :vcs-invalid-git-ref (:error (vcs/plan-export-git tree lookup {:branch "main\ndeleteall"})))
               (= :vcs-invalid-git-header (:error (vcs/plan-export-git tree lookup {:author-name "bad\nname"})))
               (= :vcs-invalid-git-header (:error (vcs/plan-export-git tree lookup {:timestamp-sec -1})))
               (= :vcs-invalid-git-header (:error (vcs/plan-export-git tree lookup {:timestamp-sec huge-val})))
               (= :vcs-binary-or-non-utf8-not-supported (:error (vcs/plan-export-git {:schema vcs/tree-schema :entries {"a.bin" {:cid bin-cid :mode "100644"}}} (fn [_] bin-ba))))))
      (doseq [bad-ref [".hidden" "a/.hidden" "refs.lock" "a/b.lock/c" "bad..ref"]]
        (is (= :vcs-invalid-git-ref (:error (vcs/plan-export-git tree lookup {:branch bad-ref})))))
      (is (and (:ok? (vcs/materialize-checkout! plan-ok "/tmp/ws" fs-ops))
               (some #(= "/tmp/ws/nested/dir" %) (mapv :path (:dirs @log)))
               (= :vcs-missing-free-space-check (:error (vcs/materialize-checkout! plan-ok "/tmp/ws" (dissoc fs-ops :check-free-space!))))
               (= :vcs-invalid-mode (:error (vcs/materialize-checkout! (assoc-in plan-ok [:files 0 :mode] "0777") "/tmp/ws" fs-ops)))
               (= :vcs-invalid-checkout-plan (:error (vcs/materialize-checkout! (assoc plan-ok :total-bytes 999) "/tmp/ws" fs-ops)))
               (true? (hub-common/fx-reply r-chk "ok"))
               (some #(= :vcs-materialize-checkout (:action %)) (:effects r-chk))
               (true? (hub-common/fx-reply r-git "ok"))
               (str/includes? (hub-common/fx-reply r-git "stream") "README.md")
               (= "vcs-unknown-subcommand" (hub-common/fx-reply (hub-dispatch/handle-command st0 (schema/build-cmd-map "vcs" ["vcs" "bogus" "--tree-cid" tree-cid-hub]) priv-bytes "bitecho.org/dev") "error"))
               (= "vcs-missing-tree-blob" (hub-common/fx-reply (hub-dispatch/handle-command (update st0 :artifact-blobs dissoc tree-cid-hub) cm-chk priv-bytes "bitecho.org/dev") "error"))))
      (is (= [true true nil true true 1] [(:ok? out-git) (contains? @written "/tmp/vcs.fi") (hub-common/fx-reply out-git "stream") (:ok? out-chk) (:applied? out-chk) (get @written "/tmp/vcs-out")])))))

;; =============================================================================
;; 4. Async Remote Mirror/Fetch/Apply, Storage-RPC Caps & OS Filesystem E2E
;; =============================================================================

(deftest vcs-async-remote-mirror-and-hardening-test
  (let [ident (make-test-identity "bip052-phase-a-sync-seed")
        remote-blobs (atom {}) remote-ptrs (atom {}) upload-log (atom []) fetch-log (atom [])
        disk-cache (atom {}) fail-on-cid (atom nil) tamper-cid (atom nil)
        file-a (fressian/utf8->bytes "hello\nworld\n")
        file-b (fressian/utf8->bytes "#!/bin/sh\necho ok\n")
        untouched-bytes (fressian/utf8->bytes "big untouched payload\n")
        scanned [{:path "README.md" :bytes file-a :mode "100644"}
                 {:path "bin/tool.sh" :bytes file-b :mode "100755"}
                 {:path "docs/keep.txt" :bytes untouched-bytes :mode "100644"}]
        make-vcs-io
        (fn [dir-entries]
          {:read-cache-blob! (fn [cid] (if-let [bs (get @disk-cache cid)] {:ok? true :bytes bs} {:ok? false}))
           :write-cache-blob! (fn [cid bs] (swap! disk-cache assoc cid bs) {:ok? true})
           :fetch-remote-blob! (fn [_urls cid _sub cb]
                                 (swap! fetch-log conj cid)
                                 (if-let [bs (get @remote-blobs cid)]
                                   (cb {:ok? true :bytes (if (= @tamper-cid cid) (fressian/utf8->bytes "TAMPERED") bs)})
                                   (cb {:ok? false :error-kw :vcs-missing-blob})))
           :put-remote-artifact! (fn [_rurl blob ptr sub _id _snap cb]
                                   (let [cid (:blob/cid blob)]
                                     (swap! upload-log conj {:cid cid :has-pointer? (some? ptr)})
                                     (if (and @fail-on-cid (= @fail-on-cid cid))
                                       (cb {:ok? false :status 503 :error "simulated-upload-failure"})
                                       (do (swap! remote-blobs assoc cid (:blob/bytes blob))
                                           (when ptr (swap! remote-ptrs assoc [sub (:pointer/path ptr)] ptr))
                                           (cb {:ok? true :endpoints ["https://relay.example"]})))))
           :fetch-remote-pointer-seq! (fn [_rurl sub p cb] (cb (or (get-in @remote-ptrs [[sub p] :pointer/seq]) 0)))
           :walk-import-dir! (fn [_dir _opts] {:ok? true :entries dir-entries})
           :read-patch-file! (fn [_p _cap] {:ok? true :diff "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n-hello\n+hi\n world\n"})})]
    (testing "Import fail-closed on mid-upload error, then full import -> selective apply -> tamper-checked fetch -> checkout"
      (reset! fail-on-cid (vcs/blob-cid file-b))
      (let [sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
            out (atom nil)]
        (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/demo/main"} sa ident "/tmp/fake/state.fressian" "https://relay.example/relay/v1" (make-vcs-io scanned) #(reset! out %))
        (is (and (false? (get (hub-common/fx-reply @out) "ok"))
                 (empty? @remote-ptrs)
                 (pos? (get-in @sa [:diagnostics :vcs-upload-failed] 0)))))
      (reset! fail-on-cid nil) (reset! remote-blobs {}) (reset! remote-ptrs {}) (reset! upload-log []) (reset! disk-cache {})
      (let [sa-pub (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
            imp-res (atom nil)]
        (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/demo/main"} sa-pub ident "/tmp/pub/state.fressian" "https://relay.example/relay/v1" (make-vcs-io scanned) #(reset! imp-res %))
        (let [t0-cid (get (hub-common/fx-reply @imp-res) "tree_cid")
              sa-dev (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
              app-res (atom nil)]
          (is (and (= [true "import" 3 4 true t0-cid 1] [(get (hub-common/fx-reply @imp-res) "ok") (get (hub-common/fx-reply @imp-res) "op") (get (hub-common/fx-reply @imp-res) "files_count") (get (hub-common/fx-reply @imp-res) "uploaded_blobs") (:has-pointer? (last @upload-log)) (:cid (last @upload-log)) (get-in @remote-ptrs [["bitecho.org/dev" "vcs/demo/main"] :pointer/seq])])
                   (every? false? (map :has-pointer? (butlast @upload-log)))
                   (empty? (get-in @imp-res [:state :artifact-blobs]))))
          (reset! disk-cache {}) (reset! fetch-log []) (reset! upload-log [])
          (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "apply" "base_tree_cid" t0-cid "patch" "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n-hello\n+hi\n world\n" "subnet_id" "bitecho.org/dev" "path" "vcs/demo/main"} sa-dev ident "/tmp/dev/state.fressian" "https://relay.example/relay/v1" (make-vcs-io nil) #(reset! app-res %))
          (let [t1-cid (get (hub-common/fx-reply @app-res) "candidate_tree_cid")
                sa-fresh (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
                bad-fetch (atom nil) good-fetch (atom nil) chk-res (atom nil)]
            (is (= [true 1 2 2 #{t0-cid (vcs/blob-cid file-a)}] [(get (hub-common/fx-reply @app-res) "ok") (get (hub-common/fx-reply @app-res) "new_blobs_count") (get (hub-common/fx-reply @app-res) "uploaded_blobs") (get-in @remote-ptrs [["bitecho.org/dev" "vcs/demo/main"] :pointer/seq]) (set @fetch-log)]))
            (reset! disk-cache {}) (reset! fetch-log []) (reset! tamper-cid (vcs/blob-cid file-b))
            (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t1-cid "subnet_id" "bitecho.org/dev"} sa-fresh ident "/tmp/fresh/state.fressian" "https://relay.example/relay/v1" (make-vcs-io nil) #(reset! bad-fetch %))
            (is (= [false "vcs-blob-hash-mismatch"] [(get (hub-common/fx-reply @bad-fetch) "ok") (get (hub-common/fx-reply @bad-fetch) "error")]))
            (reset! tamper-cid nil) (reset! fetch-log [])
            (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t1-cid "subnet_id" "bitecho.org/dev"} sa-fresh ident "/tmp/fresh/state.fressian" "https://relay.example/relay/v1" (make-vcs-io nil) #(reset! good-fetch %))
            (is (= [true 2 2 3] [(get (hub-common/fx-reply @good-fetch) "ok") (get (hub-common/fx-reply @good-fetch) "fetched_blobs") (get (hub-common/fx-reply @good-fetch) "cached_blobs") (get (hub-common/fx-reply @good-fetch) "files_count")]))
            (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "checkout" "tree_cid" t1-cid "out_dir" "/tmp/out-repo" "local_only" true} sa-fresh ident "/tmp/fresh/state.fressian" nil (make-vcs-io nil) #(reset! chk-res %))
            (is (= "hi\nworld\n" (some-> (some #(when (= "README.md" (:path %)) (:bytes %)) (get-in (hub-common/fx-reply @chk-res) ["_vcs_plan" :files])) fressian/bytes->utf8)))))))

    (testing "Hardening: pointer seq lookup fail-closed, bounded fetch cap, storage-rpc abort/negative cap & missing signing key"
      (let [fa (fressian/utf8->bytes "twelve-bytes")
            fb (fressian/utf8->bytes "eighteen-bytes-abc")
            built (vcs/build-vcs-tree-from-files [{:path "a.txt" :bytes fa :mode "100644"} {:path "b.txt" :bytes fb :mode "100644"}])
            t-cid (:tree-cid built)
            tree-bytes (:blob/bytes (:tree-blob built))
            tree-sz (fressian/count-bytes tree-bytes)
            cap-with-a (+ tree-sz (fressian/count-bytes fa) 5)
            sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
            uploads (atom 0) out-fail (atom nil) out-ok (atom nil)
            io-bad-seq {:read-cache-blob! (fn [_] {:ok? false}) :write-cache-blob! (fn [_ _] {:ok? true})
                        :fetch-remote-pointer-seq! (fn [_ _ _ cb] (cb {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :status 503}))
                        :put-remote-artifact! (fn [_ _ _ _ _ _ cb] (swap! uploads inc) (cb {:ok? true}))
                        :walk-import-dir! (fn [_ _] {:ok? true :entries [{:path "a.txt" :bytes fa :mode "100644"}]})}
            dc (atom {}) bounds (atom [])
            remote {t-cid tree-bytes (vcs/blob-cid fa) fa (vcs/blob-cid fb) fb}
            io-cap {:read-cache-blob! (fn [cid] (if-let [bs (get @dc cid)] {:ok? true :bytes bs} {:ok? false}))
                    :write-cache-blob! (fn [cid bs] (swap! dc assoc cid bs) {:ok? true})
                    :fetch-remote-blob-bounded! (fn [_ cid _ max-b cb]
                                                  (swap! bounds conj [cid max-b])
                                                  (if-let [bs (get remote cid)]
                                                    (if (and max-b (> (fressian/count-bytes bs) (long max-b)))
                                                      (cb {:ok? false :error-kw :vcs-checkout-too-large})
                                                      (cb {:ok? true :bytes bs}))
                                                    (cb {:ok? false :error-kw :vcs-missing-blob})))}
            out-c (atom nil) slices (atom 0) rpc-res (atom nil) neg-res (atom nil) st-neg (atom {:diagnostics {}})]
        (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/h/main"} sa ident "/tmp/h/state.fressian" "https://relay.example/relay/v1" io-bad-seq #(reset! out-fail %))
        (is (= ["vcs-pointer-seq-lookup-failed" 0] [(get (hub-common/fx-reply @out-fail) "error") @uploads]))
        (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/h/main" "seq" 5} sa ident "/tmp/h/state.fressian" "https://relay.example/relay/v1" io-bad-seq #(reset! out-ok %))
        (is (= [true 5] [(get (hub-common/fx-reply @out-ok) "ok") (get (hub-common/fx-reply @out-ok) "seq")]))
        (ln-shared/execute-vcs-async! {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t-cid "subnet_id" "bitecho.org/dev" "max_checkout_bytes" cap-with-a} sa ident "/tmp/cap/state.fressian" "https://relay.example/relay/v1" io-cap #(reset! out-c %))
        (is (= ["vcs-checkout-too-large" true false] [(get (hub-common/fx-reply @out-c) "error") (contains? @dc (vcs/blob-cid fa)) (contains? @dc (vcs/blob-cid fb))]))
        (ln-shared/storage-rpc-get-blob! sa {:cid (vcs/blob-cid (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")) :subnet "bitecho.org/dev" :max-bytes 64}
                                         {:pubkey-hex (:pubkey-hex ident) :privkey-bytes (:privkey-bytes ident) :relay-url "https://relay.example/relay/v1" :relay-only? true :wire-available? false}
                                         {:send-http-rpc! (fn [_ _ req cb] (swap! slices inc) (cb {:ok? true :rpc-res (rpc/make-rpc-res (:req-id req) true {:bytes (fressian/utf8->bytes "0123456789abcdef") :total-bytes 4096} nil)}))}
                                         #(reset! rpc-res %))
        (is (= [false :vcs-checkout-too-large 1] [(:ok? @rpc-res) (:error @rpc-res) @slices]))
        (ln-shared/storage-rpc-get-blob! st-neg {:cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :subnet "bitecho.org/dev" :max-bytes -1} {:wire-available? false :relay-url "https://relay.example/relay/v1"}
                                         {:send-http-rpc! (fn [_ _ _ _] nil) :emit-diagnose! (fn [_] nil)} #(reset! neg-res %))
        (is (= [false :vcs-invalid-checkout-cap] [(:ok? @neg-res) (:error @neg-res)]))
        (let [prep (hub-dispatch/prepare-vcs-write (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"})
                                                   {:op :vcs/import :parsed {:path "vcs/l2/main" :burn 0 :local-only? false} :tree (:tree built) :tree-cid t-cid :tree-blob (:tree-blob built) :file-blobs (:file-blobs built)}
                                                   nil "bitecho.org/dev")]
          (is (= [false "vcs-missing-signing-key"] [(:ok? prep) (hub-common/fx-reply prep "error")])))))))

(deftest vcs-real-filesystem-import-apply-checkout-and-symlink-rejection-test
  #?(:clj
     (let [ident (make-test-identity "bip052-phase-a-jvm-fs-seed")
           tmp-root (.toFile (Files/createTempDirectory "bitecho-vcs-phase-a-" (into-array FileAttribute [])))
           state-file (.getAbsolutePath (io/file tmp-root "node" "state.fressian"))
           src-dir (io/file tmp-root "repo-src")
           checkout-dir (io/file tmp-root "repo-out")
           patch-file (io/file tmp-root "change.patch")
           sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))]
       (try
         (let [git-dir (io/file src-dir ".git")
               sub-dir (io/file src-dir "bin")
               script-f (io/file sub-dir "hello.sh")]
           (.mkdirs git-dir) (spit (io/file git-dir "HEAD") "ref: refs/heads/main\n")
           (.mkdirs sub-dir) (spit (io/file src-dir "README.md") "line1\nline2\n")
           (spit script-f "#!/bin/sh\necho hi\n") (.setExecutable script-f true false))
         (let [imp (jvm-shell/handle-jvm-vcs! (schema/build-cmd-map "vcs" ["vcs" "import" "--in-dir" (.getAbsolutePath src-dir) "--local-only"]) sa ident state-file nil)
               t0-cid (hub-common/fx-reply imp "tree_cid")]
           (is (= [true 2] [(hub-common/fx-reply imp "ok") (hub-common/fx-reply imp "files_count")]))
           (spit patch-file "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2-patched\n")
           (let [app (jvm-shell/handle-jvm-vcs! (schema/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" (.getAbsolutePath patch-file) "--local-only"]) sa ident state-file nil)
                 t1-cid (hub-common/fx-reply app "candidate_tree_cid")
                 chk (jvm-shell/handle-jvm-vcs! (schema/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" t1-cid "--out-dir" (.getAbsolutePath checkout-dir) "--local-only"]) sa ident state-file nil)
                 mat (ln-shared/maybe-write-artifact-out-file! "vcs" {"cmd" "vcs" "out_dir" (.getAbsolutePath checkout-dir)} (hub-common/fx-reply chk) sa @#'jvm-shell/jvm-artifact-io)
                 sym-dir (io/file tmp-root "sym-src")
                 sym-patch (io/file tmp-root "sym.patch")]
             (is (and (= [true true true false] [(hub-common/fx-reply app "ok") (hub-common/fx-reply chk "ok") (:ok? mat) (.exists (io/file checkout-dir ".git"))])
                      (= "line1\nline2-patched\n" (String. (Files/readAllBytes (.toPath (io/file checkout-dir "README.md"))) StandardCharsets/UTF_8))
                      (.canExecute (io/file checkout-dir "bin" "hello.sh"))))
             (.mkdirs sym-dir)
             (Files/createSymbolicLink (.toPath (io/file sym-dir "link.txt")) (.toPath (io/file src-dir "README.md")) (into-array FileAttribute []))
             (Files/createSymbolicLink (.toPath sym-patch) (.toPath patch-file) (into-array FileAttribute []))
             (is (= "vcs-symlink-not-supported" (hub-common/fx-reply (jvm-shell/handle-jvm-vcs! (schema/build-cmd-map "vcs" ["vcs" "import" "--in-dir" (.getAbsolutePath sym-dir) "--local-only"]) sa ident state-file nil) "error")))
             (is (= "vcs-symlink-not-supported" (hub-common/fx-reply (jvm-shell/handle-jvm-vcs! (schema/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" (.getAbsolutePath sym-patch) "--local-only"]) sa ident state-file nil) "error")))))
         (finally
           (delete-tree-rf! tmp-root))))
     :cljs
     (let [fs (js/require "node:fs")
           os (js/require "node:os")
           npath (js/require "node:path")
           ident (make-test-identity "bip052-phase-a-node-fs-seed")
           tmp-root (.mkdtempSync fs (.join npath (.tmpdir os) "bitecho-vcs-node-"))
           state-file (.join npath tmp-root "node" "state.fressian")
           src-dir (.join npath tmp-root "repo-src")
           checkout-dir (.join npath tmp-root "repo-out")
           patch-file (.join npath tmp-root "change.patch")
           sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))]
       (try
         (.mkdirSync fs (.join npath src-dir ".git") #js {:recursive true})
         (.writeFileSync fs (.join npath src-dir ".git" "HEAD") "ref: refs/heads/main\n")
         (.mkdirSync fs (.join npath src-dir "bin") #js {:recursive true})
         (.writeFileSync fs (.join npath src-dir "README.md") "line1\nline2\n")
         (.writeFileSync fs (.join npath src-dir "bin" "hello.sh") "#!/bin/sh\necho hi\n")
         (.chmodSync fs (.join npath src-dir "bin" "hello.sh") 0755)
         (let [imp (atom nil) app (atom nil) chk (atom nil)]
           (node-main/handle-node-vcs! (schema/build-cmd-map "vcs" ["vcs" "import" "--in-dir" src-dir "--local-only"]) sa ident state-file nil #(reset! imp %))
           (let [t0-cid (get (hub-common/fx-reply @imp) "tree_cid")]
             (is (= [true 2] [(get (hub-common/fx-reply @imp) "ok") (get (hub-common/fx-reply @imp) "files_count")]))
             (.writeFileSync fs patch-file "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2-node\n")
             (node-main/handle-node-vcs! (schema/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" patch-file "--local-only"]) sa ident state-file nil #(reset! app %))
             (let [t1-cid (get (hub-common/fx-reply @app) "candidate_tree_cid")]
               (node-main/handle-node-vcs! (schema/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" t1-cid "--out-dir" checkout-dir "--local-only"]) sa ident state-file nil #(reset! chk %))
               (let [mat (node-main/maybe-write-artifact-out-file! "vcs" {"cmd" "vcs" "out_dir" checkout-dir} (hub-common/fx-reply @chk) sa)
                     sym-dir (.join npath tmp-root "sym-src")
                     sym-patch (.join npath tmp-root "sym.patch")
                     sym-res (atom nil) sym-app (atom nil)]
                 (is (= [true true false "line1\nline2-node\n"]
                        [(get (hub-common/fx-reply @chk) "ok") (:ok? mat) (.existsSync fs (.join npath checkout-dir ".git")) (.readFileSync fs (.join npath checkout-dir "README.md") "utf8")]))
                 (is (pos? (bit-and (.-mode (.lstatSync fs (.join npath checkout-dir "bin" "hello.sh"))) 0111)))
                 (.mkdirSync fs sym-dir #js {:recursive true})
                 (.symlinkSync fs (.join npath src-dir "README.md") (.join npath sym-dir "link.txt"))
                 (.symlinkSync fs patch-file sym-patch)
                 (node-main/handle-node-vcs! (schema/build-cmd-map "vcs" ["vcs" "import" "--in-dir" sym-dir "--local-only"]) sa ident state-file nil #(reset! sym-res %))
                 (node-main/handle-node-vcs! (schema/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" sym-patch "--local-only"]) sa ident state-file nil #(reset! sym-app %))
                 (is (= "vcs-symlink-not-supported" (get (hub-common/fx-reply @sym-res) "error") (get (hub-common/fx-reply @sym-app) "error")))
                 (is (= :vcs-symlink-not-supported (:error (node-main/read-node-regular-nofollow-bounded (.join npath sym-dir "link.txt") "link.txt" 1024 :vcs-file-too-large :vcs-invalid-source-dir {:force-zero-nofollow? true}))))
                 (is (= true (:ok? (node-main/read-node-regular-nofollow-bounded (.join npath src-dir "README.md") "README.md" 1024 :vcs-file-too-large :vcs-invalid-source-dir {:force-zero-nofollow? true}))))))))
         (finally
           (try (.rmSync fs tmp-root #js {:recursive true :force true}) (catch :default _ nil)))))))
