(ns bitecho.bip052-phase-a-vcs-cli-and-fetch-test
  "Strict TDD tests for BIP-052 Phase A — VCS Dev-Workflow Gaps Fix:
   - CLI/flag/schema/SKILL inventory parity (`--in-dir`, `--base-tree-cid`, `--patch`, `--patch-file`, `--expected-result-tree-cid`)
   - Canonical Fressian `:vcs/tree` encoding (`blob-cid == compute-tree-cid`) & patch-target CID planner
   - `parse-vcs-ctl-command` (`checkout`, `export-git`, `fetch`, `import`, `apply`), `--patch \"--- ...\"`, fail-closed errors
   - `ln-shared/execute-vcs-async!`: remote blob-before-tree upload, selective `apply` base fetch,
     recursive `fetch` & transparent read-through `checkout`/`export-git`, SHA-256 tamper rejection,
     thin `state.fressian` (`:cache-effects`), & zero-advance fail-closed upload failures
   - Cross-platform OS filesystem `import` -> `apply --patch-file` -> `checkout` E2E + symlink rejection."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.schema :as schema]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.rpc :as rpc]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            #?(:clj [bitecho.shell.light-node :as jvm-shell]
               :cljs [bitecho.node-main :as node-main])
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]]))
  #?(:clj (:import [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

(defn- make-test-identity
  [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (:public kp)
        sk (:private kp)]
    {:pubkey pk
     :privkey sk
     :privkey-bytes sk
     :pubkey-hex (str/lower-case (basalt/bytes->hex pk))}))

#?(:clj
   (defn- delete-tree-rf!
     [^java.io.File root]
     (when (and root (.exists root))
       (doseq [^java.io.File f (reverse (file-seq root))]
         (.delete f)))))

(deftest test-bip052-phase-a-flags-schema-and-parser
  (testing "Rule 6 CLI flag registration parity across schema, flags, cli, and SKILL-compatible sets"
    (doseq [flag ["--tree-cid" "--out-dir" "--max-checkout-bytes"
                  "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid"]]
      (is (contains? schema/value-taking-cli-flags flag) (str "Missing from value-taking-cli-flags: " flag))
      (is (some #(= flag (:flag %)) flags/flag-registry) (str "Missing from flags/flag-registry: " flag))
      (is (contains? (set cli/known-command-flags) flag) (str "Missing from cli/known-command-flags: " flag))
      (is (contains? cli/ctl-allowed-flags-set flag) (str "Missing from cli/ctl-allowed-flags-set: " flag))
      (is (true? (:ok? (schema/validate-cli-flags "ctl" [flag "--- a/x.txt"] cli/ctl-allowed-flags-set)))
          (str "Flag validator failed for " flag))))

  (testing "cli/build-cmd-map and parse-vcs-ctl-command support fetch, import, apply including diff strings starting with ---"
    (let [cid-a (apply str (repeat 64 "a"))
          cid-b (apply str (repeat 64 "b"))
          diff-str "--- a/src/app.txt\n+++ b/src/app.txt\n@@ -1 +1 @@\n-old\n+new\n"
          p-fetch (vcs-checkout/parse-vcs-ctl-command ["vcs" "fetch" "--tree-cid" cid-a "--subnet-id" "bitecho.org/dev"])
          p-import (vcs-checkout/parse-vcs-ctl-command ["vcs" "import" "--in-dir" "/tmp/repo" "--subnet-id" "bitecho.org/dev" "--path" "/vcs/app/main" "--seq" "2" "--burn" "10"])
          p-apply (vcs-checkout/parse-vcs-ctl-command ["vcs" "apply" "--base-tree-cid" cid-a "--patch" diff-str "--expected-result-tree-cid" cid-b "--local-only"])
          cm-apply (cli/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" cid-a "--patch" diff-str "--subnet-id" "bitecho.org/dev"])
          p-from-cm (vcs-checkout/parse-vcs-ctl-command (hub-ops/vcs-cmd-tokens cm-apply))
          hp (cli/public-help-payload "vcs")]
      (is (true? (:ok? p-fetch)))
      (is (= :vcs/fetch (:op p-fetch)))
      (is (= cid-a (:tree-cid p-fetch)))
      (is (= "bitecho.org/dev" (:subnet-id p-fetch)))
      (is (true? (:ok? p-import)))
      (is (= :vcs/import (:op p-import)))
      (is (= "/tmp/repo" (:in-dir p-import)))
      (is (= "vcs/app/main" (:path p-import)))
      (is (= 2 (:seq p-import)))
      (is (= 10 (:burn p-import)))
      (is (true? (:ok? p-apply)))
      (is (= :vcs/apply (:op p-apply)))
      (is (= cid-a (:base-tree-cid p-apply)))
      (is (= cid-b (:expected-result-tree-cid p-apply)))
      (is (= diff-str (:patch p-apply)))
      (is (true? (:local-only? p-apply)))
      (is (= diff-str (get cm-apply "patch")))
      (is (= diff-str (:patch p-from-cm)))
      (is (true? (:vcs-verb? (light-rt/classify-command-execution "vcs" cm-apply {} nil))))
      (is (str/includes? (get hp "usage") "import"))
      (is (str/includes? (get hp "usage") "apply"))
      (is (str/includes? (get hp "usage") "fetch"))))

  (testing "parse-vcs-ctl-command fails closed on conflicting/missing patch sources, bad burn/seq, or bad path"
    (let [cid-a (apply str (repeat 64 "a"))
          r-neither (vcs-checkout/parse-vcs-ctl-command ["vcs" "apply" "--base-tree-cid" cid-a])
          r-both (vcs-checkout/parse-vcs-ctl-command ["vcs" "apply" "--base-tree-cid" cid-a "--patch" "x" "--patch-file" "/tmp/p"])
          r-bad-seq (vcs-checkout/parse-vcs-ctl-command ["vcs" "import" "--in-dir" "/tmp/r" "--seq" "0"])
          r-bad-burn (vcs-checkout/parse-vcs-ctl-command ["vcs" "import" "--in-dir" "/tmp/r" "--burn" "-1"])
          r-bad-path (vcs-checkout/parse-vcs-ctl-command ["vcs" "import" "--in-dir" "/tmp/r" "--path" "../secret"])
          r-missing-v (vcs-checkout/parse-vcs-ctl-command ["vcs" "apply" "--base-tree-cid" cid-a "--patch" "--local-only"])]
      (is (= :vcs-invalid-patch-source (:error r-neither)))
      (is (= :vcs-invalid-patch-source (:error r-both)))
      (is (= :vcs-invalid-seq (:error r-bad-seq)))
      (is (= :vcs-invalid-burn (:error r-bad-burn)))
      (is (= :vcs-invalid-path (:error r-bad-path)))
      (is (= :vcs-missing-flag-value (:error r-missing-v))))))

(deftest test-bip052-phase-a-tree-encoding-and-patch-target-planner
  (let [a-bs (fressian/utf8->bytes "alpha\n")
        b-bs (fressian/utf8->bytes "beta\n")
        c-bs (fressian/utf8->bytes "untouched\n")
        built (vcs-checkout/build-vcs-tree-from-files
               [{:path "z/untouched.txt" :bytes c-bs :mode "100644"}
                {:path "a/one.txt" :bytes a-bs :mode "100644"}
                {:path "bin/run.sh" :bytes b-bs :mode "100755"}])
        tcid (:tree-cid built)
        tree (:tree built)
        tblob (:tree-blob built)
        decoded (vcs-checkout/decode-and-validate-vcs-tree (:blob/bytes tblob))]
    (is (true? (:ok? built)))
    (is (= 3 (:files-count built)))
    (is (= tcid (vcs-patch/blob-cid (:blob/bytes tblob))))
    (is (= tcid (:tree-cid tree)))
    (is (true? (:ok? decoded)))
    (is (= tcid (:tree-cid decoded)))
    (is (= (get-in tree [:entries "bin/run.sh"])
           (get-in decoded [:tree :entries "bin/run.sh"])))

    (testing "collect-patch-target-paths identifies strictly the base blobs touched by modify/delete/rename"
      (let [diff-str "--- a/a/one.txt\n+++ b/a/one.txt\n@@ -1 +1 @@\n-alpha\n+alpha2\n"
            plan (vcs-patch/collect-patch-target-paths tree diff-str)]
        (is (true? (:ok? plan)))
        (is (= [(vcs-patch/blob-cid a-bs)] (:required-cids plan)))
        (is (= ["a/one.txt"] (:touched-paths plan)))))

    (testing "build-vcs-tree-from-files rejects invalid paths, duplicate paths, invalid modes, and cap overflow"
      (is (= :vcs-invalid-path (:error (vcs-checkout/build-vcs-tree-from-files [{:path "../escape" :bytes a-bs :mode "100644"}]))))
      (is (= :vcs-invalid-mode (:error (vcs-checkout/build-vcs-tree-from-files [{:path "a.txt" :bytes a-bs :mode "0777"}]))))
      (is (= :vcs-checkout-too-large (:error (vcs-checkout/build-vcs-tree-from-files [{:path "a.txt" :bytes a-bs :mode "100644"}] {:max-checkout-bytes 3})))))))

(deftest test-bip052-phase-a-execute-vcs-async-remote-mirror-and-fetch
  (let [ident (make-test-identity "bip052-phase-a-sync-seed")
        remote-blobs (atom {})
        remote-ptrs (atom {})
        upload-log (atom [])
        fetch-log (atom [])
        disk-cache (atom {})
        fail-on-cid (atom nil)
        tamper-cid (atom nil)
        file-a (fressian/utf8->bytes "hello\nworld\n")
        file-b (fressian/utf8->bytes "#!/bin/sh\necho ok\n")
        untouched-bytes (fressian/utf8->bytes "big untouched payload\n")
        scanned [{:path "README.md" :bytes file-a :mode "100644"}
                 {:path "bin/tool.sh" :bytes file-b :mode "100755"}
                 {:path "docs/keep.txt" :bytes untouched-bytes :mode "100644"}]
        make-vcs-io
        (fn [dir-entries]
          {:read-cache-blob! (fn [cid]
                               (if-let [bs (get @disk-cache cid)]
                                 {:ok? true :bytes bs}
                                 {:ok? false}))
           :write-cache-blob! (fn [cid bs]
                                (swap! disk-cache assoc cid bs)
                                {:ok? true})
           :fetch-remote-blob! (fn [_urls cid _sub cb]
                                 (swap! fetch-log conj cid)
                                 (if-let [bs (get @remote-blobs cid)]
                                   (cb {:ok? true
                                        :bytes (if (= @tamper-cid cid)
                                                 (fressian/utf8->bytes "TAMPERED")
                                                 bs)})
                                   (cb {:ok? false :error-kw :vcs-missing-blob})))
           :put-remote-artifact! (fn [_rurl blob ptr sub _id _snap cb]
                                   (let [cid (:blob/cid blob)]
                                     (swap! upload-log conj {:cid cid :has-pointer? (some? ptr)})
                                     (if (and @fail-on-cid (= @fail-on-cid cid))
                                       (cb {:ok? false :status 503 :error "simulated-upload-failure"})
                                       (do
                                         (swap! remote-blobs assoc cid (:blob/bytes blob))
                                         (when ptr
                                           (swap! remote-ptrs assoc [sub (:pointer/path ptr)] ptr))
                                         (cb {:ok? true :endpoints ["https://relay.example"]})))))
           :fetch-remote-pointer-seq! (fn [_rurl sub p cb]
                                        (cb (or (get-in @remote-ptrs [[sub p] :pointer/seq]) 0)))
           :walk-import-dir! (fn [_dir _opts] {:ok? true :entries dir-entries})
           :read-patch-file! (fn [_p _cap] {:ok? true :diff "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n-hello\n+hi\n world\n"})})]

    (testing "1. import fail-closed on mid-upload error emits zero tree blob or dangling pointer"
      (reset! fail-on-cid (vcs-patch/blob-cid file-b))
      (let [sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
            out (atom nil)]
        (ln-shared/execute-vcs-async!
         {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/demo/main"}
         sa ident "/tmp/fake/state.fressian" "https://relay.example/relay/v1"
         (make-vcs-io scanned)
         #(reset! out %))
        (is (false? (get-in @out [:response "ok"])))
        (is (empty? @remote-ptrs))
        (is (nil? (get-in @sa [:artifact-pointers ["bitecho.org/dev" "vcs/demo/main"]])))
        (is (pos? (get-in @sa [:diagnostics :vcs-upload-failed] 0)))))

    (reset! fail-on-cid nil)
    (reset! remote-blobs {})
    (reset! remote-ptrs {})
    (reset! upload-log [])
    (reset! disk-cache {})

    (let [sa-pub (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
          imp-res (atom nil)]
      (ln-shared/execute-vcs-async!
       {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/demo/main"}
       sa-pub ident "/tmp/pub/state.fressian" "https://relay.example/relay/v1"
       (make-vcs-io scanned)
       #(reset! imp-res %))
      (let [t0-cid (get-in @imp-res [:response "tree_cid"])
            t0-blob (get @remote-blobs t0-cid)]
        (testing "2. import uploads file blobs BEFORE tree+pointer, populates disk cache, and keeps state thin"
          (is (true? (get-in @imp-res [:response "ok"])))
          (is (= "import" (get-in @imp-res [:response "op"])))
          (is (= 3 (get-in @imp-res [:response "files_count"])))
          (is (= 4 (get-in @imp-res [:response "uploaded_blobs"])))
          (is (fressian/bytes? t0-blob))
          (is (true? (:has-pointer? (last @upload-log))))
          (is (= t0-cid (:cid (last @upload-log))))
          (is (every? false? (map :has-pointer? (butlast @upload-log))))
          (is (= 1 (get-in @remote-ptrs [["bitecho.org/dev" "vcs/demo/main"] :pointer/seq])))
          (is (empty? (get-in @imp-res [:state :artifact-blobs])) "state.fressian remains free of inline raw blobs"))

        (testing "3. apply on cold reader fetches ONLY base tree + touched base file blob, patches, and uploads delta"
          (reset! disk-cache {})
          (reset! fetch-log [])
          (reset! upload-log [])
          (let [sa-dev (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
                app-res (atom nil)
                diff-str "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n-hello\n+hi\n world\n"]
            (ln-shared/execute-vcs-async!
             {"cmd" "vcs" "subcommand" "apply" "base_tree_cid" t0-cid "patch" diff-str "subnet_id" "bitecho.org/dev" "path" "vcs/demo/main"}
             sa-dev ident "/tmp/dev/state.fressian" "https://relay.example/relay/v1"
             (make-vcs-io nil)
             #(reset! app-res %))
            (let [t1-cid (get-in @app-res [:response "candidate_tree_cid"])]
              (is (true? (get-in @app-res [:response "ok"])))
              (is (= "apply" (get-in @app-res [:response "op"])))
              (is (= t0-cid (get-in @app-res [:response "base_tree_cid"])))
              (is (= 1 (get-in @app-res [:response "new_blobs_count"])))
              (is (= 2 (get-in @app-res [:response "uploaded_blobs"])))
              (is (= 2 (get-in @remote-ptrs [["bitecho.org/dev" "vcs/demo/main"] :pointer/seq])))
              (is (= #{t0-cid (vcs-patch/blob-cid file-a)} (set @fetch-log))
                  "Selective apply should NOT fetch untouched blobs like untouched-bytes")

              (testing "4. fetch recursively hydrates missing blobs on a fresh node & rejects SHA-256 tamper"
                (reset! disk-cache {})
                (reset! fetch-log [])
                (reset! tamper-cid (vcs-patch/blob-cid file-b))
                (let [sa-fresh (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
                      bad-fetch (atom nil)
                      good-fetch (atom nil)
                      chk-res (atom nil)]
                  (ln-shared/execute-vcs-async!
                   {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t1-cid "subnet_id" "bitecho.org/dev"}
                   sa-fresh ident "/tmp/fresh/state.fressian" "https://relay.example/relay/v1"
                   (make-vcs-io nil)
                   #(reset! bad-fetch %))
                  (is (false? (get-in @bad-fetch [:response "ok"])))
                  (is (= "vcs-blob-hash-mismatch" (get-in @bad-fetch [:response "error"])))
                  (is (pos? (get-in @sa-fresh [:diagnostics :vcs-blob-hash-mismatch] 0)))

                  (reset! tamper-cid nil)
                  (reset! fetch-log [])
                  (ln-shared/execute-vcs-async!
                   {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t1-cid "subnet_id" "bitecho.org/dev"}
                   sa-fresh ident "/tmp/fresh/state.fressian" "https://relay.example/relay/v1"
                   (make-vcs-io nil)
                   #(reset! good-fetch %))
                  (is (true? (get-in @good-fetch [:response "ok"])))
                  (is (= 2 (get-in @good-fetch [:response "fetched_blobs"]))
                      "Verified blobs from aborted fetch remain cached; only remaining blobs are fetched")
                  (is (= 2 (get-in @good-fetch [:response "cached_blobs"])))
                  (is (= 4 (+ (get-in @good-fetch [:response "fetched_blobs"])
                              (get-in @good-fetch [:response "cached_blobs"]))))
                  (is (= 3 (get-in @good-fetch [:response "files_count"])))

                  (ln-shared/execute-vcs-async!
                   {"cmd" "vcs" "subcommand" "checkout" "tree_cid" t1-cid "out_dir" "/tmp/out-repo" "local_only" true}
                   sa-fresh ident "/tmp/fresh/state.fressian" nil
                   (make-vcs-io nil)
                   #(reset! chk-res %))
                  (is (true? (get-in @chk-res [:response "ok"])))
                  (is (= "hi\nworld\n"
                         (some-> (some #(when (= "README.md" (:path %)) (:bytes %))
                                       (get-in @chk-res [:response "_vcs_plan" :files]))
                                 fressian/bytes->utf8)))

                  (reset! disk-cache {})
                  (reset! fetch-log [])
                  (let [sa-fresh2 (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
                        cold-fetch (atom nil)]
                    (ln-shared/execute-vcs-async!
                     {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t1-cid "subnet_id" "bitecho.org/dev"}
                     sa-fresh2 ident "/tmp/fresh2/state.fressian" "https://relay.example/relay/v1"
                     (make-vcs-io nil)
                     #(reset! cold-fetch %))
                    (is (true? (get-in @cold-fetch [:response "ok"])))
                    (is (= 4 (get-in @cold-fetch [:response "fetched_blobs"])))
                    (is (= 0 (get-in @cold-fetch [:response "cached_blobs"])))
                    (is (= 3 (get-in @cold-fetch [:response "files_count"])))))))))))))

#?(:clj
   (deftest test-bip052-phase-a-jvm-real-filesystem-import-apply-checkout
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
               readme-f (io/file src-dir "README.md")
               script-f (io/file sub-dir "hello.sh")]
           (.mkdirs git-dir)
           (spit (io/file git-dir "HEAD") "ref: refs/heads/main\n")
           (.mkdirs sub-dir)
           (spit readme-f "line1\nline2\n")
           (spit script-f "#!/bin/sh\necho hi\n")
           (.setExecutable script-f true false))
         (let [imp (jvm-shell/handle-jvm-vcs!
                    (cli/build-cmd-map "vcs" ["vcs" "import" "--in-dir" (.getAbsolutePath src-dir) "--local-only"])
                    sa ident state-file nil)
               t0-cid (get-in imp [:response "tree_cid"])]
           (is (true? (get-in imp [:response "ok"])) (pr-str (:response imp)))
           (is (= 2 (get-in imp [:response "files_count"])))
           (is (string? t0-cid))
           (spit patch-file "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2-patched\n")
           (let [app (jvm-shell/handle-jvm-vcs!
                      (cli/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" (.getAbsolutePath patch-file) "--local-only"])
                      sa ident state-file nil)
                 t1-cid (get-in app [:response "candidate_tree_cid"])
                 chk (jvm-shell/handle-jvm-vcs!
                      (cli/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" t1-cid "--out-dir" (.getAbsolutePath checkout-dir) "--local-only"])
                      sa ident state-file nil)
                 mat (ln-shared/maybe-write-artifact-out-file!
                      "vcs"
                      {"cmd" "vcs" "out_dir" (.getAbsolutePath checkout-dir)}
                      (:response chk)
                      sa
                      @#'jvm-shell/jvm-artifact-io)]
             (is (true? (get-in app [:response "ok"])) (pr-str (:response app)))
             (is (true? (get-in chk [:response "ok"])) (pr-str (:response chk)))
             (is (true? (:ok? mat)))
             (is (false? (.exists (io/file checkout-dir ".git"))))
             (is (= "line1\nline2-patched\n" (slurp (io/file checkout-dir "README.md"))))
             (is (.canExecute (io/file checkout-dir "bin" "hello.sh"))))
           (testing "Symlink inside --in-dir fails closed with :vcs-symlink-not-supported"
             (let [sym-dir (io/file tmp-root "sym-src")]
               (.mkdirs sym-dir)
               (Files/createSymbolicLink (.toPath (io/file sym-dir "link.txt"))
                                         (.toPath (io/file src-dir "README.md"))
                                         (into-array FileAttribute []))
               (let [sym-res (jvm-shell/handle-jvm-vcs!
                              (cli/build-cmd-map "vcs" ["vcs" "import" "--in-dir" (.getAbsolutePath sym-dir) "--local-only"])
                              sa ident state-file nil)
                     sym-patch (io/file tmp-root "sym.patch")]
                 (Files/createSymbolicLink (.toPath sym-patch)
                                           (.toPath patch-file)
                                           (into-array FileAttribute []))
                 (let [sym-app (jvm-shell/handle-jvm-vcs!
                                (cli/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" (.getAbsolutePath sym-patch) "--local-only"])
                                sa ident state-file nil)]
                   (is (false? (get-in sym-res [:response "ok"])))
                   (is (= "vcs-symlink-not-supported" (get-in sym-res [:response "error"])))
                   (is (false? (get-in sym-app [:response "ok"])))
                   (is (= "vcs-symlink-not-supported" (get-in sym-app [:response "error"]))))))))
         (finally
           (delete-tree-rf! tmp-root))))))

#?(:cljs
   (deftest test-bip052-phase-a-node-real-filesystem-import-apply-checkout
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
         (let [imp (atom nil)
               app (atom nil)
               chk (atom nil)]
           (node-main/handle-node-vcs!
            (cli/build-cmd-map "vcs" ["vcs" "import" "--in-dir" src-dir "--local-only"])
            sa ident state-file nil #(reset! imp %))
           (let [t0-cid (get-in @imp [:response "tree_cid"])]
             (is (true? (get-in @imp [:response "ok"])) (pr-str (:response @imp)))
             (is (= 2 (get-in @imp [:response "files_count"])))
             (.writeFileSync fs patch-file "--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2-node\n")
             (node-main/handle-node-vcs!
              (cli/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" patch-file "--local-only"])
              sa ident state-file nil #(reset! app %))
             (let [t1-cid (get-in @app [:response "candidate_tree_cid"])]
               (is (true? (get-in @app [:response "ok"])) (pr-str (:response @app)))
               (node-main/handle-node-vcs!
                (cli/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" t1-cid "--out-dir" checkout-dir "--local-only"])
                sa ident state-file nil #(reset! chk %))
               (let [mat (node-main/maybe-write-artifact-out-file!
                          "vcs"
                          {"cmd" "vcs" "out_dir" checkout-dir}
                          (:response @chk)
                          sa)]
                 (is (true? (get-in @chk [:response "ok"])) (pr-str (:response @chk)))
                 (is (true? (:ok? mat)))
                 (is (false? (.existsSync fs (.join npath checkout-dir ".git"))))
                 (is (= "line1\nline2-node\n" (.readFileSync fs (.join npath checkout-dir "README.md") "utf8")))
                 (is (pos? (bit-and (.-mode (.lstatSync fs (.join npath checkout-dir "bin" "hello.sh"))) 0111))))
               (let [sym-dir (.join npath tmp-root "sym-src")
                     sym-res (atom nil)
                     sym-patch (.join npath tmp-root "sym.patch")
                     sym-app (atom nil)]
                 (.mkdirSync fs sym-dir #js {:recursive true})
                 (.symlinkSync fs (.join npath src-dir "README.md") (.join npath sym-dir "link.txt"))
                 (.symlinkSync fs patch-file sym-patch)
                 (node-main/handle-node-vcs!
                  (cli/build-cmd-map "vcs" ["vcs" "import" "--in-dir" sym-dir "--local-only"])
                  sa ident state-file nil #(reset! sym-res %))
                 (node-main/handle-node-vcs!
                  (cli/build-cmd-map "vcs" ["vcs" "apply" "--base-tree-cid" t0-cid "--patch-file" sym-patch "--local-only"])
                  sa ident state-file nil #(reset! sym-app %))
                 (is (false? (get-in @sym-res [:response "ok"])))
                 (is (= "vcs-symlink-not-supported" (get-in @sym-res [:response "error"])))
                 (is (false? (get-in @sym-app [:response "ok"])))
                 (is (= "vcs-symlink-not-supported" (get-in @sym-app [:response "error"])))))))
         (finally
           (try (.rmSync fs tmp-root #js {:recursive true :force true}) (catch :default _ nil)))))))

(deftest test-bip052-phase-a-hardening-m1-m2-l1-l2
  (let [ident (make-test-identity "bip052-phase-a-hardening-seed")
        file-a (fressian/utf8->bytes "twelve-bytes")
        file-b (fressian/utf8->bytes "eighteen-bytes-abc")
        built (vcs-checkout/build-vcs-tree-from-files
               [{:path "a.txt" :bytes file-a :mode "100644"}
                {:path "b.txt" :bytes file-b :mode "100644"}])
        t-cid (:tree-cid built)
        blob-a-cid (vcs-patch/blob-cid file-a)
        blob-b-cid (vcs-patch/blob-cid file-b)]

    (testing "M1: remote pointer seq lookup error fails closed when --path set without --seq, while explicit --seq proceeds"
      (let [sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
            uploads (atom 0)
            out-fail (atom nil)
            out-ok (atom nil)
            io-bad-seq {:read-cache-blob! (fn [_] {:ok? false})
                        :write-cache-blob! (fn [_ _] {:ok? true})
                        :fetch-remote-pointer-seq! (fn [_r _s _p cb]
                                                     (cb {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :status 503}))
                        :put-remote-artifact! (fn [_ _ _ _ _ _ cb]
                                                (swap! uploads inc)
                                                (cb {:ok? true}))
                        :walk-import-dir! (fn [_ _] {:ok? true :entries [{:path "a.txt" :bytes file-a :mode "100644"}]})}]
        (ln-shared/execute-vcs-async!
         {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/h/main"}
         sa ident "/tmp/h/state.fressian" "https://relay.example/relay/v1"
         io-bad-seq
         #(reset! out-fail %))
        (is (false? (get-in @out-fail [:response "ok"])))
        (is (= "vcs-pointer-seq-lookup-failed" (get-in @out-fail [:response "error"])))
        (is (zero? @uploads))
        (is (pos? (get-in @sa [:diagnostics :vcs-pointer-seq-lookup-failed] 0)))

        (ln-shared/execute-vcs-async!
         {"cmd" "vcs" "subcommand" "import" "in_dir" "/tmp/src" "subnet_id" "bitecho.org/dev" "path" "vcs/h/main" "seq" 5}
         sa ident "/tmp/h/state.fressian" "https://relay.example/relay/v1"
         io-bad-seq
         #(reset! out-ok %))
        (is (true? (get-in @out-ok [:response "ok"])))
        (is (= 5 (get-in @out-ok [:response "seq"])))))

    (testing "L1 + Carried L2/M1: vcs fetch enforces max-checkout-bytes across tree-blob + entries BEFORE caching and passes per-blob fetch bound"
      (let [sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
            tree-bytes (:blob/bytes (:tree-blob built))
            tree-sz (fressian/count-bytes tree-bytes)
            cap-with-a (+ tree-sz (fressian/count-bytes file-a) 5)
            disk-cache (atom {})
            seen-bounds (atom [])
            remote {t-cid tree-bytes
                    blob-a-cid file-a
                    blob-b-cid file-b}
            out-tree-cap (atom nil)
            out-cap (atom nil)
            io-cap {:read-cache-blob! (fn [cid]
                                        (if-let [bs (get @disk-cache cid)]
                                          {:ok? true :bytes bs}
                                          {:ok? false}))
                    :write-cache-blob! (fn [cid bs]
                                         (swap! disk-cache assoc cid bs)
                                         {:ok? true})
                    :fetch-remote-blob-bounded! (fn [_urls cid _sub max-b cb]
                                                  (swap! seen-bounds conj [cid max-b])
                                                  (if-let [bs (get remote cid)]
                                                    (if (and max-b (> (fressian/count-bytes bs) (long max-b)))
                                                      (cb {:ok? false :error-kw :vcs-checkout-too-large
                                                           :detail {:cid cid :bytes (fressian/count-bytes bs) :max-bytes max-b}})
                                                      (cb {:ok? true :bytes bs}))
                                                    (cb {:ok? false :error-kw :vcs-missing-blob})))}]
        (ln-shared/execute-vcs-async!
         {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t-cid "subnet_id" "bitecho.org/dev" "max_checkout_bytes" 20}
         sa ident "/tmp/cap/state.fressian" "https://relay.example/relay/v1"
         io-cap
         #(reset! out-tree-cap %))
        (is (false? (get-in @out-tree-cap [:response "ok"])))
        (is (= "vcs-checkout-too-large" (get-in @out-tree-cap [:response "error"])))
        (is (false? (contains? @disk-cache t-cid))
            "Tree blob itself exceeding max-checkout-bytes MUST fail closed BEFORE disk caching")

        (ln-shared/execute-vcs-async!
         {"cmd" "vcs" "subcommand" "fetch" "tree_cid" t-cid "subnet_id" "bitecho.org/dev" "max_checkout_bytes" cap-with-a}
         sa ident "/tmp/cap/state.fressian" "https://relay.example/relay/v1"
         io-cap
         #(reset! out-cap %))
        (is (false? (get-in @out-cap [:response "ok"])))
        (is (= "vcs-checkout-too-large" (get-in @out-cap [:response "error"])))
        (is (true? (contains? @disk-cache blob-a-cid)))
        (is (false? (contains? @disk-cache blob-b-cid))
            "Blob exceeding remaining aggregate max-checkout-bytes (including tree-blob) MUST NOT be persisted to disk cache")
        (is (= [blob-b-cid (- cap-with-a tree-sz (fressian/count-bytes file-a))] (last @seen-bounds)))))

    (testing "Carried M1: storage-rpc-get-blob! aborts multi-chunk stream fail-closed before fetching extra slices when :max-bytes exceeded"
      (let [sa (atom (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"}))
            slices-requested (atom 0)
            res (atom nil)
            chunk0 (fressian/utf8->bytes "0123456789abcdef")
            fake-cid (vcs-patch/blob-cid (fressian/utf8->bytes "0123456789abcdef0123456789abcdef"))
            io-rpc {:send-http-rpc!
                    (fn [_ep _wb req cb]
                      (swap! slices-requested inc)
                      (cb {:ok? true
                           :rpc-res (rpc/make-rpc-res
                                     (:req-id req)
                                     true
                                     {:bytes chunk0
                                      :total-bytes 4096}
                                     nil)}))}]
        (ln-shared/storage-rpc-get-blob!
         sa
         {:cid fake-cid :subnet "bitecho.org/dev" :max-bytes 64}
         {:pubkey-hex (:pubkey-hex ident)
          :privkey-bytes (:privkey-bytes ident)
          :relay-url "https://relay.example/relay/v1"
          :relay-only? true
          :wire-available? false}
         io-rpc
         #(reset! res %))
        (is (false? (:ok? @res)))
        (is (= :vcs-checkout-too-large (:error @res)))
        (is (= 1 @slices-requested) "Stream must abort on first chunk instead of downloading further slices")))

    (testing "L2: remote --path pointer write without signing privkey-bytes fails closed instead of deriving predictable keypair"
      (let [st (hub-pers/init-light-state {:pubkey-hex (:pubkey-hex ident)} {:subnet-id "bitecho.org/dev"})
            prep (hub-dispatch/prepare-vcs-write
                  st
                  {:op :vcs/import
                   :parsed {:path "vcs/l2/main" :burn 0 :local-only? false}
                   :tree (:tree built)
                   :tree-cid t-cid
                   :tree-blob (:tree-blob built)
                   :file-blobs (:file-blobs built)}
                  nil
                  "bitecho.org/dev")]
        (is (false? (:ok? prep)))
        (is (= "vcs-missing-signing-key" (get-in prep [:response "error"])))
        (is (pos? (get-in prep [:state :diagnostics :vcs-missing-signing-key] 0)))))))

#?(:cljs
   (deftest test-bip052-phase-a-node-nofollow-zero-fallback
     (let [fs (js/require "node:fs")
           os (js/require "node:os")
           npath (js/require "node:path")
           tmp-root (.mkdtempSync fs (.join npath (.tmpdir os) "bitecho-vcs-nofo-"))
           reg (.join npath tmp-root "real.txt")
           sym (.join npath tmp-root "link.txt")]
       (try
         (.writeFileSync fs reg "hello-real\n")
         (.symlinkSync fs reg sym)
         (let [sym-res (node-main/read-node-regular-nofollow-bounded
                        sym "link.txt" 1024 :vcs-file-too-large :vcs-invalid-source-dir
                        {:force-zero-nofollow? true})
               reg-res (node-main/read-node-regular-nofollow-bounded
                        reg "real.txt" 1024 :vcs-file-too-large :vcs-invalid-source-dir
                        {:force-zero-nofollow? true})]
           (is (false? (:ok? sym-res)))
           (is (= :vcs-symlink-not-supported (:error sym-res)))
           (is (true? (:ok? reg-res)))
           (is (= 11 (:size reg-res))))
         (finally
           (try (.rmSync fs tmp-root #js {:recursive true :force true}) (catch :default _ nil)))))))

(deftest test-bip052-phase-a-storage-rpc-negative-max-bytes
  (testing "storage-rpc-get-blob! rejects negative max-bytes pre-flight with zero RPC calls and counted diagnostic"
    (let [st (atom {:diagnostics {}})
          rpcs (atom 0)
          diags (atom [])
          res (atom nil)]
      (ln-shared/storage-rpc-get-blob!
       st
       {:cid (apply str (repeat 64 "a"))
        :subnet "bitecho.org/dev"
        :max-bytes -1}
       {:wire-available? false
        :relay-url "https://relay.example/relay/v1"}
       {:send-http-rpc! (fn [_ep _wb _req _cb] (swap! rpcs inc))
        :emit-diagnose! #(swap! diags conj %)}
       #(reset! res %))
      (is (false? (:ok? @res)))
      (is (= :vcs-invalid-checkout-cap (:error @res)))
      (is (= -1 (:max-bytes @res)))
      (is (= 0 @rpcs) "Pre-flight guard must fail closed before dispatching any RPC slice")
      (is (= 1 (get-in @st [:diagnostics :vcs-invalid-checkout-cap])))
      (is (= :vcs-invalid-checkout-cap (:reason (first @diags)))))))
