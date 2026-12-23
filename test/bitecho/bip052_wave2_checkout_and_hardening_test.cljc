(ns bitecho.bip052-wave2-checkout-and-hardening-test
  "Strict-TDD generative & adversarial tests for BIP-052 Wave 2:
   - Closes Lumen seq 216 Wave 1 flags (L1 browser persistence allowlist, L2 gate-step
     non-integer defensive guards & schema check, L3 :edn-tree-v1 CRLF/NUL parity)
   - S-BIP052-R5: Pure `bitecho.vcs.checkout` (`plan-checkout`, `materialize-checkout!`,
     `plan-export-git`) with Prism L2 byte cap & ENOSPC fail-closed + CLI flag inventory."
  (:require [bitecho.config.flags :as flags]
            [bitecho.core.circle :as circle]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser-shell]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Lumen Wave 1 Flag Closures (L1, L2, L3)
;; =============================================================================

(deftest test-bip052-wave2-lumen-l1-l2-l3-closures
  (testing "L1: Browser IndexedDB sanitizer preserves all BIP-052 gate receipt fields unstripped"
    (let [kps (vec (repeatedly 3 crypto/generate-keypair))
          pks (mapv #(circle/normalize-spki-pubkey (:public-key %)) kps)
          cid1 (vcs-patch/blob-cid "target-1")
          cfg-cid (vcs-patch/blob-cid "cfg-1")
          rb-cid (vcs-patch/blob-cid "lkg-0")
          rcpt {:simulation? false
                :signers pks
                :signatures (into {} (map (fn [pk] [pk "aabb"]) pks))
                :config-cid cfg-cid
                :rollback-target-cid rb-cid
                :target-cid cid1
                :receipt-id "rcpt-browser-1"}
          res (circle/verify-gate-receipt-persistence-contract
               rcpt
               browser-shell/sanitize-state-for-persistence)]
      (is (:ok? res) (str "Expected browser sanitizer to preserve receipt keys, got: " (pr-str res)))))

  (testing "L2: gate-step rejects non-integer :generation, :seq, :config-seq fail-closed without throwing"
    (let [kps (vec (repeatedly 4 crypto/generate-keypair))
          pks (mapv #(circle/normalize-spki-pubkey (:public-key %)) kps)
          cfg-base {:schema circle/vcs-gate-config-schema
                    :config-seq 1
                    :active-signers pks
                    :w4-ms-signers (subvec pks 0 3)
                    :revoked-signers []
                    :gated-paths ["vcs/bitecho/heads/main"]
                    :lkg-targets {}}
          cfg (assoc cfg-base :config-cid (circle/vcs-gate-config-cid cfg-base))
          s0 (circle/init-gate-state {:genesis-gate-config-cid (:config-cid cfg)})
          [s1 _] (circle/gate-step s0 {:type :gate/sync-genesis-config :generation 1 :config cfg})
          [s-bad-gen fx-gen] (circle/gate-step s1 {:type :gate/advance-pointer :generation "bad" :pointer-path "a" :seq 1})
          [s-bad-seq fx-seq] (circle/gate-step s1 {:type :gate/advance-pointer :generation 1 :pointer-path "a" :seq "bad" :target-cid (vcs-patch/blob-cid "x")})
          [s-bad-cseq fx-cseq] (circle/gate-step s1 {:type :gate/apply-config-update
                                                     :generation 1
                                                     :config (assoc cfg-base :config-seq "bad")})]
      (is (= :invalid-generation (:code (first fx-gen))))
      (is (= :invalid-pointer-seq (:code (first fx-seq))))
      (is (= :invalid-gate-config (:code (first fx-cseq))))
      (is (= 1 (:dropped s-bad-gen)))
      (is (= 1 (:dropped s-bad-seq)))
      (is (= 1 (:dropped s-bad-cseq)))))

  (testing "L3: :edn-tree-v1 rejects CRLF and NUL binary content identically to :unified-diff"
    (let [b0 (fressian/utf8->bytes "hello\n")
          c0 (vcs-patch/blob-cid b0)
          tree {:schema vcs-patch/tree-schema
                :entries {"a.txt" {:cid c0 :mode "100644"}}}
          tree (assoc tree :tree-cid (vcs-patch/compute-tree-cid tree))
          lookup (fn [cid] (when (= cid c0) b0))
          nul-bytes (fressian/utf8->bytes "abc\u0000def")
          r-crlf-cre (vcs-patch/apply-patch tree lookup {:format :edn-tree-v1 :ops [{:op :create :path "b.txt" :content "a\r\nb"}]})
          r-crlf-mod (vcs-patch/apply-patch tree lookup {:format :edn-tree-v1 :ops [{:op :modify :path "a.txt" :content "a\r\nb"}]})
          r-nul-cre (vcs-patch/apply-patch tree lookup {:format :edn-tree-v1 :ops [{:op :create :path "b.bin" :content nul-bytes}]})
          r-nul-mod (vcs-patch/apply-patch tree lookup {:format :edn-tree-v1 :ops [{:op :modify :path "a.txt" :content nul-bytes}]})]
      (is (= :vcs-crlf-not-supported (:error r-crlf-cre)))
      (is (= :vcs-crlf-not-supported (:error r-crlf-mod)))
      (is (= :vcs-binary-or-non-utf8-not-supported (:error r-nul-cre)))
      (is (= :vcs-binary-or-non-utf8-not-supported (:error r-nul-mod))))))

;; =============================================================================
;; S-BIP052-R5: Pure vcs.checkout Planning, Materialization, ENOSPC & Flag Inventory
;; =============================================================================

(defn- make-mem-fs
  [{:keys [free-bytes fail-enospc-on-path]}]
  (let [log (atom {:dirs [] :files {} :modes {}})]
    {:log log
     :fs-ops {:check-free-space! (fn [_dir needed]
                                   (if (and (some? free-bytes) (< (long free-bytes) (long needed)))
                                     {:ok? false :error :vcs-enospc :free-bytes free-bytes :needed-bytes needed}
                                     {:ok? true}))
              :mkdir! (fn [path mode]
                        (swap! log update :dirs conj {:path path :mode mode})
                        {:ok? true})
              :write-file! (fn [path ba mode]
                             (if (and fail-enospc-on-path (str/ends-with? path fail-enospc-on-path))
                               {:ok? false :error :vcs-enospc :path path}
                               (do
                                 (swap! log (fn [m]
                                              (-> m
                                                  (assoc-in [:files path] ba)
                                                  (assoc-in [:modes path] mode))))
                                 {:ok? true})))}}))

(deftest test-s-bip052-r5-vcs-checkout-safety-and-flag-inventory
  (testing "50-trial generative property: plan-checkout, materialize-checkout! (0700 dir, 100644/100755 modes), and plan-export-git"
    (let [seg-gen (gen/fmap #(str "p" %) (gen/choose 0 99))
          path-gen (gen/fmap #(str/join "/" %) (gen/vector seg-gen 1 3))
          file-gen (gen/tuple path-gen
                              (gen/fmap #(str "body-" % "\n") (gen/choose 0 9999))
                              (gen/elements ["100644" "100755"]))
          res (tc/quick-check
               50
               (prop/for-all
                [items (gen/vector file-gen 1 6)]
                (let [{:keys [entries blobs]}
                      (reduce (fn [acc [p text mode]]
                                (let [ba (fressian/utf8->bytes text)
                                      cid (vcs-patch/blob-cid ba)]
                                  (-> acc
                                      (assoc-in [:entries p] {:cid cid :mode mode})
                                      (assoc-in [:blobs cid] ba))))
                              {:entries {} :blobs {}}
                              items)
                      tree-base {:schema vcs-patch/tree-schema :entries entries}
                      tcid (vcs-patch/compute-tree-cid tree-base)
                      tree (assoc tree-base :tree-cid tcid)
                      plan (vcs-checkout/plan-checkout tree #(get blobs %) {:expected-tree-cid tcid})
                      {:keys [log fs-ops]} (make-mem-fs {:free-bytes (* 10 1024 1024)})
                      mat (vcs-checkout/materialize-checkout! plan "/tmp/sandbox-ws" fs-ops)
                      git-exp (vcs-checkout/plan-export-git tree #(get blobs %) {:branch "main" :commit-message "wave2" :timestamp-sec 1700000000})
                      state @log]
                  (and (:ok? plan)
                       (= tcid (:tree-cid plan))
                       (= (count entries) (count (:files plan)))
                       (:ok? mat)
                       (= "0700" (:mode (first (:dirs state))))
                       (every? (fn [[p {:keys [mode]}]]
                                 (= mode (get-in state [:modes (str "/tmp/sandbox-ws/" p)])))
                               entries)
                       (:ok? git-exp)
                       (str/includes? (:stream git-exp) "commit refs/heads/main\n"))))
               :seed 20261219)]
      (is (:pass? res) (str "S-BIP052-R5 generative checkout failed: " (pr-str res)))))

  (testing "Prism L2 byte cap, ENOSPC fail-closed, traversal rejection, and tampered blob CID"
    (let [ba (fressian/utf8->bytes "hello world\n")
          cid (vcs-patch/blob-cid ba)
          tree {:schema vcs-patch/tree-schema
                :entries {"bin/run.sh" {:cid cid :mode "100755"}}}
          tree (assoc tree :tree-cid (vcs-patch/compute-tree-cid tree))
          lookup (fn [c] (when (= c cid) ba))
          ;; Byte cap exceeded
          cap-res (vcs-checkout/plan-checkout tree lookup {:max-checkout-bytes 4})
          ;; Tampered blob CID
          tamper-res (vcs-checkout/plan-checkout tree (fn [_] (fressian/utf8->bytes "evil\n")))
          ;; Traversal path in tree rejected
          bad-tree {:schema vcs-patch/tree-schema
                    :entries {"../escape.sh" {:cid cid :mode "100644"}}}
          trav-res (vcs-checkout/plan-checkout bad-tree lookup)
          ;; ENOSPC on free-space check
          plan-ok (vcs-checkout/plan-checkout tree lookup)
          {:keys [fs-ops]} (make-mem-fs {:free-bytes 2})
          enospc-pre (vcs-checkout/materialize-checkout! plan-ok "/tmp/ws" fs-ops)
          ;; ENOSPC mid-write
          {fs-mid :fs-ops} (make-mem-fs {:free-bytes 1000 :fail-enospc-on-path "bin/run.sh"})
          enospc-mid (vcs-checkout/materialize-checkout! plan-ok "/tmp/ws" fs-mid)]
      (is (= :vcs-checkout-too-large (:error cap-res)))
      (is (= :vcs-blob-cid-mismatch (:error tamper-res)))
      (is (= :vcs-invalid-path (:error trav-res)))
      (is (= :vcs-enospc (:error enospc-pre)))
      (is (= :vcs-enospc (:error enospc-mid)))
      ;; L1: nil/non-integer :max-checkout-bytes fails closed without NPE/ClassCastException
      (is (= :vcs-invalid-checkout-cap (:error (vcs-checkout/plan-checkout tree lookup {:max-checkout-bytes nil}))))
      (is (= :vcs-invalid-checkout-cap (:error (vcs-checkout/plan-checkout tree lookup {:max-checkout-bytes "bad"}))))
      ;; L2: plan-export-git rejects newline header injection and NUL binary blobs
      (is (= :vcs-invalid-git-ref (:error (vcs-checkout/plan-export-git tree lookup {:branch "main\ndeleteall"}))))
      (is (= :vcs-invalid-git-header (:error (vcs-checkout/plan-export-git tree lookup {:author-name "bad\nname"}))))
      (let [bin-ba (fressian/utf8->bytes "abc\u0000def")
            bin-cid (vcs-patch/blob-cid bin-ba)
            bin-tree {:schema vcs-patch/tree-schema :entries {"a.bin" {:cid bin-cid :mode "100644"}}}]
        (is (= :vcs-binary-or-non-utf8-not-supported
               (:error (vcs-checkout/plan-export-git bin-tree (fn [_] bin-ba))))))))

  (testing "Rule 6 CLI flag inventory parity for --tree-cid, --out-dir, --max-checkout-bytes"
    (doseq [flag ["--tree-cid" "--out-dir" "--max-checkout-bytes"]]
      (is (some #(= flag (:flag %)) flags/flag-registry) (str "Missing from flags/flag-registry: " flag))
      (is (contains? (set cli/known-command-flags) flag) (str "Missing from cli/known-command-flags: " flag))
      (is (contains? cli/ctl-allowed-flags-set flag) (str "Missing from cli/ctl-allowed-flags-set: " flag))
      (is (true? (:ok? (schema/validate-cli-flags "ctl" [flag "v"] cli/ctl-allowed-flags-set)))))))

(deftest test-bip052-wave2-hardening-l1-l2-cli-and-datalog-projection
  (let [ba (fressian/utf8->bytes "hello\n")
        cid (vcs-patch/blob-cid ba)
        tree {:schema vcs-patch/tree-schema
              :entries {"nested/dir/file.txt" {:cid cid :mode "100644"}}}
        tcid (vcs-patch/compute-tree-cid tree)
        tree (assoc tree :tree-cid tcid)
        lookup (fn [c] (when (= c cid) ba))
        plan (vcs-checkout/plan-checkout tree lookup)]

    (testing "Axiom L1 / Lumen L1 / Prism L2: materialize-checkout! revalidates plan, requires check-free-space!, and mkdirs nested parents"
      (let [{:keys [log fs-ops]} (make-mem-fs {:free-bytes 4096})
            ok-res (vcs-checkout/materialize-checkout! plan "/tmp/ws" fs-ops)
            dirs (mapv :path (:dirs @log))
            ;; Missing check-free-space! fails closed (Prism L2)
            no-fs-chk (vcs-checkout/materialize-checkout! plan "/tmp/ws" (dissoc fs-ops :check-free-space!))
            ;; Tampered mode "0777" fails closed (Axiom/Lumen L1)
            bad-mode-plan (assoc-in plan [:files 0 :mode] "0777")
            bad-mode-res (vcs-checkout/materialize-checkout! bad-mode-plan "/tmp/ws" fs-ops)
            ;; Mismatched total-bytes fails closed
            bad-tot-res (vcs-checkout/materialize-checkout! (assoc plan :total-bytes 999) "/tmp/ws" fs-ops)]
        (is (:ok? ok-res))
        (is (some #(= "/tmp/ws" %) dirs))
        (is (some #(= "/tmp/ws/nested/dir" %) dirs))
        (is (= :vcs-missing-free-space-check (:error no-fs-chk)))
        (is (= :vcs-invalid-mode (:error bad-mode-res)))
        (is (= :vcs-invalid-checkout-plan (:error bad-tot-res)))))

    (testing "Axiom L2 / Lumen L2: BigInt/huge cap & timestamp bounds + strict git ref validation"
      (let [huge-val #?(:clj 99999999999999999999N :cljs 9007199254740992)]
        (is (= :vcs-invalid-checkout-cap (:error (vcs-checkout/plan-checkout tree lookup {:max-checkout-bytes huge-val}))))
        (is (= :vcs-invalid-git-header (:error (vcs-checkout/plan-export-git tree lookup {:timestamp-sec -1}))))
        (is (= :vcs-invalid-git-header (:error (vcs-checkout/plan-export-git tree lookup {:timestamp-sec huge-val}))))
        (doseq [bad-ref [".hidden" "a/.hidden" "refs.lock" "a/b.lock/c" "bad..ref"]]
          (is (= :vcs-invalid-git-ref (:error (vcs-checkout/plan-export-git tree lookup {:branch bad-ref})))
              (str "Should reject git-invalid ref: " bad-ref)))))

    (testing "Lumen seq 218 L3: parse-vcs-ctl-command parses checkout/export-git and fails closed on bad flags/args"
      (let [p-chk (vcs-checkout/parse-vcs-ctl-command ["vcs" "checkout" "--tree-cid" tcid "--out-dir" "/tmp/out" "--max-checkout-bytes" "1048576"])
            p-pos (vcs-checkout/parse-vcs-ctl-command ["vcs" "checkout" tcid "/tmp/out"])
            p-git (vcs-checkout/parse-vcs-ctl-command ["vcs" "export-git" "--tree-cid" tcid "--out" "/tmp/out.fi"])
            p-bad-flag (vcs-checkout/parse-vcs-ctl-command ["vcs" "checkout" "--tree-cid" tcid "--out-dir" "/tmp/out" "--bogus" "1"])
            p-bad-cid (vcs-checkout/parse-vcs-ctl-command ["vcs" "checkout" "--tree-cid" "not-a-cid" "--out-dir" "/tmp/out"])]
        (is (:ok? p-chk))
        (is (= :vcs/checkout (:op p-chk)))
        (is (= tcid (:tree-cid p-chk)))
        (is (= "/tmp/out" (:out-dir p-chk)))
        (is (= 1048576 (:max-checkout-bytes p-chk)))
        (is (:ok? p-pos))
        (is (= tcid (:tree-cid p-pos)))
        (is (:ok? p-git))
        (is (= :vcs/export-git (:op p-git)))
        (is (false? (:ok? p-bad-flag)))
        (is (false? (:ok? p-bad-cid)))))

    (testing "BIP-052 §2.3.1: project-vcs-lifecycle-datoms projects :entity/{issue,bip,patch,commit} deterministically"
      (let [d-commit (vcs-checkout/project-vcs-lifecycle-datoms
                      {:entity/type :entity/commit
                       :entity/id "commit-1"
                       :repo "bitecho"
                       :pointer-path "vcs/bitecho/heads/main"
                       :tree-cid tcid
                       :seq 42
                       :tx 100})
            d-bad (vcs-checkout/project-vcs-lifecycle-datoms
                   {:entity/type :entity/unknown :entity/id "x" :tx 1})]
        (is (:ok? d-commit))
        (is (some #(= ["commit-1" :vcs/tree-cid tcid 100] %) (:datoms d-commit)))
        (is (some #(= ["commit-1" :entity/type :entity/commit 100] %) (:datoms d-commit)))
        (is (= :vcs-invalid-lifecycle-entity (:error d-bad)))))))

(deftest test-bip052-cli-vcs-wiring-end-to-end
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (or (:public-key kp) (:public kp)))
        priv-bytes (or (:private-key kp) (:private kp))
        blob-bytes (fressian/utf8->bytes "hello\nbip052\n")
        blob-cid (vcs-patch/blob-cid blob-bytes)
        tree {:schema vcs-patch/tree-schema
              :entries {"README.md" {:cid blob-cid
                                     :mode "100644"}}}
        tree-bytes (fressian/utf8->bytes (pr-str tree))
        tree-cid (vcs-patch/blob-cid tree-bytes)
        st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "bitecho.org/dev"})
                (assoc-in [:artifact-blobs tree-cid] {:blob/cid tree-cid :blob/bytes tree-bytes})
                (assoc-in [:artifact-blobs blob-cid] {:blob/cid blob-cid :blob/bytes blob-bytes}))]

    (testing "CLI verb registration, help catalog, and build-cmd-map for `vcs`"
      (is (contains? cli/all-recognized-cli-verbs-set "vcs"))
      (let [hp (cli/public-help-payload "vcs")]
        (is (true? (get hp "ok")))
        (is (= "vcs" (get hp "verb"))))
      (let [cm (cli/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" tree-cid "--out-dir" "/tmp/vcs-out" "--max-checkout-bytes" "4096"])]
        (is (= "vcs" (get cm "cmd")))
        (is (= "checkout" (get cm "subcommand")))
        (is (= tree-cid (get cm "tree_cid")))
        (is (= "/tmp/vcs-out" (get cm "out_dir")))
        (is (= "4096" (str (get cm "max_checkout_bytes"))))))

    (testing "hub-dispatch/handle-command dispatches `vcs checkout` and `vcs export-git` cleanly"
      (let [cm-chk (cli/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" tree-cid "--out-dir" "/tmp/vcs-out"])
            r-chk (hub-dispatch/handle-command st0 cm-chk priv-bytes "bitecho.org/dev")
            cm-git (cli/build-cmd-map "vcs" ["vcs" "export-git" "--tree-cid" tree-cid "--out" "/tmp/vcs.fi"])
            r-git (hub-dispatch/handle-command st0 cm-git priv-bytes "bitecho.org/dev")]
        (is (true? (get-in r-chk [:response "ok"])) (pr-str (:response r-chk)))
        (is (= "checkout" (get-in r-chk [:response "op"])))
        (is (= 1 (get-in r-chk [:response "files_count"])))
        (is (some #(= :vcs-materialize-checkout (:effect %)) (:effects r-chk)))
        (is (true? (get-in r-git [:response "ok"])) (pr-str (:response r-git)))
        (is (= "export-git" (get-in r-git [:response "op"])))
        (is (string? (get-in r-git [:response "stream"])))
        (is (str/includes? (get-in r-git [:response "stream"]) "README.md"))
        (is (some #(= :vcs-export-git (:effect %)) (:effects r-git)))))

    (testing "Fail-closed error paths emit counted diagnostics (Rule 5)"
      (let [r-bad-sub (hub-dispatch/handle-command
                       st0 (cli/build-cmd-map "vcs" ["vcs" "bogus" "--tree-cid" tree-cid]) priv-bytes "bitecho.org/dev")
            r-missing (hub-dispatch/handle-command
                       (update st0 :artifact-blobs dissoc tree-cid)
                       (cli/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" tree-cid "--out-dir" "/tmp/vcs-out"])
                       priv-bytes "bitecho.org/dev")]
        (is (false? (get-in r-bad-sub [:response "ok"])))
        (is (= "vcs-unknown-subcommand" (get-in r-bad-sub [:response "error"])))
        (is (some #(= :diagnose (:effect %)) (:effects r-bad-sub)))
        (is (false? (get-in r-missing [:response "ok"])))
        (is (= "vcs-missing-tree-blob" (get-in r-missing [:response "error"])))
        (is (some #(= :diagnose (:effect %)) (:effects r-missing)))))

    (testing "Shared shell bridge writes export-git stream and materializes checkout via injected IO"
      (let [written (atom {})
            sa (atom st0)
            cm-git (cli/build-cmd-map "vcs" ["vcs" "export-git" "--tree-cid" tree-cid "--out" "/tmp/vcs.fi"])
            r-git (hub-dispatch/handle-command st0 cm-git priv-bytes "bitecho.org/dev")
            out-git (ln-shared/maybe-write-artifact-out-file!
                     "vcs" cm-git (:response r-git) sa
                     {:write-bytes-atomic! (fn [p bs] (swap! written assoc p bs))})
            cm-chk (cli/build-cmd-map "vcs" ["vcs" "checkout" "--tree-cid" tree-cid "--out-dir" "/tmp/vcs-out"])
            r-chk (hub-dispatch/handle-command st0 cm-chk priv-bytes "bitecho.org/dev")
            out-chk (ln-shared/maybe-write-artifact-out-file!
                     "vcs" cm-chk (:response r-chk) sa
                     {:materialize-vcs-checkout! (fn [plan dest]
                                                   (swap! written assoc dest (count (:files plan)))
                                                   {:ok? true :files-written (count (:files plan))})})]
        (is (true? (:applied? out-git)))
        (is (true? (:ok? out-git)))
        (is (nil? (get (:response out-git) "stream")))
        (is (contains? @written "/tmp/vcs.fi"))
        (is (true? (:applied? out-chk)))
        (is (true? (:ok? out-chk)))
        (is (= 1 (get @written "/tmp/vcs-out")))))))
