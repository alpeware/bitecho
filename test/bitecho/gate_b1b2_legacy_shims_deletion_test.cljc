(ns bitecho.gate-b1b2-legacy-shims-deletion-test
  "Gate G-B1/B2 Strict-TDD `clojure.test.check` verification suite (Rules 1, 2, 5, 6):
   - (a) Canonical `wait --events-out <file> [--timeout-ms N] [--types ...]` skips keystore loading,
         tails with inode-aware rotation support, warns loudly on `--events-out` mismatch against
         `control.json`, and emits clean JSON stdout (Lumen 793).
   - (b) Top-level CLI `argv[0]` ONLY accepts canonical verbs (`connect`, `ctl`, `get`, `inbox`,
         `list`, `lock`, `put`, `query`, `send`, `serve`, `spend`, `transfer`, `wait`, `mcp`,
         `help`, `faucet-claim`); ALL deprecated top-level verbs fail closed with a clear
         structured error naming the canonical replacement.
   - (c) `ctl <subverb>` and `serve` JSON wire commands in `build-cmd-map-inner` remain 100% functional.
   - (d) Empty-argv default in `cli.cljc`, `args.cljc`, `node_main.cljs`, `shell/light_node.clj`,
         and `scripts/light-node.sh` is `\"get\"` (NOT `\"status\"`).
   - (e) `:legacy-file-0600` plaintext `node-identity.edn` fallback is refused fail-closed across
         pure `key-provider`, JVM light-node, Node light-node, and full-node with clear remediation.
   - (f) `--ephemeral-keystore` flag (in `config/flags.cljc` `flag-registry` + flag inventory) enables
         zero-passphrase throwaway probes using `:ephemeral-memory` tier without writing plaintext keys.
   - (g) `resources/public/legacy.html`, `resources/public/legacy.js`, `resources/public/legacy.js.sri`
         are deleted and no live script/route references them (while preserving Hive Chat `index.html`
         and `BUG-BUILD-BROWSER-CLOBBERS-CHAT-INDEX`)."
  (:require [bitecho.config.flags :as flags]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.hub.identity :as hub-id]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.args :as ln-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [bitecho.shell.identity :as shell-identity])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            #?(:clj [clojure.data.json :as json])
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.io File PrintWriter StringWriter]
                   [java.nio.file Files StandardCopyOption]
                   [java.nio.file.attribute FileAttribute])))

(def ^:private expected-canonical-top-level-verbs
  #{"connect" "ctl" "get" "inbox" "list" "lock" "put" "query"
    "send" "serve" "spend" "transfer" "wait" "mcp" "help" "faucet-claim"})

(def ^:private deprecated-sample-verbs
  ["status" "wait-event" "broadcast" "artifact-get" "artifact-put" "artifact-list"
   "artifact-revoke" "offer" "accept" "close" "identity" "account" "petname-set"
   "petname-resolve" "petname-list" "storage-put" "storage-get" "storage-list"
   "bounty-create" "bounty-settle" "lock-intent" "release-intent" "refund-intent"
   "settle-intent" "directory-lookup" "directory-register" "subscribe-subnets"
   "backup-put" "backup-restore" "identity-migrate" "statusz" "daemon"])

;; =============================================================================
;; (a) Canonical `wait --events-out <file> [--timeout-ms N] [--types ...]`
;; =============================================================================

(defspec ^{:fast true
           :doc "G-B2a (a): Canonical `wait --events-out <file> [--timeout-ms N] [--types ...]` enters read-only file-tail :wait-event mode (zero keystore), parses --types, and filters accurately."}
  prop-canonical-wait-events-out-parses-and-filters 40
  (prop/for-all [fname (gen/not-empty gen/string-alphanumeric)
                 timeout-ms (gen/choose 50 60000)
                 ev-types (gen/not-empty
                           (gen/vector-distinct
                            (gen/elements ["broadcast-received" "message-received"
                                           "offer-received" "channel-opened" "p2p-connected"])
                            {:min-elements 1 :max-elements 3}))
                 extra-type (gen/elements ["transfer-received" "diagnostic" "channel-closed"])]
                (let [ev-path (str "/tmp/" fname ".jsonl")
                      types-csv (str/join "," ev-types)
                      argv ["wait" "--events-out" ev-path "--timeout-ms" (str timeout-ms) "--types" types-csv]
                      parsed (ln-args/parse-light-node-args argv {:getenv (constantly nil)
                                                                  :default-state-dir "/tmp/ln-test"})
                      matched-ev {"event" (first ev-types) "text" "hello"}
                      unmatched-ev {"event" extra-type "text" "skip"}]
                  (and (= :wait-event (:mode parsed))
                       (= "wait" (:verb parsed))
                       (= ev-path (:events-out parsed))
                       (= timeout-ms (:timeout-ms parsed))
                       (= (set ev-types) (:types parsed))
                       (nil? (:cli-flag-error parsed))
                       (true? (hub-ops/event-matches-wait-filter? matched-ev parsed))
                       (false? (hub-ops/event-matches-wait-filter? unmatched-ev parsed))))))

;; =============================================================================
;; (b) Canonical Top-Level CLI Verbs ONLY; Deprecated Verbs Fail Closed
;; =============================================================================

(defspec ^{:fast true
           :doc "G-B2a (b1): Every canonical top-level verb is accepted by args/parse-light-node-args."}
  prop-canonical-top-level-verbs-accepted 40
  (prop/for-all [verb (gen/elements (vec (sort expected-canonical-top-level-verbs)))]
                (let [parsed (ln-args/parse-light-node-args [verb] {:getenv (constantly nil)
                                                                    :default-state-dir "/tmp/ln-test"})]
                  (and (not= :invalid-cli-flags (:mode parsed))
                       (nil? (:cli-flag-error parsed))
                       (= verb (:verb parsed))))))

(defspec ^{:fast true
           :doc "G-B2a (b2): Every deprecated top-level CLI verb fails closed with a structured error naming its canonical replacement (Rule 5)."}
  prop-deprecated-top-level-verbs-fail-closed-with-replacement 60
  (prop/for-all [verb (gen/elements deprecated-sample-verbs)]
                (let [parsed (ln-args/parse-light-node-args [verb "--state-dir" "/tmp/ln-test"]
                                                            {:getenv (constantly nil)
                                                             :default-state-dir "/tmp/ln-test"})
                      err (:cli-flag-error parsed)
                      repl (get err "canonical_replacement")
                      hint (str (get err "hint"))]
                  (and (= :invalid-cli-flags (:mode parsed))
                       (map? err)
                       (false? (get err "ok"))
                       (= "deprecated-top-level-verb" (get err "error"))
                       (= verb (get err "verb"))
                       (string? repl)
                       (contains? expected-canonical-top-level-verbs repl)
                       (str/includes? hint repl)))))

(defspec ^{:fast true
           :doc "G-B2a (b3): Unknown garbage top-level verbs fail closed with unknown-top-level-verb."}
  prop-unknown-top-level-verbs-fail-closed 30
  (prop/for-all [suffix (gen/not-empty (gen/fmap #(apply str %) (gen/vector gen/char-alpha 4 10)))]
                (let [verb (str "nonexistent-verb-" suffix)
                      parsed (ln-args/parse-light-node-args [verb] {:getenv (constantly nil)
                                                                    :default-state-dir "/tmp/ln-test"})
                      err (:cli-flag-error parsed)]
                  (and (= :invalid-cli-flags (:mode parsed))
                       (false? (get err "ok"))
                       (= "unknown-top-level-verb" (get err "error"))
                       (= (str/lower-case verb) (get err "verb"))))))

;; =============================================================================
;; (c) `ctl <subverb>` & `serve` JSON Wire Commands Preserved 100%
;; =============================================================================

(defspec ^{:fast true
           :doc "G-B2a (c): `ctl <subverb>` and `serve` wire `build-cmd-map-inner` remain 100% functional for all domain/subverb commands."}
  prop-ctl-subverbs-and-serve-wire-preserved 50
  (prop/for-all [subverb (gen/elements ["status" "broadcast" "artifact-put" "artifact-put-chunked"
                                        "artifact-get" "wait" "inbox" "offer" "accept"
                                        "petname-set" "storage-put" "backup-put"
                                        "identity-migrate" "statusz"])]
                (let [parsed (ln-args/parse-light-node-args ["ctl" "--state-dir" "/tmp/ln-test" subverb]
                                                            {:getenv (constantly nil)
                                                             :default-state-dir "/tmp/ln-test"})
                      cmd-map (cli/build-cmd-map subverb [])
                      desugared (cli/desugar-cli-cmd-map {"cmd" subverb})]
                  (and (= :ctl (:mode parsed))
                       (= subverb (:ctl-subverb parsed))
                       (nil? (:cli-flag-error parsed))
                       (map? cmd-map)
                       (string? (get cmd-map "cmd"))
                       (map? desugared)
                       (contains? cli/canonical-cli-verbs-set (get desugared "canonical_cmd"))))))

;; =============================================================================
;; (d) Empty-Argv Default is `"get"` (NOT `"status"`)
;; =============================================================================

(defspec ^{:fast true
           :doc "G-B2a (d): Empty argv and flag-only argv default to canonical `\"get\"` (not deprecated `\"status\"`)."}
  prop-empty-argv-defaults-to-get 30
  (prop/for-all [dir-suffix (gen/not-empty gen/string-alphanumeric)]
                (let [sd (str "/tmp/ln-" dir-suffix)
                      p-empty (ln-args/parse-light-node-args [] {:getenv (constantly nil) :default-state-dir sd})
                      p-flags (ln-args/parse-light-node-args ["--state-dir" sd] {:getenv (constantly nil) :default-state-dir sd})
                      cli-empty-vec (cli/parse-cli-command [])
                      cli-empty-str (cli/parse-cli-command "")]
                  (and (= :one-shot (:mode p-empty))
                       (= "get" (:verb p-empty))
                       (= "get" (get-in p-empty [:cmd-map "canonical_cmd"]))
                       (nil? (:cli-flag-error p-empty))
                       (= :one-shot (:mode p-flags))
                       (= "get" (:verb p-flags))
                       (= "get" (get-in p-flags [:cmd-map "canonical_cmd"]))
                       (true? (:ok? cli-empty-vec))
                       (= "get" (:verb cli-empty-vec))
                       (false? (:deprecated? cli-empty-vec))
                       (empty? (:diagnostics cli-empty-vec))
                       (true? (:ok? cli-empty-str))
                       (= "get" (:verb cli-empty-str))
                       (false? (:deprecated? cli-empty-str))))))

;; =============================================================================
;; (e) & (f) Retire `:legacy-file-0600` Fallback + Wire `--ephemeral-keystore`
;; =============================================================================

(defspec ^{:fast true
           :doc "G-B2b (e+f): Keystore load policy never yields :legacy-file-0600, refuses plaintext fallback fail-closed with remediation, and allows zero-passphrase --ephemeral-keystore probes."}
  prop-keystore-load-mode-retires-legacy-and-supports-ephemeral 60
  (prop/for-all [has-enc? gen/boolean
                 has-legacy? gen/boolean
                 has-pw? gen/boolean
                 ephemeral? gen/boolean]
                (let [pw (when has-pw? "correct-horse-battery-staple")
                      plan (kp/resolve-keystore-load-mode {:has-encrypted? has-enc?
                                                           :has-legacy-plaintext? has-legacy?
                                                           :passphrase pw
                                                           :ephemeral-keystore? ephemeral?})]
                  (and (not= :legacy-file-0600 (:tier plan))
                       (not (contains? kp/security-tiers :legacy-file-0600))
                       (cond
                         ephemeral?
                         (and (true? (:ok? plan))
                              (= :ephemeral-memory (:mode plan))
                              (= :ephemeral-memory (:tier plan)))

                         has-enc?
                         (if has-pw?
                           (and (true? (:ok? plan))
                                (= :unlock-encrypted (:mode plan))
                                (= :encrypted-keystore-0600 (:tier plan)))
                           (and (false? (:ok? plan))
                                (= :keystore-unlock-failed (:error plan))))

                         has-legacy?
                         (if has-pw?
                           (and (true? (:ok? plan))
                                (= :migrate-legacy-to-encrypted (:mode plan))
                                (= :encrypted-keystore-0600 (:tier plan)))
                           (and (false? (:ok? plan))
                                (= :plaintext-keystore-retired (:error plan))
                                (string? (:hint plan))
                                (str/includes? (:hint plan) "--ephemeral-keystore")
                                (some #(= :plaintext-keystore-retired (:reason %)) (:diagnostics plan))))

                         :else
                         (if has-pw?
                           (and (true? (:ok? plan))
                                (= :create-encrypted (:mode plan))
                                (= :encrypted-keystore-0600 (:tier plan)))
                           (and (false? (:ok? plan))
                                (= :plaintext-keystore-retired (:error plan))
                                (string? (:hint plan))
                                (str/includes? (:hint plan) "--ephemeral-keystore")
                                (some #(= :plaintext-keystore-retired (:reason %)) (:diagnostics plan)))))))))

(defspec ^{:fast true
           :doc "G-B2b (f): `--ephemeral-keystore` is registered in flag-registry, parsed strictly as boolean, and normalized into keystore opts."}
  prop-ephemeral-keystore-flag-strict-parsing 30
  (prop/for-all [verb (gen/elements ["get" "put" "send" "serve" "query"])
                 bad-val (gen/elements ["" "0" "1" "yes" "no" "maybe"])]
                (let [p-on (ln-args/parse-light-node-args [verb "--ephemeral-keystore"]
                                                          {:getenv (constantly nil) :default-state-dir "/tmp/ln"})
                      p-eq-true (ln-args/parse-light-node-args [verb "--ephemeral-keystore=true"]
                                                               {:getenv (constantly nil) :default-state-dir "/tmp/ln"})
                      p-eq-false (ln-args/parse-light-node-args [verb "--ephemeral-keystore=false"]
                                                                {:getenv (constantly nil) :default-state-dir "/tmp/ln"})
                      p-bad (ln-args/parse-light-node-args [verb (str "--ephemeral-keystore=" bad-val)]
                                                           {:getenv (constantly nil) :default-state-dir "/tmp/ln"})
                      norm-on (ln-shared/normalize-keystore-opts p-on)]
                  (and (true? (:ephemeral-keystore? p-on))
                       (true? (:ephemeral-keystore? p-eq-true))
                       (not (:ephemeral-keystore? p-eq-false))
                       (true? (:ephemeral-keystore? norm-on))
                       (not= :invalid-cli-flags (:mode p-on))
                       (= :invalid-cli-flags (:mode p-bad))
                       (= "invalid-bool-flag-value" (get-in p-bad [:cli-flag-error "error"]))))))

(deftest ^:fast test-flag-registry-and-defaults-retire-legacy-file-0600
  (testing "--ephemeral-keystore is registered in config/flags flag-registry and public CLI help"
    (let [entry (first (filter #(= "--ephemeral-keystore" (:flag %)) flags/flag-registry))]
      (is (some? entry))
      (is (= :ephemeral-keystore? (:config-key entry)))
      (is (= :boolean (:type entry)))
      (is (false? (:default entry)))
      (is (true? (:security-relevant? entry)))
      (is (true? (:wired? entry)))
      (is (contains? (set cli/known-command-flags) "--ephemeral-keystore"))
      (is (contains? (set cli/public-help-command-flags) "--ephemeral-keystore"))
      (is (contains? ln-args/bool-cli-flags "--ephemeral-keystore"))))

  (testing "Pure defaults and make-memory-key-provider never fall back to :legacy-file-0600"
    (is (not (contains? kp/security-tiers :legacy-file-0600)))
    (is (not= :legacy-file-0600 (:keystore-security-tier (flags/build-security-flags-echo {}))))
    (is (not= "legacy-file-0600" (get (flags/security-flags->wire {}) "keystore_security_tier")))
    (is (not= :legacy-file-0600 (:keystore-security-tier (hub-pers/init-light-state {:pubkey-hex "aa"} {}))))
    (is (not= "legacy-file-0600" (get-in (hub-id/exec-backup-status {}) [:response "keystore_security_tier"])))
    (let [thrown (try
                   (kp/make-memory-key-provider (apply str (repeat 64 "a")) :legacy-file-0600)
                   nil
                   (catch #?(:clj Exception :cljs :default) e e))]
      (is (some? thrown))
      (is (= :plaintext-keystore-retired (:error (ex-data thrown)))))))

;; =============================================================================
;; JVM Shell Integration & Asset Deletion Verification (a, d, e, f, g)
;; =============================================================================

#?(:clj
   (defn- delete-tree! [^File f]
     (when (and f (.exists f))
       (doseq [child (reverse (file-seq f))]
         (try (io/delete-file child) (catch Exception _ nil))))))

#?(:clj
   (deftest ^:fast test-jvm-canonical-wait-events-out-skips-keystore-rotates-and-warns
     (testing "Canonical `wait --events-out` skips keystore, warns on control.json mismatch, drains across rotate-1 inode swap, and outputs clean JSON"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-gate-b2-wait-" (into-array FileAttribute [])))
             state-dir (.getAbsolutePath tmp-dir)
             events-file (io/file tmp-dir "custom-events.jsonl")
             rotated-file (io/file tmp-dir "custom-events.jsonl.1")
             other-file (io/file tmp-dir "daemon-events.jsonl")
             sw-out (StringWriter.)
             sw-err (StringWriter.)]
         (try
           ;; Write control.json pointing to a DIFFERENT events_out path
           (spit (io/file tmp-dir "control.json")
                 (json/write-str {"port" 59991 "token" "tok" "pid" 1 "events_out" (.getAbsolutePath other-file)}))
           ;; Seed active file with an earlier event
           (spit events-file (str (json/write-str {"event" "diagnostic" "timestamp_ms" 100}) "\n"))
           (let [waiter (future
                          (binding [*err* (PrintWriter. sw-err true)]
                            (jvm-ln/run-wait-event!
                             (assoc (jvm-ln/parse-light-node-args
                                     ["wait" "--state-dir" state-dir
                                      "--events-out" (.getAbsolutePath events-file)
                                      "--timeout-ms" "3000"
                                      "--types" "broadcast-received"])
                                    :out-writer (PrintWriter. sw-out true)))))]
             (Thread/sleep 120)
             ;; Append non-matching event + matching event, then rotate active -> .1 and create fresh active inode
             (spit events-file (str (json/write-str {"event" "message-received" "text" "ignored-type" "timestamp_ms" 200}) "\n") :append true)
             (spit events-file (str (json/write-str {"event" "broadcast-received" "text" "rotated-match" "timestamp_ms" 300}) "\n") :append true)
             (Files/move (.toPath events-file) (.toPath rotated-file)
                         (into-array StandardCopyOption [StandardCopyOption/ATOMIC_MOVE StandardCopyOption/REPLACE_EXISTING]))
             (spit events-file (str (json/write-str {"event" "diagnostic" "timestamp_ms" 400}) "\n"))
             (let [res (deref waiter 5000 {:ok? false :error "future-timeout"})
                   out-str (str/trim (.toString sw-out))
                   err-str (.toString sw-err)
                   parsed-out (when-not (str/blank? out-str) (json/read-str out-str))]
               (is (true? (:ok? res)) (str "Expected wait ok, got: " (pr-str res)))
               (is (= "broadcast-received" (get-in res [:event "event"])))
               (is (= "rotated-match" (get-in res [:event "text"])))
               (is (= "rotated-match" (get parsed-out "text")) "stdout must be clean single JSON event")
               (is (str/includes? err-str "events-out-mismatch")
                   (str "Expected loud events-out-mismatch warning on stderr, got: " err-str))
               ;; Zero keystore files created!
               (is (not (.exists (io/file tmp-dir "identity" "node-identity.edn"))))
               (is (not (.exists (io/file tmp-dir "identity" "keystore.enc.edn"))))))
           (finally
             (delete-tree! tmp-dir)))))))

#?(:clj
   (deftest ^:fast test-jvm-keystore-refuses-plaintext-and-allows-ephemeral
     (testing "JVM identity refuses :legacy-file-0600 plaintext fallback fail-closed (fresh + legacy dir) and supports zero-passphrase --ephemeral-keystore"
       (let [fresh-dir (.toFile (Files/createTempDirectory "bitecho-gate-b2-fresh-" (into-array FileAttribute [])))
             legacy-dir (.toFile (Files/createTempDirectory "bitecho-gate-b2-legacy-" (into-array FileAttribute [])))
             eph-dir (.toFile (Files/createTempDirectory "bitecho-gate-b2-eph-" (into-array FileAttribute [])))]
         (try
           ;; 1. Fresh dir without passphrase or --ephemeral-keystore -> fail-closed :plaintext-keystore-retired
           (let [r-fresh (shell-identity/load-key-provider-identity! (.getAbsolutePath fresh-dir) :light-node {})]
             (is (false? (:ok? r-fresh)))
             (is (= :plaintext-keystore-retired (:error r-fresh)))
             (is (string? (:hint r-fresh)))
             (is (not (.exists (io/file fresh-dir "identity" "node-identity.edn")))))
           (let [ex (try (jvm-ln/load-or-create-light-identity! (.getAbsolutePath fresh-dir) {}) nil (catch Exception e e))]
             (is (some? ex))
             (is (= :plaintext-keystore-retired (:error (ex-data ex)))))

           ;; 2. Pre-existing legacy node-identity.edn without passphrase -> fail-closed :plaintext-keystore-retired
           (let [_ (shell-identity/load-or-create-node-identity! (.getAbsolutePath legacy-dir) :light-node)
                 r-leg (shell-identity/load-key-provider-identity! (.getAbsolutePath legacy-dir) :light-node {})]
             (is (false? (:ok? r-leg)))
             (is (= :plaintext-keystore-retired (:error r-leg)))
             (is (string? (:hint r-leg))))

           ;; 3. Pre-existing legacy node-identity.edn WITH passphrase -> still migrates cleanly to encrypted!
           (let [r-mig (shell-identity/load-key-provider-identity! (.getAbsolutePath legacy-dir) :light-node
                                                                   {:passphrase "migrate-secret" :kdf-iterations 100})]
             (is (true? (:ok? r-mig)))
             (is (= :encrypted-keystore-0600 (:keystore-security-tier r-mig)))
             (is (.exists (io/file legacy-dir "identity" "keystore.enc.edn"))))

           ;; 4. --ephemeral-keystore -> succeeds with zero passphrase, :ephemeral-memory tier, zero disk keys
           (let [id-eph (jvm-ln/load-or-create-light-identity! (.getAbsolutePath eph-dir) {:ephemeral-keystore? true})]
             (is (= :ephemeral-memory (:keystore-security-tier id-eph)))
             (is (= :ephemeral-memory (kp/security-tier (:key-provider id-eph))))
             (is (string? (:pubkey-hex id-eph)))
             (is (not (.exists (io/file eph-dir "identity" "node-identity.edn"))))
             (is (not (.exists (io/file eph-dir "identity" "keystore.enc.edn")))))
           (finally
             (delete-tree! fresh-dir)
             (delete-tree! legacy-dir)
             (delete-tree! eph-dir)))))))

#?(:clj
   (deftest ^:fast test-gate-b1b2-legacy-assets-scripts-and-sources-deleted
     (testing "(g) Legacy browser assets deleted and unreferenced across live scripts"
       (is (not (.exists (io/file "resources/public/legacy.html"))))
       (is (not (.exists (io/file "resources/public/legacy.js"))))
       (is (not (.exists (io/file "resources/public/legacy.js.sri"))))
       (let [build-sh (slurp "scripts/build-browser-bundle.sh")
             infra-sh (slurp "scripts/infra_cluster.sh")
             light-sh (slurp "scripts/light-node.sh")
             smoke-sh (slurp "scripts/smoke_light_node_live.sh")
             spec-md (slurp "docs/SPEC.md")]
         ;; build-browser-bundle.sh drops legacy.js/legacy.html generation while keeping Hive Chat guard
         (is (not (str/includes? build-sh "LEGACY_EOF")))
         (is (not (str/includes? build-sh "dist/legacy.html")))
         (is (not (str/includes? build-sh "resources/public/legacy.js")))
         (is (str/includes? build-sh "BUG-BUILD-BROWSER-CLOBBERS-CHAT-INDEX"))
         (is (str/includes? build-sh "resources/public/chat.js"))
         ;; infra_cluster.sh drops legacy.html while keeping ceremony.html
         (is (not (str/includes? infra-sh "legacy.html")))
         (is (str/includes? infra-sh "ceremony.html"))
         ;; light-node.sh defaults empty argv to "get"
         (is (str/includes? light-sh "set -- \"get\""))
         (is (not (str/includes? light-sh "set -- \"status\"")))
         ;; smoke_light_node_live.sh uses canonical wait (not wait-event)
         (is (not (str/includes? smoke-sh "wait-event")))
         (is (str/includes? smoke-sh " wait "))
         ;; SPEC.md updated (Rule 6)
         (is (str/includes? spec-md "--ephemeral-keystore"))))

     (testing "(e) Zero :legacy-file-0600 fallback tier assignments remain across production shells"
       (doseq [path ["src/bitecho/config/flags.cljc"
                     "src/bitecho/full_node_main.cljs"
                     "src/bitecho/hub/identity.cljc"
                     "src/bitecho/hub/persistence.cljc"
                     "src/bitecho/node_main.cljs"
                     "src/bitecho/shell/identity.clj"
                     "src/bitecho/shell/light_node.clj"
                     "src/bitecho/status/core.cljc"]]
         (let [src (slurp path)]
           (is (not (str/includes? src ":legacy-file-0600"))
               (str path " still contains :legacy-file-0600"))
           (is (not (str/includes? src "\"legacy-file-0600\""))
               (str path " still contains \"legacy-file-0600\"")))))))
