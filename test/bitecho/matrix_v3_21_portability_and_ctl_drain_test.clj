(ns bitecho.matrix-v3-21-portability-and-ctl-drain-test
  "Strict TDD tests for MATRIX-V3-21:
   1. `export-state --out <path>` and `import-state --in <path>` CLI & flag inventory (Rule 6).
   2. `run-ctl!` atomic `--out` write with concise summary & fail-closed error on write failure (Rule 5).
   3. `args/build-one-shot-cmd-map` `--in` file hydration (JSON export & raw hex, explicit `--sha256` override).
   4. `node_main.cljs` `run-ctl!` stdout drain before process exit (no 64 KiB pipe truncation)."
  (:require [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [clojure.string :as str]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.args :as args]
            [bitecho.shell.light-node-shared :as ln-shared]))

(def ^:private gen-path-slug
  (gen/fmap #(str "/tmp/bitecho-m21-" % ".json")
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-hex-64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(defspec ^{:doc "MATRIX-V3-21: --out and --in are in known-cli-flags and parsed cleanly for export-state/import-state."}
  prop-export-import-state-cli-flags 30
  (prop/for-all [out-path gen-path-slug
                 in-path gen-path-slug
                 sha gen-hex-64]
                (let [exp-map (cli/build-cmd-map "export-state" ["--out" out-path])
                      imp-map (cli/build-cmd-map "import-state" ["--in" in-path "--sha256" sha])
                      imp-in-only (cli/build-cmd-map "import-state" ["--in" in-path])]
                  (and (contains? (set cli/known-command-flags) "--out")
                       (contains? (set cli/known-command-flags) "--in")
                       (= {"cmd" "export-state" "out" out-path} exp-map)
                       (= {"cmd" "import-state" "in" in-path "sha256" sha} imp-map)
                       (= {"cmd" "import-state" "in" in-path} imp-in-only)))))

(defspec ^{:doc "MATRIX-V3-21: args/build-one-shot-cmd-map hydrates import-state --in from JSON export and preserves explicit --sha256 override."}
  prop-import-state-in-file-hydration 25
  (prop/for-all [in-path gen-path-slug
                 hex-body (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 32))
                 file-sha gen-hex-64
                 override-sha gen-hex-64]
                (let [json-str (str "{\"ok\":true,\"state_hex\":\"" hex-body "\",\"sha256\":\"" file-sha "\"}")
                      io-cbs {:parse-json (fn [s]
                                            (when (= s json-str)
                                              {"ok" true "state_hex" hex-body "sha256" file-sha}))
                              :file-exists? #(= % in-path)
                              :read-utf8! #(when (= % in-path) json-str)}
                      from-json (args/build-one-shot-cmd-map "import-state" ["--in" in-path] io-cbs)
                      with-override (args/build-one-shot-cmd-map "import-state" ["--in" in-path "--sha256" override-sha] io-cbs)
                      missing-file (args/build-one-shot-cmd-map "import-state" ["--in" "/tmp/does-not-exist-m21.json"]
                                                                (assoc io-cbs :file-exists? (constantly false)))]
                  (and (= "import-state" (get from-json "cmd"))
                       (= hex-body (get from-json "state_hex"))
                       (= file-sha (get from-json "sha256"))
                       (= hex-body (get with-override "state_hex"))
                       (= override-sha (get with-override "sha256"))
                       (nil? (get missing-file "state_hex"))))))

(deftest test-run-ctl-export-state-out-writes-and-fails-closed
  (testing "export-state --out writes full JSON body to disk and emits concise summary"
    (let [written (atom nil)
          emitted (atom [])
          exit-code (atom nil)
          big-hex (apply str (repeat 2000 "ab"))
          resp-body (str "{\"ok\":true,\"state_hex\":\"" big-hex "\",\"size_bytes\":2000,\"sha256\":\"deadbeef\",\"epoch\":42}")
          parsed-resp {"ok" true "state_hex" big-hex "size_bytes" 2000 "sha256" "deadbeef" "epoch" 42}]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/fake"
        :ctl-subverb "export-state"
        :ctl-args ["--out" "/tmp/out-m21.json"]}
       {:emit! #(swap! emitted conj %)
        :emit-raw! #(swap! emitted conj %)
        :finish! (fn [_r code] (reset! exit-code code))
        :control-exists? (constantly true)
        :read-control-json (constantly {"port" 9999 "token" "tok"})
        :build-cmd-map (fn [v a] (cli/build-cmd-map v a))
        :parse-json-or-raw (constantly parsed-resp)
        :write-utf8! (fn [p content] (reset! written [p content]) {:ok? true})
        :http-post-ctl! (fn [_port _tok _cmd _t on-res]
                          (on-res {:ok? true :status 200 :body resp-body}))})
      (is (= 0 @exit-code))
      (is (= ["/tmp/out-m21.json" resp-body] @written))
      (is (= 1 (count @emitted)))
      (is (true? (get (first @emitted) "ok")))
      (is (= "/tmp/out-m21.json" (get (first @emitted) "out")))
      (is (= "deadbeef" (get (first @emitted) "sha256")))
      (is (nil? (get (first @emitted) "state_hex")))))

  (testing "export-state --out fails closed with diagnose when write fails (Rule 5)"
    (let [emitted (atom [])
          exit-code (atom nil)
          parsed-resp {"ok" true "state_hex" "aabb" "size_bytes" 2 "sha256" "deadbeef" "epoch" 42}]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/fake"
        :ctl-subverb "export-state"
        :ctl-args ["--out" "/nonexistent/dir/out.json"]}
       {:emit! #(swap! emitted conj %)
        :emit-raw! #(swap! emitted conj %)
        :finish! (fn [_r code] (reset! exit-code code))
        :control-exists? (constantly true)
        :read-control-json (constantly {"port" 9999 "token" "tok"})
        :build-cmd-map (fn [v a] (cli/build-cmd-map v a))
        :parse-json-or-raw (constantly parsed-resp)
        :write-utf8! (fn [_p _c] {:ok? false :error "ENOENT"})
        :http-post-ctl! (fn [_port _tok _cmd _t on-res]
                          (on-res {:ok? true :status 200 :body "{}"}))})
      (is (= 1 @exit-code))
      (is (false? (get (first @emitted) "ok")))
      (is (= "export-state-write-failed" (get (first @emitted) "error")))
      (is (some? (get (first @emitted) "diagnose"))))))

(deftest test-node-main-ctl-drains-stdout-before-exit
  (let [src (slurp "src/bitecho/node_main.cljs")]
    (is (not (str/includes? src ":finish! (fn [_r code] (.exit js/process code))"))
        "run-ctl! must drain process.stdout before calling process.exit to prevent 64 KiB pipe truncation")
    (is (str/includes? src "exit-after-stdout-drain!")
        "node_main.cljs must use exit-after-stdout-drain! in run-ctl!")))

(deftest test-skill-md-documents-export-out-and-import-in
  (let [skill (slurp "skill/SKILL.md")]
    (is (str/includes? skill "export-state --out")
        "Rule 6: skill/SKILL.md must document export-state --out")
    (is (str/includes? skill "import-state --in")
        "Rule 6: skill/SKILL.md must document import-state --in")))
