(ns bitecho.wave23a-server-dedup-and-shedding-backoff-test
  "Wave 23A RED-first generative (`clojure.test.check`) & parity test suite:
   1. Shedding-mode CPU self-preservation in `bitecho.observability.core`:
      - `effective-validator-snapshot-interval-ms`
      - `decide-validator-snapshot-persistence`
      - `decide-pointer-snapshot-backoff`
      Bounded, monotonic, nominal-unchanged, `force? true` always honored,
      and Rule 5 counted `:diagnose` effects on every pressure deferral.
   2. Cross-platform `bitecho.shell.server-shared` lifts from `full_node_main.cljs`
      and `shell/infra.clj` (9 twins + `core-infra` shell lifecycle dedup),
      100% browser-safe (zero `\"node:\"` imports).
   3. Static Northstar ratchets: zero new atoms, dedup enforced, `/statusz` counters wired."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.observability.core :as obs]
            [bitecho.shell.infra :as shell-infra]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.storage.app-release :as app-release]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants: Shedding-Mode Snapshot Backoff (Rule 1 + Rule 2 + Rule 5)
;; =============================================================================

(deftest prop-effective-validator-snapshot-interval-invariants-test
  (testing "Nominal path is unchanged; elevated/shedding intervals are monotonic and strictly bounded"
    (let [prop-nominal
          (prop/for-all [base-ms (gen/choose 1000 180000)
                         tier (gen/elements [nil :nominal "nominal" :unknown])]
                        (= base-ms
                           (obs/effective-validator-snapshot-interval-ms
                            {:min-interval-ms base-ms
                             :pressure-state tier})))
          prop-monotonic
          (prop/for-all [base-ms (gen/choose 0 900000)]
                        (let [i-nom (obs/effective-validator-snapshot-interval-ms
                                     {:min-interval-ms base-ms :pressure-state :nominal})
                              i-elev (obs/effective-validator-snapshot-interval-ms
                                      {:min-interval-ms base-ms :pressure-state :elevated})
                              i-shed (obs/effective-validator-snapshot-interval-ms
                                      {:min-interval-ms base-ms :pressure-state :shedding})]
                          (and (>= i-nom 1000)
                               (<= i-nom i-elev)
                               (<= i-elev i-shed)
                               (<= i-shed obs/max-validator-snapshot-interval-ms))))
          r1 (tc/quick-check 100 prop-nominal)
          r2 (tc/quick-check 100 prop-monotonic)]
      (is (:pass? r1) (pr-str r1))
      (is (:pass? r2) (pr-str r2)))))

(deftest prop-decide-validator-snapshot-persistence-invariants-test
  (testing "force? & first-save always persist; nominal never backs off; shedding emits counted :diagnose and never starves"
    (let [prop-force-and-first
          (prop/for-all [tier (gen/elements [nil :nominal :elevated :shedding])
                         now-ms (gen/choose 1000 10000000)
                         last-ms (gen/choose 0 10000000)]
                        (let [forced (obs/decide-validator-snapshot-persistence
                                      {:force? true :last-saved-ms last-ms :now-ms now-ms
                                       :min-interval-ms 60000 :pressure-state tier})
                              first-save (obs/decide-validator-snapshot-persistence
                                          {:force? false :last-saved-ms 0 :now-ms now-ms
                                           :min-interval-ms 60000 :pressure-state tier})]
                          (and (true? (:persist? forced))
                               (false? (:backed-off? forced))
                               (empty? (:effects forced))
                               (true? (:persist? first-save))
                               (false? (:backed-off? first-save))
                               (empty? (:effects first-save)))))
          prop-shedding-diagnose
          (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                         elapsed (gen/choose 0 700000)]
                        (let [last-ms 1000000
                              now-ms (+ last-ms elapsed)
                              res (obs/decide-validator-snapshot-persistence
                                   {:force? false
                                    :last-saved-ms last-ms
                                    :now-ms now-ms
                                    :min-interval-ms 60000
                                    :pressure-state tier})
                              eff-ms (:effective-interval-ms res)]
                          (cond
                            (>= elapsed eff-ms)
                            (and (true? (:persist? res))
                                 (false? (:backed-off? res))
                                 (empty? (:effects res)))

                            (and (= tier :nominal) (< elapsed 60000))
                            (and (false? (:persist? res))
                                 (false? (:backed-off? res))
                                 (empty? (:effects res)))

                            (and (not= tier :nominal) (>= elapsed 60000) (< elapsed eff-ms))
                            (and (false? (:persist? res))
                                 (true? (:backed-off? res))
                                 (= 1 (count (:effects res)))
                                 (= :fx/diagnose (:fx/type (first (:effects res))))
                                 (= :snapshot-encode-backoff-shedding (:reason (first (:effects res))))
                                 (= tier (:pressure-state (first (:effects res)))))

                            :else
                            (and (false? (:persist? res))
                                 (false? (:backed-off? res))
                                 (empty? (:effects res))))))
          r1 (tc/quick-check 100 prop-force-and-first)
          r2 (tc/quick-check 150 prop-shedding-diagnose)]
      (is (:pass? r1) (pr-str r1))
      (is (:pass? r2) (pr-str r2)))))

(deftest prop-decide-pointer-snapshot-backoff-invariants-test
  (testing "Pointer snapshot saves immediately on nominal/force?, debounces with counted :diagnose on elevated/shedding"
    (let [prop-ptr
          (prop/for-all [tier (gen/elements [nil :nominal :elevated :shedding])
                         force? gen/boolean
                         elapsed (gen/choose 0 90000)]
                        (let [last-ms 500000
                              now-ms (+ last-ms elapsed)
                              res (obs/decide-pointer-snapshot-backoff
                                   {:force? force?
                                    :last-saved-ms last-ms
                                    :now-ms now-ms
                                    :pressure-state tier})]
                          (cond
                            (or force? (nil? tier) (= tier :nominal))
                            (and (true? (:persist? res))
                                 (false? (:defer? res))
                                 (= 0 (:delay-ms res))
                                 (empty? (:effects res)))

                            (>= elapsed (:effective-interval-ms res))
                            (and (true? (:persist? res))
                                 (false? (:defer? res))
                                 (empty? (:effects res)))

                            :else
                            (and (false? (:persist? res))
                                 (true? (:defer? res))
                                 (pos? (:delay-ms res))
                                 (<= (:delay-ms res) obs/max-pointer-snapshot-backoff-ms)
                                 (= 1 (count (:effects res)))
                                 (= :pointer-snapshot-backoff-shedding (:reason (first (:effects res))))))))
          r (tc/quick-check 150 prop-ptr)]
      (is (:pass? r) (pr-str r)))))

;; =============================================================================
;; 2. Cross-Platform `server-shared` Lifts & Parity Tests
;; =============================================================================

(deftest server-shared-apply-shell-event-and-stale-gen-test
  (testing "server-shared/apply-shell-event! drives lifecycle, closes resources, and forwards diagnostics"
    (let [a (atom (core-infra/init-shell-state :test-shell))
          closed (atom [])
          diags (atom [])]
      (server-shared/apply-shell-event! a {:type :start} #(swap! closed conj %) #(swap! diags conj %))
      (is (= :starting (:phase @a)))
      (is (= 1 (:generation @a)))
      (server-shared/apply-shell-event! a {:type :started :generation 1 :resources {:sock :s1}}
                                        #(swap! closed conj %) #(swap! diags conj %))
      (is (= :running (:phase @a)))
      ;; Stale generation event is counted & forwarded to on-diagnose-fn
      (server-shared/apply-shell-event! a {:type :failed :generation 0 :error :stale-err}
                                        #(swap! closed conj %) #(swap! diags conj %))
      (is (= :running (:phase @a)))
      (is (= 1 (:ignored-stale @a)))
      (is (= :stale-generation-callback (:reason (last @diags))))
      ;; Stop closes resources
      (server-shared/apply-shell-event! a {:type :stop} #(swap! closed conj %) #(swap! diags conj %))
      (is (= :stopped (:phase @a)))
      (is (= [{:sock :s1}] @closed)))))

(deftest server-shared-tls-secret-and-decrypt-parity-test
  (testing "resolve-tls-secret & normalize-32-byte-secret work across hex, utf8, bytes, and file callbacks"
    (let [hex64 (apply str (repeat 32 "ab"))
          r-hex (server-shared/resolve-tls-secret {:tls-secret hex64})
          r-str (server-shared/resolve-tls-secret {:tls-secret "cluster-passphrase"})
          r-file (server-shared/resolve-tls-secret
                  {:tls-secret-file "/virtual/tls.secret"}
                  {:read-file-fn (fn [p] (when (= p "/virtual/tls.secret") (str "  " hex64 "\n")))})]
      (is (fressian/bytes? r-hex))
      (is (= 32 (fressian/count-bytes r-hex)))
      (is (= 32 (fressian/count-bytes (server-shared/normalize-32-byte-secret r-hex))))
      (is (= 32 (fressian/count-bytes (server-shared/normalize-32-byte-secret r-str))))
      (is (= (basalt/bytes->hex r-hex) (basalt/bytes->hex r-file)))
      (is (nil? (server-shared/resolve-tls-secret {})))
      (is (thrown? clojure.lang.ExceptionInfo (server-shared/normalize-32-byte-secret nil)))))
  (testing "decrypt-tls-key-pem roundtrips with shell-infra/encrypt-tls-key-pem and fails closed on short ciphertext"
    (let [secret "wave23a-tls-secret"
          pem "-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----\n"
          enc (shell-infra/encrypt-tls-key-pem secret pem)]
      (is (= pem (server-shared/decrypt-tls-key-pem secret enc)))
      (is (= pem (shell-infra/decrypt-tls-key-pem secret enc)))
      (is (thrown? clojure.lang.ExceptionInfo
                   (server-shared/decrypt-tls-key-pem secret {:iv (:iv enc) :ciphertext (byte-array 8)}))))))

(deftest server-shared-release-and-path-blob-helpers-test
  (testing "parse-release-pointer-payload parses both JSON and EDN and rejects malformed input"
    (let [json-bs (fressian/utf8->bytes "{\"release\":{\"version\":\"1.0\"},\"envelope\":{\"sig\":\"abc\"}}")
          edn-bs (fressian/utf8->bytes "{:release {:version \"1.0\"} :envelope {:sig \"abc\"}}")
          bad-bs (fressian/utf8->bytes "not-valid-payload")]
      (is (= {:release {"version" "1.0"} :envelope {"sig" "abc"}}
             (server-shared/parse-release-pointer-payload json-bs)))
      (is (= {:release {:version "1.0"} :envelope {:sig "abc"}}
             (server-shared/parse-release-pointer-payload edn-bs)))
      (is (nil? (server-shared/parse-release-pointer-payload bad-bs)))))
  (testing "hydrate-release-blobs! deduplicates header & asset CIDs"
    (let [bs1 (fressian/utf8->bytes "hdr")
          bs2 (fressian/utf8->bytes "app")
          calls (atom [])
          res (server-shared/hydrate-release-blobs!
               {}
               {:headers-config-cid "AA11"
                :assets {"index.html" {:cid "BB22"}
                         "dup.html" {:cid "AA11"}}}
               1000
               (fn [_ cid _]
                 (swap! calls conj cid)
                 (case (str/lower-case cid)
                   "aa11" {:ok? true :blob {:blob/bytes bs1}}
                   "bb22" {:ok? true :blob {:blob/bytes bs2}}
                   {:ok? false})))]
      (is (= #{"aa11" "bb22"} (set (keys res))))
      (is (= 2 (count @calls)))))
  (testing "resolve-path-blob! enforces tombstones, denied-cids, and resolves active pointers"
    (let [sid "bitecho.org/infra"
          blob-bytes (fressian/utf8->bytes "hello-wave23a")
          cid (basalt/bytes->hex (crypto/sha256 blob-bytes))
          denied-cid (apply str (repeat 64 "0"))
          base-data (-> (data/init-data-state)
                        (assoc-in [:pointers [sid "ok.txt"]]
                                  {:pointer/subnet sid :pointer/path "ok.txt"
                                   :pointer/target cid :pointer/seq 1 :pointer/ttl-ms 0})
                        (assoc-in [:pointers [sid "tomb.txt"]]
                                  {:pointer/subnet sid :pointer/path "tomb.txt"
                                   :pointer/target nil :pointer/seq 2})
                        (assoc-in [:pointers [sid "bad.txt"]]
                                  {:pointer/subnet sid :pointer/path "bad.txt"
                                   :pointer/target denied-cid :pointer/seq 1}))
          rt {:subnet-atom (atom {:subnet-id sid
                                  :policy {:subnet/denied-cids #{denied-cid}}
                                  :data base-data})}
          resolve-cid (fn [_ c _]
                        (if (= c cid)
                          {:ok? true :cid c :blob {:blob/bytes blob-bytes}}
                          {:ok? false :error :missing-blob}))]
      (is (true? (:ok? (server-shared/resolve-path-blob! rt "ok.txt" 1000 resolve-cid))))
      (let [tomb-res (server-shared/resolve-path-blob! rt "tomb.txt" 1000 resolve-cid)]
        (is (false? (:ok? tomb-res)))
        (is (true? (:denied? tomb-res)))
        (is (= :tombstoned (:error tomb-res))))
      (let [den-res (server-shared/resolve-path-blob! rt "bad.txt" 1000 resolve-cid)]
        (is (false? (:ok? den-res)))
        (is (true? (:denied? den-res)))
        (is (= :denied-cid (:error den-res))))))
  (testing "resolve-app-release-asset! falls back cleanly when ar-atom or release pointer absent"
    (is (= {:ok? false :fallback? true}
           (server-shared/resolve-app-release-asset!
            {} "/app/index.html" 1000
            {:resolve-path-fn (fn [_ _ _] {:ok? false})
             :resolve-cid-fn (fn [_ _ _] {:ok? false})})))
    (is (= {:ok? false :fallback? true}
           (server-shared/resolve-app-release-asset!
            {:app-release-atom (atom (app-release/init-release-state {}))}
            "/app/index.html" 1000
            {:resolve-path-fn (fn [_ _ _] {:ok? false})
             :resolve-cid-fn (fn [_ _ _] {:ok? false})})))))

;; =============================================================================
;; 3. Static Northstar Ratchets
;; =============================================================================

(deftest wave23a-static-northstar-ratchets-test
  (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
        infra-src (slurp "src/bitecho/shell/infra.clj")
        shared-src (slurp "src/bitecho/shell/server_shared.cljc")]
    (testing "server_shared.cljc stays 100% browser-safe (zero node:* imports)"
      (is (not (str/includes? shared-src "\"node:"))))
    (testing "full_node_main.cljs removes all 9 duplicated defn-s in favor of server-shared / relay"
      (doseq [nm ["apply-shell-event!"
                  "resolve-tls-secret"
                  "normalize-32-byte-secret"
                  "decrypt-tls-key-pem"
                  "resolve-path-blob!"
                  "parse-release-pointer-payload"
                  "hydrate-release-blobs!"
                  "resolve-app-release-asset!"
                  "normalize-http-chain-state-snapshot"]]
        (is (nil? (re-find (re-pattern (str "\\(defn-?\\s+" (java.util.regex.Pattern/quote nm) "\\b")) fn-src))
            (str "full_node_main.cljs must not redefine " nm))))
    (testing "shell/infra.clj aliases core-infra lifecycle helpers and drops private duplicate defn-s"
      (is (str/includes? infra-src "core-infra/init-shell-state"))
      (is (str/includes? infra-src "core-infra/transition-shell"))
      (doseq [nm ["normalize-32-byte-secret"
                  "normalize-http-chain-state-snapshot"
                  "parse-release-pointer-payload"
                  "hydrate-release-blobs!"]]
        (is (nil? (re-find (re-pattern (str "\\(defn-?\\s+" (java.util.regex.Pattern/quote nm) "\\b")) infra-src))
            (str "shell/infra.clj must not redefine " nm)))
      (is (<= (count (re-seq #"\(atom\s" infra-src)) 3)
          "shell/infra.clj atom count must stay <= 3"))
    (testing "full_node_main.cljs wires shedding snapshot backoff and exposes /statusz diagnostics"
      (let [shared-src (slurp "src/bitecho/shell/server_shared.cljc")]
        (is (str/includes? fn-src "obs/decide-validator-snapshot-persistence"))
        (is (str/includes? fn-src "obs/decide-pointer-snapshot-backoff"))
        (is (or (str/includes? fn-src ":snapshot_encode_backoff_shedding")
                (and (str/includes? fn-src "server-shared/build-full-node-statusz-payload")
                     (or (str/includes? shared-src ":snapshot_encode_backoff_shedding")
                         (str/includes? shared-src ":snapshot-encode-backoff-shedding")))))
        (is (or (str/includes? fn-src ":pointer_snapshot_backoff_shedding")
                (and (str/includes? fn-src "server-shared/build-full-node-statusz-payload")
                     (or (str/includes? shared-src ":pointer_snapshot_backoff_shedding")
                         (str/includes? shared-src ":pointer-snapshot-backoff-shedding")))))))))
