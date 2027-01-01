(ns bitecho.lumen0196-sync-stale-pointer-cache-test
  "Strict TDD (`AGENTS.md` Rule 1, 2, 5, 6) tests for `lumen-0196` (`FOLLOWUP-CTL-GET-SYNC-STALE-POINTER-CACHE`):
   1. CLI `--sync` flag parsing & validation parity across `get`, `list`, `query`, and direct read verbs.
   2. `hub-storage/plan-pointer-readthrough` bypasses local pointer/blob cache when `--sync` is set
      (and always plans remote refresh for list verbs unless explicitly `:local-only`).
   3. Monotonic `:pointer/seq` anti-downgrade guard across `hydrate-fetched-artifact-pointer`,
      `hydrate-fetched-artifact-list`, and `hydrate-fetched-pointer-and-blob` (including `:storage-path`),
      keeping `:pointers`, `:artifact-min-seqs`/`:storage-min-seqs`, and `:read-index` strictly in sync.
   4. `S-STORAGE-SYNC` end-to-end `handle-serve-line!`, `execute-hydrated-command-async!`, and `run-ctl!`
      scenario: warm daemon cache at `seq N` (hot blobs evicted via Tier-2 `prune-inline-hot-blobs`)
      refreshes to `seq N+1` on `--sync` and resists lagging `seq N-1` downgrade."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.cache.core :as cache]
            [bitecho.core.data :as data]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node
  [seed & [{:keys [subnet-id subscribed-subnets epoch]
            :or {subnet-id "bitecho.org/dev"
                 subscribed-subnets #{"bitecho.org/dev" "bitecho.org/welcome-01"}
                 epoch 10}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (fressian/bytes->hex (:public kp))
        st (hub-pers/init-light-state {:pubkey pub}
                                      {:subnet-id subnet-id
                                       :subscribed-subnets subscribed-subnets
                                       :epoch epoch})]
    {:pubkey pub :privkey (:private kp) :state st}))

(defn- make-signed-artifact
  [pub-node subnet path seq-num content & [{:keys [media-type leader-term]
                                            :or {media-type "text/plain"
                                                 leader-term 0}}]]
  (let [bs (fressian/utf8->bytes content)
        blob (data/make-blob bs media-type)
        cid (:blob/cid blob)
        ptr (data/sign-pointer
             (:privkey pub-node)
             {:pointer/subnet subnet
              :pointer/path path
              :pointer/seq (long seq-num)
              :pointer/leader-term (long leader-term)
              :pointer/target cid
              :pointer/authority (:pubkey pub-node)
              :pointer/timestamp (+ 1797600000000 (long (* 1000 seq-num)))
              :pointer/proof {:proof/type :self}})]
    {:bytes bs :blob blob :cid cid :pointer ptr}))

(defn- assert-prop-ok!
  [prop-name num-tests prop-val]
  (let [res (tc/quick-check num-tests prop-val)]
    (is (true? (:pass? res)) (str prop-name " failed: " (pr-str res)))))

;; =============================================================================
;; 1. CLI `--sync` Extraction & Validation Across Read Verbs
;; =============================================================================

(deftest prop-cli-sync-flag-extraction-and-validation-test
  (testing "Generative: --sync propagates 'sync' true and passes validate-ctl-flags across canonical & standalone read verbs"
    (assert-prop-ok!
     "cli-sync-extraction"
     40
     (prop/for-all [sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra"])
                    path-idx (gen/choose 1 50)
                    slot-idx (gen/choose 1 50)
                    sync? gen/boolean]
                   (let [path (str "plans/item-" path-idx ".edn")
                         slot (str "slot-" slot-idx)
                         cap (str "cap-" path-idx)
                         bip (str "BIP-0" (+ 10 path-idx))
                         with-sync (fn [toks] (if sync? (conj toks "--sync") toks))
                         cases [["get" (with-sync ["--subnet-id" sub "--path" path]) "artifact-get"]
                                ["get" (with-sync ["--subnet-id" sub "--slot-id" slot]) "storage-get"]
                                ["get" (with-sync ["--subnet-id" sub "--capability-id" cap]) "capability-resolve"]
                                ["get" (with-sync ["--subnet-id" sub "--bip-id" bip]) "bip-status"]
                                ["list" (with-sync ["--subnet-id" sub "--prefix" "plans/"]) "artifact-list"]
                                ["list" (with-sync ["--slots" "--subnet-id" sub]) "storage-list"]
                                ["list" (with-sync ["--capabilities" "--subnet-id" sub]) "capability-list"]
                                ["query" (with-sync ["--verify-anchor" "--subnet-id" sub "--parent-subnet" "bitecho.org"]) "verify-subnet-anchor"]
                                ["artifact-get" (with-sync ["--subnet-id" sub "--path" path]) "artifact-get"]
                                ["artifact-list" (with-sync ["--subnet-id" sub "--prefix" "plans/"]) "artifact-list"]
                                ["storage-get" (with-sync ["--subnet-id" sub "--slot-id" slot]) "storage-get"]
                                ["storage-list" (with-sync ["--subnet-id" sub]) "storage-list"]
                                ["capability-resolve" (with-sync ["--subnet-id" sub "--capability-id" cap]) "capability-resolve"]
                                ["capability-list" (with-sync ["--subnet-id" sub]) "capability-list"]
                                ["bip-status" (with-sync ["--subnet-id" sub "--bip-id" bip]) "bip-status"]
                                ["verify-subnet-anchor" (with-sync ["--subnet-id" sub "--parent-subnet" "bitecho.org"]) "verify-subnet-anchor"]]]
                     (every? (fn [[verb toks expected-cmd]]
                               (let [v-res (cli/validate-ctl-flags verb [] toks)
                                     m (cli/build-cmd-map verb toks)]
                                 (and (true? (:ok? v-res))
                                      (= expected-cmd (get m "cmd"))
                                      (= sync? (true? (get m "sync"))))))
                             cases))))))

;; =============================================================================
;; 2. Pure Sans-IO `plan-pointer-readthrough` Sync Override & List Refresh
;; =============================================================================

(deftest prop-plan-pointer-readthrough-honors-sync-flag-test
  (testing "Generative: plan-pointer-readthrough plans remote refresh on warm cache when --sync is requested, while keeping cached --cid local"
    (assert-prop-ok!
     "plan-readthrough-sync"
     35
     (prop/for-all [sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra"])
                    seq-n (gen/choose 1 50)]
                   (let [pub (make-node "plan-pub" {:subnet-id sub})
                         warm-node (make-node "plan-warm" {:subnet-id sub})
                         path (str "plans/tracker-" seq-n ".edn")
                         art (make-signed-artifact pub sub path seq-n (str "{:seq " seq-n "}"))
                         stor-path (str "storage/" (:pubkey warm-node) "/cfg")
                         stor (make-signed-artifact warm-node sub stor-path seq-n "secret-slot")
                         cap-res (hub-dispatch/handle-command
                                  (:state pub)
                                  {"cmd" "capability-publish" "subnet_id" sub "capability_id" "cap-sync" "seq" 1}
                                  (:privkey pub))
                         cap-pub (hub-storage/extract-publishable-pointer-artifact (:state cap-res) "capability-publish" cap-res)
                         st1 (-> (:state warm-node)
                                 (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer art) (:bytes art))
                                 :state
                                 (hub-storage/hydrate-fetched-pointer-and-blob :storage-path sub stor-path (:pointer stor) (:bytes stor))
                                 :state
                                 (hub-storage/hydrate-fetched-pointer-and-blob :capability sub (:path cap-pub) (:pointer cap-pub) (:blob-bytes cap-pub))
                                 :state)
                         ;; Without sync: path, storage-get, capability-resolve hit warm cache; list verbs plan refresh unless local_only
                         p-art-nosync (hub-storage/plan-pointer-readthrough st1 "artifact-get" {"cmd" "artifact-get" "subnet_id" sub "path" path})
                         p-cid-sync (hub-storage/plan-pointer-readthrough st1 "artifact-get" {"cmd" "artifact-get" "subnet_id" sub "cid" (:cid art) "sync" true})
                         p-stor-nosync (hub-storage/plan-pointer-readthrough st1 "storage-get" {"cmd" "storage-get" "subnet_id" sub "slot" "cfg"})
                         p-cap-nosync (hub-storage/plan-pointer-readthrough st1 "capability-resolve" {"cmd" "capability-resolve" "subnet_id" sub "capability_id" "cap-sync" "provider" (:pubkey pub)})
                         p-list (hub-storage/plan-pointer-readthrough st1 "artifact-list" {"cmd" "artifact-list" "subnet_id" sub "prefix" "plans/"})
                         p-list-local (hub-storage/plan-pointer-readthrough st1 "artifact-list" {"cmd" "artifact-list" "subnet_id" sub "prefix" "plans/" "local_only" true})
                         ;; With sync: bypass warm cache
                         p-art-sync (hub-storage/plan-pointer-readthrough st1 "artifact-get" {"cmd" "artifact-get" "subnet_id" sub "path" path "sync" true})
                         p-stor-sync (hub-storage/plan-pointer-readthrough st1 "storage-get" {"cmd" "storage-get" "subnet_id" sub "slot" "cfg" "sync" true})
                         p-cap-sync (hub-storage/plan-pointer-readthrough st1 "capability-resolve" {"cmd" "capability-resolve" "subnet_id" sub "capability_id" "cap-sync" "provider" (:pubkey pub) "sync" true})]
                     (and (false? (:needed? p-art-nosync))
                          (false? (:needed? p-cid-sync))
                          (false? (:needed? p-stor-nosync))
                          (false? (:needed? p-cap-nosync))
                          (true? (:needed? p-list))
                          (= :artifact-list (:kind p-list))
                          (false? (:needed? p-list-local))
                          (true? (:needed? p-art-sync))
                          (= :artifact-path (:kind p-art-sync))
                          (true? (:sync? p-art-sync))
                          (true? (:needed? p-stor-sync))
                          (= :storage-path (:kind p-stor-sync))
                          (true? (:needed? p-cap-sync))))))))

;; =============================================================================
;; 3. Monotonic `:pointer/seq` Anti-Downgrade + Read-Index Coherence
;; =============================================================================

(deftest prop-hydrate-pointer-monotonic-seq-no-downgrade-test
  (testing "Generative: pointer hydration strictly advances when remote seq > local seq, rejects lagging seq < local seq, and keeps read-index synced"
    (assert-prop-ok!
     "monotonic-pointer-hydration"
     35
     (prop/for-all [low-seq (gen/choose 1 20)
                    mid-delta (gen/choose 1 10)
                    high-delta (gen/choose 1 10)]
                   (let [mid-seq (+ low-seq mid-delta)
                         high-seq (+ mid-seq high-delta)
                         pub (make-node "mono-pub")
                         reader (make-node "mono-reader")
                         sub "bitecho.org/dev"
                         path "plans/tracker/actors/lumen.edn"
                         a-low (make-signed-artifact pub sub path low-seq (str "{:seq " low-seq "}"))
                         a-mid (make-signed-artifact pub sub path mid-seq (str "{:seq " mid-seq "}"))
                         a-high (make-signed-artifact pub sub path high-seq (str "{:seq " high-seq "}"))
                         ;; Start at mid-seq with hydrated read-index
                         h-mid (hub-storage/hydrate-fetched-pointer-and-blob (:state reader) :artifact-path sub path (:pointer a-mid) (:bytes a-mid))
                         ri0 (read-index/ensure-read-index (:state h-mid))
                         st-mid (assoc (:state h-mid) :read-index ri0)
                         ;; Lagging replica tries low-seq via both pointer-only & pointer+blob & artifact-list
                         h-stale-ptr (hub-storage/hydrate-fetched-artifact-pointer st-mid sub path (:pointer a-low))
                         h-stale-blob (hub-storage/hydrate-fetched-pointer-and-blob st-mid :artifact-path sub path (:pointer a-low) (:bytes a-low))
                         h-stale-list (hub-storage/hydrate-fetched-artifact-list st-mid sub [(:pointer a-low)])
                         ;; Advancing replica pushes high-seq
                         h-adv (hub-storage/hydrate-fetched-pointer-and-blob (:state h-stale-list) :artifact-path sub path (:pointer a-high) (:bytes a-high))
                         list-after (hub-dispatch/handle-command (:state h-adv) {"cmd" "artifact-list" "subnet_id" sub "prefix" "plans/"} (:privkey reader))
                         get-after (hub-dispatch/handle-command (:state h-adv) {"cmd" "artifact-get" "subnet_id" sub "path" path} (:privkey reader))]
                     (and (true? (:ok? h-mid))
                          (false? (:ok? h-stale-ptr))
                          (= :stale-remote-pointer (:error h-stale-ptr))
                          (= mid-seq (:pointer/seq (record/state-resolve-pointer (:state h-stale-ptr) sub path)))
                          (= 1 (get-in (:state h-stale-ptr) [:diagnostics :stale-remote-pointer-ignored]))
                          (false? (:ok? h-stale-blob))
                          (= :stale-remote-pointer (:error h-stale-blob))
                          (= mid-seq (:pointer/seq (record/state-resolve-pointer (:state h-stale-blob) sub path)))
                          (zero? (:failed-count h-stale-list))
                          (= 1 (:stale-ignored-count h-stale-list))
                          (zero? (get-in (:state h-stale-list) [:diagnostics :remote-pointer-verify-failed] 0))
                          (true? (:ok? h-adv))
                          (= high-seq (:pointer/seq (record/state-resolve-pointer (:state h-adv) sub path)))
                          (= high-seq (record/state-min-seq (:state h-adv) sub path))
                          (= high-seq (get-in (hub-common/fx-reply list-after) ["artifacts" 0 "seq"]))
                          (= high-seq (hub-common/fx-reply get-after "seq"))
                          (= (str "{:seq " high-seq "}") (hub-common/fx-reply get-after "text"))))))))

;; =============================================================================
;; 4. `S-STORAGE-SYNC`: Daemon Serve-Line, Tier-2 Cache Eviction & Ctl `--sync`
;; =============================================================================

(deftest s-storage-sync-stale-cache-refresh-scenario-test
  (testing "S-STORAGE-SYNC: Tier-2 evicted warm daemon cache at seq 42 updates to seq 43 on ctl get/list --sync and forwards --sync in run-ctl!"
    (let [pub (make-node "s-sync-pub")
          daemon (make-node "s-sync-daemon")
          sub "bitecho.org/dev"
          path "plans/tracker/actors/lumen.edn"
          a42 (make-signed-artifact pub sub path 42 "{:seq 42}")
          a43 (make-signed-artifact pub sub path 43 "{:seq 43}")
          a41 (make-signed-artifact pub sub path 41 "{:seq 41}")
          remote-ptr-atom (atom a42)
          disk-cache (atom {(:cid a42) (:blob a42)})
          ;; Simulate live serve daemon state after Tier-2 blob eviction (pointer cached, hot :artifact-blobs empty, read-index warm)
          st-cached (-> (:state daemon)
                        (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer a42) (:bytes a42))
                        :state)
          st-daemon (-> st-cached
                        (assoc :read-index (read-index/ensure-read-index st-cached))
                        (cache/prune-inline-hot-blobs 0))
          state-atom (atom st-daemon)
          conn-atom (atom {:phase :connected :generation 1})
          ident {:pubkey (:pubkey daemon) :privkey-bytes (:privkey daemon)}
          io {:emit! (fn [_] nil)
              :parse-json (fn [_] nil)
              :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
              :enrich-artifact-cmd-map (fn [_ m _] m)
              :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
              :connection-live? (fn [_ _] true)
              :sync-conn-diagnostics! (fn [_ _] nil)
              :save-state-async! (fn [_ _] nil)
              :apply-conn-event! (fn [_ _ _] nil)
              :mirror-to-relay! (fn [_ _ _ _ cb] (cb false))
              ;; Mirrors production hydrate-artifact-get-async! + maybe-hydrate-state-for-read!
              :hydrate-state-for-read!
              (fn [_sf sa verb cmd-m _urls on-done]
                (let [sync? (true? (get cmd-m "sync"))
                      explicit-cid (get cmd-m "cid")
                      req-path (get cmd-m "path")
                      remote @remote-ptr-atom]
                  (if (and (= verb "artifact-get") req-path (not explicit-cid)
                           (or sync? (nil? (record/state-resolve-pointer @sa sub req-path))))
                    (let [hyd (hub-storage/hydrate-fetched-pointer-and-blob
                               @sa :artifact-path sub req-path (:pointer remote) (:bytes remote))]
                      (if (:ok? hyd)
                        (do
                          (swap! disk-cache assoc (:cid remote) (:blob remote))
                          (reset! sa (vary-meta (:state hyd) assoc :bitecho/sync-completed? true))
                          (on-done @sa))
                        (let [fallback-cid (or (:pointer/target (record/state-resolve-pointer @sa sub req-path))
                                               (:cid a42))
                              cached-blob (get @disk-cache fallback-cid)]
                          (reset! sa (vary-meta (:state hyd) assoc :bitecho/sync-completed? true))
                          (on-done (if cached-blob
                                     (vary-meta (cache/inject-hydrated-blob @sa fallback-cid cached-blob)
                                                assoc :bitecho/sync-completed? true)
                                     @sa)))))
                    (let [cid (cache/resolve-read-target-cid @sa verb cmd-m)
                          cached-blob (when cid (get @disk-cache cid))]
                      (on-done (if cached-blob
                                 (cache/inject-hydrated-blob @sa cid cached-blob)
                                 @sa))))))
              :hydrate-pointer-readthrough!
              (fn [sa verb _cmd-m _urls on-done]
                (if (= verb "artifact-list")
                  (let [hyd (hub-storage/hydrate-fetched-artifact-list @sa sub [(:pointer @remote-ptr-atom)])]
                    (reset! sa (:state hyd))
                    (on-done @sa))
                  (on-done @sa)))}
          ctx {:state-atom state-atom
               :state-file "/tmp/s-sync-test/state.fressian"
               :conn-atom conn-atom
               :identity ident
               :bootstrap {}
               :conn-opts {}}]
      ;; Step 1: Cached non-sync read serves seq 42 from disk cache cleanly
      (let [r0 (ln-shared/handle-serve-line!
                (cli/build-cmd-map "get" ["--subnet-id" sub "--path" path])
                ctx io)]
        (is (and (true? (get r0 "ok"))
                 (= 42 (get r0 "seq"))
                 (= "{:seq 42}" (get r0 "text")))))

      ;; Step 2: Remote advances to seq 43; daemon with Tier-2 disk cache still returns seq 42 without --sync,
      ;; AND refreshes immediately to seq 43 on `ctl get --sync --path ...`
      (reset! remote-ptr-atom a43)
      (let [r-nosync (ln-shared/handle-serve-line!
                      (cli/build-cmd-map "get" ["--subnet-id" sub "--path" path])
                      ctx io)
            r-sync (ln-shared/handle-serve-line!
                    (cli/build-cmd-map "get" ["--sync" "--subnet-id" sub "--path" path])
                    ctx io)
            r-list (ln-shared/handle-serve-line!
                    (cli/build-cmd-map "list" ["--sync" "--subnet-id" sub "--prefix" "plans/tracker/actors"])
                    ctx io)]
        (is (and (= 42 (get r-nosync "seq"))
                 (true? (get r-sync "ok"))
                 (= 43 (get r-sync "seq"))
                 (= (:cid a43) (get r-sync "cid"))
                 (= "{:seq 43}" (get r-sync "text"))
                 (true? (get r-list "ok"))))
        (is (= 43 (get-in r-list ["artifacts" 0 "seq"]))))

      ;; Step 3: Lagging replica at seq 41 MUST NOT downgrade cached seq 43
      (reset! remote-ptr-atom a41)
      (let [r-lag-list (ln-shared/handle-serve-line!
                        (cli/build-cmd-map "list" ["--sync" "--subnet-id" sub "--prefix" "plans/tracker/actors"])
                        ctx io)
            r-lag-get (ln-shared/handle-serve-line!
                       (cli/build-cmd-map "get" ["--sync" "--subnet-id" sub "--path" path])
                       ctx io)]
        (is (and (= 43 (get-in r-lag-list ["artifacts" 0 "seq"]))
                 (= 43 (get r-lag-get "seq"))
                 (= (:cid a43) (get r-lag-get "cid"))))
        (is (>= (get-in @state-atom [:diagnostics :stale-remote-pointer-ignored] 0) 2)))

      ;; Step 4: run-ctl! forwards "sync" true when --sync appears in pre-args OR subargs
      (let [sent-maps (atom [])
            ctl-io {:control-exists? (constantly true)
                    :read-control-json (constantly {"port" 5020 "token" "tok"})
                    :build-cmd-map cli/build-cmd-map
                    :http-post-ctl! (fn [_port _tok m _tms cb]
                                      (swap! sent-maps conj m)
                                      (cb {:ok? true :status 200 :body "{\"ok\":true}"}))
                    :parse-json-or-raw (constantly {"ok" true})
                    :emit! (fn [_] nil)
                    :emit-raw! (fn [_] nil)
                    :finish! (fn [r _] r)}
            parsed-pre (args/parse-light-node-args ["--state-dir" "/tmp/s-sync-test" "--sync" "ctl" "get" "--subnet-id" sub "--path" path]
                                                   {:default-state-dir "/tmp/s-sync-test"})
            _ (ln-shared/run-ctl! parsed-pre ctl-io)
            parsed-post (args/parse-light-node-args ["--state-dir" "/tmp/s-sync-test" "ctl" "list" "--sync" "--subnet-id" sub "--prefix" "plans/"]
                                                    {:default-state-dir "/tmp/s-sync-test"})
            _ (ln-shared/run-ctl! parsed-post ctl-io)]
        (is (and (= 2 (count @sent-maps))
                 (true? (get (first @sent-maps) "sync"))
                 (= "artifact-get" (get (first @sent-maps) "cmd"))
                 (true? (get (second @sent-maps) "sync"))))
        (is (= "artifact-list" (get (second @sent-maps) "cmd")))))))

(deftest test-m1-explicit-false-and-case-bool-sync-local-only-flags
  (testing "Axiom M1: --sync=false and --local-only=false parse strictly false, never suppress refresh, respect last-wins/subargs, and reject invalid values"
    (let [sub "bitecho.org/dev"
          path "plans/tracker.edn"
          warm-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          base-st (:state (make-node "m1-state" {:subnet-id sub}))
          warm-art-st (-> base-st
                          (assoc-in [:artifact-pointers [sub path]] {:pointer/target warm-cid})
                          (assoc-in [:artifact-blobs warm-cid]
                                    {:blob/cid warm-cid :blob/bytes (fressian/utf8->bytes "cached")}))]
      (doseq [[verb toks expected-cmd]
              [["get" ["--sync=false" "--subnet-id" sub "--path" path] "artifact-get"]
               ["artifact-get" ["--SYNC=FALSE" "--subnet-id" sub "--path" path] "artifact-get"]
               ["storage-get" ["--sync" "--sync=false" "--subnet-id" sub "--slot-id" "s1"] "storage-get"]
               ["capability-resolve" ["--sync=false" "--subnet-id" sub "--capability-id" "cap1"] "capability-resolve"]
               ["bip-status" ["--sync=false" "--subnet-id" sub "--bip-id" "BIP-048"] "bip-status"]
               ["verify-subnet-anchor" ["--sync=false" "--subnet-id" sub "--parent-subnet" "bitecho.org"] "verify-subnet-anchor"]
               ["account" ["--sync=false"] "account"]
               ["escrows" ["--sync=false"] "escrows"]]]
        (let [cm (cli/build-cmd-map verb toks)]
          (is (= expected-cmd (get cm "cmd")))
          (is (false? (get cm "sync")) (str "Expected sync false for " verb " " toks))
          (is (false? (:needed? (hub-storage/plan-pointer-readthrough warm-art-st "artifact-get" cm))))))

      (doseq [[verb toks expected-cmd]
              [["list" ["--local-only=false" "--subnet-id" sub "--prefix" "plans/"] "artifact-list"]
               ["artifact-list" ["--Local-Only=FALSE" "--sync=false" "--subnet-id" sub "--prefix" "plans/"] "artifact-list"]
               ["storage-list" ["--local-only" "--local-only=false" "--subnet-id" sub] "storage-list"]
               ["capability-list" ["--local-only=false" "--subnet-id" sub] "capability-list"]]]
        (let [cm (cli/build-cmd-map verb toks)
              plan (hub-storage/plan-pointer-readthrough base-st expected-cmd cm)]
          (is (= expected-cmd (get cm "cmd")))
          (is (false? (get cm "local_only")) (str "Expected local_only false for " verb " " toks))
          (is (true? (:needed? plan)) (str "--local-only=false must NOT suppress refresh for " expected-cmd))))

      (is (false? (get (cli/build-cmd-map "storage-put" ["--subnet-id" sub "--slot" "s1" "--data" "x" "--local-only=false"]) "local_only")))
      (is (true? (get (cli/build-cmd-map "storage-list" ["--local-only=false" "--LOCAL-ONLY=true" "--subnet-id" sub]) "local_only")))

      (let [bad-local (args/parse-light-node-args ["ctl" "storage-list" "--local-only=bogus" "--subnet-id" sub]
                                                  {:default-state-dir "/tmp/s-m1-test"})
            bad-sync (args/parse-light-node-args ["ctl" "get" "--sync=maybe" "--subnet-id" sub "--path" path]
                                                 {:default-state-dir "/tmp/s-m1-test"})]
        (is (and (= :invalid-cli-flags (:mode bad-local))
                 (= "invalid-bool-flag-value" (get-in bad-local [:cli-flag-error "error"]))
                 (= :invalid-cli-flags (:mode bad-sync))))
        (is (= "invalid-bool-flag-value" (get-in bad-sync [:cli-flag-error "error"]))))

      (let [sent-maps (atom [])
            ctl-io {:control-exists? (constantly true)
                    :read-control-json (constantly {"port" 5020 "token" "tok"})
                    :build-cmd-map cli/build-cmd-map
                    :http-post-ctl! (fn [_port _tok m _tms cb]
                                      (swap! sent-maps conj m)
                                      (cb {:ok? true :status 200 :body "{\"ok\":true}"}))
                    :parse-json-or-raw (constantly {"ok" true})
                    :emit! (fn [_] nil)
                    :emit-raw! (fn [_] nil)
                    :finish! (fn [r _] r)}
            parsed-override (args/parse-light-node-args ["--state-dir" "/tmp/s-m1-test" "--sync" "ctl" "get" "--sync=false" "--subnet-id" sub "--path" path]
                                                        {:default-state-dir "/tmp/s-m1-test"})]
        (is (false? (:sync? parsed-override)))
        (ln-shared/run-ctl! parsed-override ctl-io)
        (is (false? (get (first @sent-maps) "sync"))))

      (let [st-warm (assoc-in base-st [:artifact-pointers [sub path]]
                              {:pointer/target "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
            st-blob (assoc-in st-warm [:artifact-blobs "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
                              {:blob/cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :blob/bytes (fressian/utf8->bytes "v")})
            blank-plan (hub-storage/plan-pointer-readthrough st-blob "artifact-get"
                                                             {"path" path "cid" "  " "sync" true})]
        (is (true? (:needed? blank-plan)))
        (is (= :artifact-path (:kind blank-plan)))))))

(deftest test-l1-equal-seq-cid-divergence-fail-closed
  (testing "Axiom L1: verified incoming pointer at equal (leader-term, seq) with divergent CID fails closed and increments :remote-pointer-equivocation"
    (let [pub-node (make-node "l1-pub")
          sub "bitecho.org/dev"
          art-path "plans/l1.edn"
          slot-path "slot/l1-slot"
          a-good (make-signed-artifact pub-node sub art-path 55 "{:v 1}" {:leader-term 2})
          a-eqv (make-signed-artifact pub-node sub art-path 55 "{:v :equivocated}" {:leader-term 2})
          s-good (make-signed-artifact pub-node sub slot-path 55 "s-v1" {:leader-term 2})
          s-eqv (make-signed-artifact pub-node sub slot-path 55 "s-equivocated" {:leader-term 2})
          base-st (:state (make-node "l1-reader" {:subnet-id sub}))
          st-art (:state (hub-storage/hydrate-fetched-pointer-and-blob
                          base-st :artifact-path sub art-path (:pointer a-good) (:bytes a-good)))
          st-sto (:state (hub-storage/hydrate-fetched-pointer-and-blob
                          st-art :storage-path sub slot-path (:pointer s-good) (:bytes s-good)))
          res-blob (hub-storage/hydrate-fetched-pointer-and-blob
                    st-sto :artifact-path sub art-path (:pointer a-eqv) (:bytes a-eqv))
          res-ptr (hub-storage/hydrate-fetched-artifact-pointer
                   st-sto sub art-path (:pointer a-eqv))
          res-sto (hub-storage/hydrate-fetched-storage-pointer
                   st-sto sub slot-path (:pointer s-eqv))
          res-alist (hub-storage/hydrate-fetched-artifact-list st-sto sub [(:pointer a-eqv)])
          res-slist (hub-storage/hydrate-fetched-storage-list st-sto sub [(:pointer s-eqv)])]
      (doseq [[label r expected-cid path]
              [["blob+ptr" res-blob (:cid a-good) art-path]
               ["art-ptr" res-ptr (:cid a-good) art-path]
               ["sto-ptr" res-sto (:cid s-good) slot-path]]]
        (is (false? (:ok? r)) label)
        (is (true? (:equivocation? r)) label)
        (is (= :remote-pointer-equivocation (:error r)) label)
        (is (= :remote-pointer-equivocation (get-in r [:diagnose :reason])) label)
        (is (= expected-cid (:pointer/target (record/state-resolve-pointer (:state r) sub path))) label)
        (is (= 1 (get-in r [:state :diagnostics :remote-pointer-equivocation])) label)
        (is (= 0 (get-in r [:state :diagnostics :stale-remote-pointer-ignored] 0)) label)
        (is (= 0 (get-in r [:state :diagnostics :remote-pointer-verify-failed] 0)) label))
      (is (and (= 0 (:hydrated-count res-alist))
               (= 1 (:equivocation-count res-alist))
               (= 1 (:failed-count res-alist))
               (= 1 (get-in res-alist [:state :diagnostics :remote-pointer-equivocation]))
               (= (:cid a-good) (:pointer/target (record/state-resolve-pointer (:state res-alist) sub art-path)))
               (= 0 (:hydrated-count res-slist))
               (= 1 (:equivocation-count res-slist))
               (= 1 (:failed-count res-slist))
               (= 1 (get-in res-slist [:state :diagnostics :remote-pointer-equivocation]))))
      (is (= (:cid s-good) (:pointer/target (record/state-resolve-pointer (:state res-slist) sub slot-path)))))))

