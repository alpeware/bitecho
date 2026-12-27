(ns bitecho.shell.server-shared-test
  "Gate G-D3 (Rule 1 Strict TDD): Generative `clojure.test.check` & unit tests for
   cross-platform pure helpers lifted into `bitecho.shell.server-shared` and
   `bitecho.light-node.runtime` during mechanical shell collapse."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.shell.mesh-shared :as mesh-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Cross-Platform `make-io-cell` (JVM AtomicReference & CLJS Array)
;; =============================================================================

(def ^:private gen-io-cell-op
  (gen/one-of [(gen/tuple (gen/return :reset) gen/small-integer)
               (gen/tuple (gen/return :swap-1) (gen/return :inc))
               (gen/tuple (gen/return :swap-2) gen/small-integer)
               (gen/tuple (gen/return :swap-3) gen/small-integer gen/small-integer)
               (gen/tuple (gen/return :swap-n) gen/small-integer gen/small-integer gen/small-integer)]))

(defspec ^{:fast true :doc "make-io-cell reset/swap operations match a pure value model."}
  prop-make-io-cell-matches-pure-model 50
  (prop/for-all [init gen/small-integer
                 ops (gen/vector gen-io-cell-op 0 25)]
                (let [cell (server-shared/make-io-cell init)
                      expected (reduce (fn [acc [op a b c]]
                                         (case op
                                           :reset (do (reset! cell a) a)
                                           :swap-1 (do (swap! cell inc) (inc acc))
                                           :swap-2 (do (swap! cell + a) (+ acc a))
                                           :swap-3 (do (swap! cell (fn [x y z] (+ x y z)) a b) (+ acc a b))
                                           :swap-n (do (swap! cell (fn [x y z w] (+ x y z w)) a b c) (+ acc a b c))))
                                       init
                                       ops)]
                  (= @cell expected))))

(deftest ^:fast make-io-cell-platform-contract-test
  (testing "make-io-cell supports IDeref/IAtom, compareAndSet on JVM, and works with make-atom-cursor"
    (let [root (server-shared/make-io-cell {:a 1 :b {:c 2}})
          cur (server-shared/make-atom-cursor root [:b :c])]
      #?(:clj (is (instance? clojure.lang.IAtom root)))
      (is (= 2 @cur))
      (is (= 5 (swap! cur + 3)))
      (is (= {:a 1 :b {:c 5}} @root))
      #?(:clj (do
                (is (false? (compare-and-set! root {:wrong true} {:ok false})))
                (is (true? (compare-and-set! root {:a 1 :b {:c 5}} {:a 9})))
                (is (= {:a 9} @root)))))))

;; =============================================================================
;; 2. HTTP Redirects, Config Pointer Stage Parsing & Public Status Snapshot
;; =============================================================================

(defspec ^{:fast true :doc "build-https-redirect-location always emits https scheme, host fallback, and omits default :443."}
  prop-build-https-redirect-location-invariants 50
  (prop/for-all [host (gen/elements ["bitecho.org" "ns1.bitecho.org:80" "localhost:8080" ""])
                 port (gen/elements [443 8443 9443])
                 path (gen/elements ["/" "/app/" "/status?foo=1"])]
                (let [loc (server-shared/build-https-redirect-location host "bitecho.org" port path)
                      expected-host (if (str/blank? host) "bitecho.org" (first (str/split host #":")))]
                  (and (str/starts-with? loc (str "https://" expected-host))
                       (str/ends-with? loc path)
                       (if (= port 443)
                         (not (str/includes? loc ":443"))
                         (str/includes? loc (str ":" port)))))))

(defspec ^{:fast true :doc "parse-config-pointer-body roundtrips canonical EDN pointer maps."}
  prop-parse-config-pointer-body-edn-roundtrip 40
  (prop/for-all [seq-n (gen/choose 1 1000)
                 ep (gen/choose 1 10000)
                 h (gen/fmap #(str "sha256-" %) gen/nat)]
                (let [m {:seq seq-n :activate-at-epoch ep :config-hash h}
                      parsed (server-shared/parse-config-pointer-body (pr-str m) nil)]
                  (= parsed m))))

(deftest ^:fast config-stage-and-public-status-test
  (testing "parse-config-pointer-body handles JSON wrapper and rejects blanks"
    (is (nil? (server-shared/parse-config-pointer-body "" nil)))
    (is (nil? (server-shared/parse-config-pointer-body "   " nil)))
    (is (= {:seq 7 :config-hash "abc"}
           (server-shared/parse-config-pointer-body
            "{\"pointer\":{\"seq\":7,\"config-hash\":\"abc\"}}"
            (fn [_] {:pointer {:seq 7 :config-hash "abc"}}))))
    (is (= {:status 403 :body {:ok false :error "bad-sig"}}
           (server-shared/build-config-stage-response {:ok? false :error :bad-sig})))
    (is (= {:status 200
            :body {:ok true :staged true :idempotent false
                   :config_hash "h1" :seq 3 :activate_at_epoch 99}}
           (server-shared/build-config-stage-response
            {:ok? true :idempotent? false
             :pointer {:config-hash "h1" :seq 3 :activate-at-epoch 99}}))))
  (testing "build-public-status-snapshot reports healthy/degraded relays deterministically"
    (let [snap (server-shared/build-public-status-snapshot
                {:leader-election {:healthy-nodes #{:ns1}}
                 :data {:pointers {["bitecho.org/infra" "web/app/release"] {:pointer/seq 42}}}}
                {:cluster {:nodes {:ns1 {:http-url "https://ns1.bitecho.org"}
                                   :ns2 {}}}}
                120
                1700000000000)]
      (is (= 120 (:finalized_epoch snap)))
      (is (= 42 (:release_seq snap)))
      (is (= 2 (count (:relays snap)))))))

;; =============================================================================
;; 3. Relay Helpers (Envelope Extraction, Poll/Ack Events, Chain-State Merge)
;; =============================================================================

(defspec ^{:fast true :doc "relay-auth-error-status maps :poll-epoch-unsynced to 503 and all other errors to 403."}
  prop-relay-auth-error-status-invariants 40
  (prop/for-all [err (gen/elements [:poll-epoch-unsynced :invalid-signature :missing-pop-headers nil])]
                (= (server-shared/relay-auth-error-status err)
                   (if (= err :poll-epoch-unsynced) 503 403))))

(defspec ^{:fast true :doc "merge-cached-chain-state-snapshots preserves fresh entries and expires caches >= 60s."}
  prop-merge-cached-chain-state-fresh-wins 40
  (prop/for-all [fresh-ep (gen/choose 10 500)
                 cached-ep (gen/choose 1 500)
                 age-ms (gen/choose 0 120000)]
                (let [now-ms 200000
                      fresh [{:validator-pubkey "val1" :finalized-epoch fresh-ep}]
                      cached {:snapshots [{:validator-pubkey "val1" :finalized-epoch cached-ep}
                                          {:validator-pubkey "val2" :finalized-epoch 7}]
                              :cached-at-ms (- now-ms age-ms)}
                      merged (server-shared/merge-cached-chain-state-snapshots fresh cached now-ms)
                      by-pk (into {} (map (juxt :validator-pubkey identity)) merged)]
                  (and (= fresh-ep (:finalized-epoch (get by-pk "val1")))
                       (if (< age-ms 60000)
                         (= 2 (count merged))
                         (= 1 (count merged)))))))

(deftest ^:fast relay-send-poll-ack-and-chain-state-helpers-test
  (testing "extract-relay-send-envelope handles JSON object and raw binary bytes"
    (let [raw (fressian/utf8->bytes "hello")
          r-bin (server-shared/extract-relay-send-envelope
                 {:content-type "application/octet-stream"
                  :body-bytes raw
                  :first-byte (aget raw 0)
                  :parse-json-fn (fn [_] (throw (ex-info "should-not-parse" {})))})
          json-raw (fressian/utf8->bytes "{\"envelope_hex\":\"aa\",\"async\":true}")
          r-json (server-shared/extract-relay-send-envelope
                  {:content-type "application/json"
                   :body-bytes json-raw
                   :first-byte (aget json-raw 0)
                   :parse-json-fn (fn [_] {"envelope_hex" "aa" "async" true})})]
      (is (= raw (:envelope r-bin)))
      (is (false? (:async-rpc? r-bin)))
      (is (= "aa" (:envelope r-json)))
      (is (true? (:async-rpc? r-json)))))
  (testing "build-relay-poll-event and build-relay-ack-event omit nil optional fields"
    (let [pev (server-shared/build-relay-poll-event
               {:pubkey "pk1" :since-seq 5 :since-broadcast-seq 2 :raw-poll-epoch 10
                :timestamp-ms 100 :nonce "n1" :signature "s1" :subnets ["s/a"]}
               11 200)
          aev (server-shared/build-relay-ack-event
               {:pubkey "pk1" :ack-seq 5 :ack-broadcast-seq 0 :raw-poll-epoch nil
                :timestamp-ms 100 :nonce "n1" :signature "s1"}
               nil 200)]
      (is (= :relay-poll (:type pev)))
      (is (= 10 (:poll-epoch pev)))
      (is (= 11 (:current-epoch pev)))
      (is (= ["s/a"] (:subnets pev)))
      (is (= :relay-ack (:type aev)))
      (is (not (contains? aev :poll-epoch)))
      (is (not (contains? aev :current-epoch)))
      (is (not (contains? aev :ack-broadcast-seq)))))
  (testing "build-relay-chain-state-response supports both keyword and string keys"
    (let [kw-r (server-shared/build-relay-chain-state-response
                {:pubkey "pk" :snapshots [] :epoch 5 :min-signaling-burn 100 :bootstrap "bitecho.org"})
          str-r (server-shared/build-relay-chain-state-response
                 {:pubkey "pk" :snapshots [] :epoch 5 :min-signaling-burn 100 :bootstrap "bitecho.org"
                  :include-runtime-tip? true :tip-seq 9 :root "r0" :string-keys? true})]
      (is (= true (:ok kw-r)))
      (is (= 5 (:epoch kw-r)))
      (is (= true (get str-r "ok")))
      (is (= 9 (get str-r "tip_seq")))
      (is (= "r0" (get str-r "root"))))))

;; =============================================================================
;; 4. Artifact, RPC Config, Telemetry & Full-Node Statusz Helpers
;; =============================================================================

(defspec ^{:fast true :doc "resolve-max-artifact-blob-bytes clamps every positive limit to <= max-chunk-bytes."}
  prop-resolve-max-artifact-blob-bytes-clamped 40
  (prop/for-all [req-max (gen/one-of [(gen/return nil) (gen/choose 1 (* 64 1024 1024))])]
                (let [v (server-shared/resolve-max-artifact-blob-bytes
                         (when req-max {:http {:max-artifact-blob-bytes req-max}}))]
                  (and (pos? v) (<= v chunk-const/max-chunk-bytes)))))

(deftest ^:fast rpc-config-role-and-telemetry-helpers-test
  (testing "resolve-server-node-role & build-effective-rpc-config"
    (is (= :validator (server-shared/resolve-server-node-role {:validator-node {}} {})))
    (is (= :validator (server-shared/resolve-server-node-role {} {:role :validator})))
    (is (= :relay (server-shared/resolve-server-node-role {} {})))
    (let [cfg (server-shared/build-effective-rpc-config
               {} {:paid-reads-enabled? true :datalog-require-paid? true} nil true)]
      (is (true? (:paid-reads-enabled? cfg)))
      (is (true? (:datalog-require-paid? cfg)))
      (is (contains? (set (:trusted-dac-anchors cfg)) core-infra/k-node1-validator-pubkey))))
  (testing "sign-telemetry-artifact-blob-and-pointer signs valid self pointer"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          res (server-shared/sign-telemetry-artifact-blob-and-pointer
               {:auth-pub pk :auth-priv (:private kp)
                :subnet-id "bitecho.org/infra"
                :path "telemetry/ns1/digest.edn"
                :edn-bytes (fressian/utf8->bytes "{:ok true}")
                :seq 123})]
      (is (:ok? res))
      (is (= 123 (get-in res [:pointer :pointer/seq])))
      (is (= (get-in res [:blob :blob/cid]) (get-in res [:pointer :pointer/target])))))
  (testing "build-validator-telemetry-metrics & build-infra-telemetry-metrics"
    (let [vm (server-shared/build-validator-telemetry-metrics
              {:epoch 10 :last-executed-finalized-epoch 9 :failed-receipts-count 2
               :pending-receipts [1] :notarized-blocks {:a 1} :finalized-blocks {:a 1}}
              {:validator-event-error-count 1}
              3
              {:conn_dropped 4 :conn_stale 5})
          im (server-shared/build-infra-telemetry-metrics
              {:epoch 8 :subnet-id "bitecho.org/infra" :data {:pointers {["s" "p"] {}}}}
              {:epoch 10 :last-executed-finalized-epoch 9 :failed-receipts-count 1}
              {:validator-event-error-count 0 :http-5xx-count 2 :poll-telemetry {:poll-count 7}}
              nil
              {:dropped 3 :ignored-stale 1}
              6)]
      (is (= 10 (:head-epoch vm)))
      (is (= 3 (:peers-connected ((:service-counters-fn vm) {:failed 1 :verr 0}))))
      (is (= 9 (:finalized-epoch im)))
      (is (= 6 (:active-waiters ((:service-counters-fn im) {:failed 0 :verr 0 :http-5xx 1}))))))
  (testing "build-full-node-statusz-payload preserves full /statusz contract"
    (let [p (server-shared/build-full-node-statusz-payload
             {:runtime "nodejs"
              :version "test-v1"
              :node-id :ns3
              :sub {:subnet-id "devnet.bitecho.org"
                    :leader-election {:role :leader :leader-id :ns3 :term 2 :healthy-nodes #{:ns1 :ns2 :ns3}}
                    :data {:pointers {} :blobs {:hot-bytes 10 :max-hot-bytes 100 :entries {}}}}
              :fin-ep 55
              :egress 1024
              :memory {:rss-bytes 1000 :heap-used-bytes 500 :heap-total-bytes 800
                       :external-bytes 100 :array-buffers-bytes 50}
              :has-mem-raw? true
              :max-old-space-mb 512
              :heap-spaces nil
              :rt-metrics {:diagnostics {} :env2-metrics (server-shared/init-server-env2-metrics)}
              :ab-dm {}
              :pt-reg {:active-pairs {} :draining-order [] :active-timers 0}
              :tcp-socket-wraps 1
              :open-fds 12
              :cfg {}
              :rt {}
              :live-st nil
              :vnode nil
              :shell-summaries {:runtime {} :http nil :dns nil :smtp nil}
              :telem-missing-cnt 0
              :all-missing []
              :agent-conns-cnt 0
              :live-agent-conns-cnt 0
              :ice-pwds-cnt 0
              :hot-blob-bytes 10
              :relay-q-bytes 0
              :dc-q-bytes 0
              :scratch-ab-bytes 0
              :st-ab-bytes 0
              :dc-sess-ab-bytes 0
              :tls-ab-bytes 0
              :mem-acct {}
              :storage-metering-state {}
              :voucher-ledger-state {}
              :now-ms 1700000000000})]
      (is (true? (:ok p)))
      (is (= "nodejs" (:runtime p)))
      (is (= 55 (:finalized_epoch p)))
      (is (map? (:security_flags p)))
      (is (map? (:diagnostics p)))
      (is (map? (:envelope_v2 p))))))

;; =============================================================================
;; 5. Light-Node Runtime Stage-C & Startup Diagnostics Helpers
;; =============================================================================

(defspec ^{:fast true :doc "extract-stage-c-backup-opts obeys cmd > opts > default precedence."}
  prop-extract-stage-c-backup-opts-precedence 40
  (prop/for-all [cmd-sub (gen/elements [nil "sub/a"])
                 opt-sub (gen/elements [nil "sub/b"])
                 cmd-slot (gen/elements [nil "custom-slot"])]
                (let [out (light-rt/extract-stage-c-backup-opts
                           (cond-> {}
                             cmd-sub (assoc "subnet_id" cmd-sub)
                             cmd-slot (assoc "slot" cmd-slot))
                           (cond-> {} opt-sub (assoc :subnet-id opt-sub))
                           "https://ns1.bitecho.org"
                           "state-backup-v1")]
                  (and (= (:subnet-id out) (or cmd-sub opt-sub "bitecho.org/infra"))
                       (= (:slot out) (or cmd-slot "state-backup-v1"))
                       (= (:relay-url out) "https://ns1.bitecho.org")))))

(deftest ^:fast stage-c-response-and-startup-diagnostics-test
  (testing "format-backup-put-response and format-backup-restore-response match JVM/Node wire formats"
    (let [ok-jvm (light-rt/format-backup-put-response
                  {:ok? true :seq 3 :cid "c1" :path "p1" :transport :rpc}
                  {:cmd-key? true :relay-url "https://ns1.bitecho.org"})
          ok-node (light-rt/format-backup-put-response
                   {:ok? true :seq 3 :cid "c1" :path "p1" :transport :rpc}
                   {:cmd-key? false :subnet-id "bitecho.org/infra"})
          err-f (light-rt/format-backup-restore-fetch-error
                 {:ok? false :error :backup-not-found} "backup/x" {:cmd-key? false})
          ok-r (light-rt/format-backup-restore-response
                {:ok? true :seq 3 :cid "c1" :path "p1" :summary {:k 1}}
                {:cmd-key? true})]
      (is (= "backup-put" (get ok-jvm "cmd")))
      (is (= "https://ns1.bitecho.org" (get ok-jvm "relay_url")))
      (is (= "rpc" (get ok-jvm "transport")))
      (is (= "bitecho.org/infra" (get ok-node "subnet_id")))
      (is (not (contains? ok-node "cmd")))
      (is (= "backup-not-found" (get err-f "error")))
      (is (= "backup-restore" (get ok-r "cmd")))))
  (testing "apply-startup-diagnostics-to-state folds diagnostics and sets corrupt auto-restore flag"
    (let [{:keys [state all-diags]}
          (light-rt/apply-startup-diagnostics-to-state
           {:diagnostics {}}
           {:keystore-security-tier :encrypted-keystore-0600
            :diagnostics [{:reason :keystore-loaded}]}
           [{:reason :local-state-corrupt-fallback :detail "bad-crc"}])]
      (is (= 2 (count all-diags)))
      (is (= 1 (get-in state [:diagnostics :keystore-loaded])))
      (is (= 1 (get-in state [:diagnostics :local-state-corrupt-fallback])))
      (is (= :encrypted-keystore-0600 (:keystore-security-tier state)))
      (is (true? (:pending-corrupt-auto-restore? state))))))

;; =============================================================================
;; 6. Pass 2 Multi-File Deduplication: Updater Config, VCS Dir Walker & Artifact/Directory
;; =============================================================================

(defspec ^{:fast true :doc "build-updater-init-config-from-opts normalizes CLI keys and preserves explicit overrides."}
  prop-build-updater-init-config-from-opts-preserves-overrides 40
  (prop/for-all [poll (gen/choose 1000 120000)
                 pqc? gen/boolean
                 quorum? gen/boolean
                 chan (gen/elements [nil :stable :canary])]
                (let [cfg {:auto-update-pointer "https://ns1.bitecho.org/ptr"
                           :auto-update-interval-ms poll
                           :auto-update-force-http? true
                           :pin-version "1.2.3"
                           :deploy-crl-url "https://ns1.bitecho.org/crl"
                           :require-pqc-identity? pqc?
                           :enforce-deploy-quorum? quorum?
                           :deploy-channel chan}
                      out (deploy/build-updater-init-config-from-opts
                           cfg {:node-id :ns1 :artifact-role :full-node :current-version "1.0.0"})]
                  (and (= "ns1" (:node-id out))
                       (= :full-node (:artifact-role out))
                       (= (max 5000 poll) (:poll-interval-ms out))
                       (= pqc? (:require-pqc-identity? out))
                       (= quorum? (:enforce-deploy-quorum? out))
                       (= "1.2.3" (:pinned-version out))))))

(deftest ^:fast walk-vcs-import-dir-safety-invariants-test
  (testing "walk-vcs-import-dir! skips .git, rejects symlinks, enforces tree/byte caps deterministically"
    (let [fs-entries {"/root" {:dir? true :real "/root" :children [".git" "a.txt" "sub"]}
                      "/root/.git" {:dir? true :real "/root/.git" :children ["HEAD"]}
                      "/root/a.txt" {:file? true :rel "a.txt" :bytes (fressian/utf8->bytes "hi") :mode "100644"}
                      "/root/sub" {:dir? true :real "/root/sub" :children ["b.txt"]}
                      "/root/sub/b.txt" {:file? true :rel "sub/b.txt" :bytes (fressian/utf8->bytes "world") :mode "100644"}}
          mk-io (fn [entries]
                  {:init-root (fn [_] {:ok? true :abs-root "/root" :real-root "/root"})
                   :real-path (fn [p] (:real (get entries p)))
                   :within-root? (fn [rp rr] (or (= rp rr) (str/starts-with? rp (str rr "/"))))
                   :list-children (fn [dir]
                                    (mapv (fn [nm] {:name nm :path (str dir "/" nm)})
                                          (:children (get entries dir))))
                   :rel-path (fn [_abs child-p] (:rel (get entries child-p)))
                   :stat-child (fn [child-p]
                                 (let [e (get entries child-p)]
                                   {:symlink? (boolean (:symlink? e))
                                    :dir? (boolean (:dir? e))
                                    :file? (boolean (:file? e))}))
                   :read-regular (fn [child-p _rel _max-file]
                                   (let [e (get entries child-p)]
                                     {:ok? true :bytes (:bytes e) :size (fressian/count-bytes (:bytes e)) :mode (:mode e)}))})
          ok-res (light-rt/walk-vcs-import-dir! "/root" {:max-checkout-bytes 100 :max-file-bytes 50 :max-tree-entries 10} (mk-io fs-entries))
          cap-res (light-rt/walk-vcs-import-dir! "/root" {:max-checkout-bytes 4 :max-file-bytes 50 :max-tree-entries 10} (mk-io fs-entries))
          sym-entries (assoc fs-entries "/root/a.txt" {:symlink? true :rel "a.txt"})
          sym-res (light-rt/walk-vcs-import-dir! "/root" {:max-checkout-bytes 100 :max-file-bytes 50 :max-tree-entries 10} (mk-io sym-entries))]
      (is (:ok? ok-res))
      (is (= ["a.txt" "sub/b.txt"] (mapv :path (:entries ok-res))))
      (is (false? (:ok? cap-res)))
      (is (= :vcs-checkout-too-large (:error cap-res)))
      (is (false? (:ok? sym-res)))
      (is (= :vcs-symlink-not-supported (:error sym-res))))))

(deftest ^:fast execute-directory-get-and-mesh-handler-test
  (testing "execute-directory-get! resolves primary or fallback path and returns 404 when missing"
    (let [out (volatile! nil)
          bs (fressian/utf8->bytes "{\"pubkey\":\"aa\"}")]
      (server-shared/execute-directory-get!
       {:net-uri "bitecho.org" :dir-path "alice"
        :resolve-path! (fn [p] (when (= p "dir/alice") {:ok? true :blob {:blob/bytes bs :blob/media-type "application/json"}}))
        :send-ok! (fn [ct bytes] (vreset! out [:ok ct (fressian/count-bytes bytes)]))
        :send-not-found! (fn [] (vreset! out [:not-found]))})
      (is (= [:ok "application/json; charset=utf-8" (fressian/count-bytes bs)] @out))
      (server-shared/execute-directory-get!
       {:net-uri "bitecho.org" :dir-path nil
        :resolve-path! (fn [_] {:ok? false})
        :send-ok! (fn [_ _] (vreset! out [:ok]))
        :send-not-found! (fn [] (vreset! out [:not-found]))})
      (is (= [:not-found] @out))))
  (testing "mesh-shared/make-shared-agent-connection-handler enforces connection cap"
    (let [closed (volatile! false)
          cap-logged (volatile! false)
          conns (server-shared/make-io-cell (into {} (map (fn [i] [(str "pk" i) {:phase :open :node i}]) (range 256))))
          handler (mesh-shared/make-shared-agent-connection-handler
                   {:agent-conns conns
                    :max-agent-conns 256
                    :safe-close-dc! (fn [_] (vreset! closed true))
                    :on-cap-exceeded! (fn [_ _] (vreset! cap-logged true))})]
      (handler {:remote-addr "1.2.3.4"})
      (is (true? @closed))
      (is (true? @cap-logged)))))

;; =============================================================================
;; 7. Pass 3-4 Shared Helpers: step-atom-in!, dissoc-peer-ice-pwd, hub-common,
;;    status-core/sample-runtime-baseline-ab, service-gw wire formatters, lock runner
;; =============================================================================

(defspec ^{:fast true :doc "sample-runtime-baseline-ab freezes monotonically within max-cap-bytes."}
  prop-sample-runtime-baseline-ab-bounded 40
  (prop/for-all [ab (gen/choose 0 (* 1024 1024))
                 app (gen/choose 0 (* 512 1024))
                 cap (gen/choose 1024 (* 512 1024))
                 warm? gen/boolean]
                (let [[st1 v1] (status-core/sample-runtime-baseline-ab nil ab app cap 1000 false)
                      [_ v2] (status-core/sample-runtime-baseline-ab st1 (+ ab 50000) app cap 2000 warm?)]
                  (and (>= v1 0) (<= v1 cap) (>= v2 0) (<= v2 cap) (>= v2 v1)))))

(deftest ^:fast pass3-and-pass4-lifted-helpers-test
  (testing "step-atom-in! and dissoc-peer-ice-pwd preserve atomic state transitions"
    (let [a (server-shared/make-io-cell {:sub {:n 1} :pwds {"u1" "p1" [:owner "u1"] "pk1" :order ["u1" "u2"]}})
          effs (server-shared/step-atom-in! a [:sub] (fn [s] [(update s :n inc) [:did-inc]]))]
      (is (= [:did-inc] effs))
      (is (= 2 (get-in @a [:sub :n])))
      (swap! a update :pwds server-shared/dissoc-peer-ice-pwd "u1")
      (is (= {:order ["u2"]} (:pwds @a)))))
  (testing "hub-common/diag-delta-effects subtracts already-lifted codes and sanitize-hub-result strips secrets"
    (let [d-fx (hub-common/diag-delta-effects
                {:diagnostics {:a 1 :b 0}}
                {:diagnostics {:a 3 :b 2 :dropped 5}}
                [{:fx/type :fx/diagnose :code :a}]
                {:source :hub/session :exclude-keys #{:dropped}})
          san (hub-common/sanitize-hub-result
               {:privkey-bytes "secret" :response {"ok" true :private-key "nope"} :state {:x 1}}
               nil)]
      (is (= {:a 1 :b 2} (frequencies (map :code d-fx))))
      (is (not (contains? san :privkey-bytes)))
      (is (not (contains? (:response san) :private-key)))))
  (testing "service-gw/format-service-wire and format-quote-response-wire produce canonical wire maps"
    (let [sw (service-gw/format-service-wire
              {:service-id "echo" :version "1.0" :manifest-cid "c1" :ops [:plugin.echo/ping]
               :pricing-model :flat :price-ech 5 :settlement-mode :burn :recipient-principal "p1"
               :descriptor-hash "h1" :advertise? false :provider "prov1"})
          qw (service-gw/format-quote-response-wire
              {:ok? true :quote-hash "qh1" :peer "prov1"
               :quote {:schema :bitecho.rpc.quote/v1 :service-id "echo" :op :plugin.echo/ping
                       :manifest-cid "c1" :descriptor-hash "h1" :pricing-model :flat
                       :max-price-ech 5 :settlement-mode :burn :recipient-principal "p1"
                       :quoted-epoch 10 :quote-expires-epoch 12}}
              "echo")]
      (is (= "echo" (get sw "service_id")))
      (is (= ["plugin.echo/ping"] (get sw "ops")))
      (is (= "prov1" (get sw "provider")))
      (is (true? (get qw "ok")))
      (is (= "bitecho.rpc.quote/v1" (get-in qw ["quote" "schema"])))))
  (testing "server-shared/acquire-serve-lock! & release-serve-lock! acquire, reject duplicate, and release"
    (let [fs (server-shared/make-io-cell {})
          io-map {:ensure-dir! (fn [_] nil)
                  :lock-path #(str % "/serve.lock")
                  :exists? #(contains? @fs %)
                  :read-lock-holder (fn [lp _] (get @fs lp))
                  :read-edn #(get @fs %)
                  :write-exclusive! (fn [lp payload]
                                      (if (contains? @fs lp)
                                        :exists
                                        (do (swap! fs assoc lp payload) :created)))
                  :delete-file! (fn [lp] (swap! fs dissoc lp) true)}
          r1 (server-shared/acquire-serve-lock! "/tmp/s" {:current-pid 101 :token "t1" :pid-alive-fn #{101} :timestamp-ms 1000} io-map)
          r2 (server-shared/acquire-serve-lock! "/tmp/s" {:current-pid 202 :token "t2" :pid-alive-fn #{101} :timestamp-ms 1001} io-map)]
      (is (true? (:ok? r1)))
      (is (false? (:ok? r2)))
      (is (= "duplicate-instance" (:error r2)))
      (is (true? (server-shared/release-serve-lock! "/tmp/s" 101 "t1" io-map)))
      (is (empty? @fs))))
  (testing "light-rt/make-serve-rpc-reply-fn updates state, sends envelopes, and saves asynchronously"
    (let [st-a (server-shared/make-io-cell {:n 0})
          conn-a (server-shared/make-io-cell {:send-fn :mock-send})
          sent (volatile! nil)
          saved (volatile! nil)
          reply! (light-rt/make-serve-rpc-reply-fn
                  {:state-atom st-a :conn-atom conn-a :identity {:privkey-bytes :sk}
                   :state-file "/tmp/st" :opts {}
                   :handle-cmd-fn (fn [st cmd _ _] {:state (assoc st :last cmd) :net-envelopes [:env1]})
                   :build-cmd-opts-fn (fn [_ _ _] {})
                   :send-routed! (fn [envs sf _ _ _ _] (vreset! sent [envs sf]))
                   :save-state-async! (fn [sf st] (vreset! saved [sf st]))})]
      (reply! {"cmd" "rpc-respond"})
      (is (= {"cmd" "rpc-respond"} (:last @st-a)))
      (is (= [[:env1] :mock-send] @sent))
      (is (= ["/tmp/st" {:n 0 :last {"cmd" "rpc-respond"}}] @saved))))
  (testing "M1/L1: build-updater-init-config-from-opts strips nil keys and preserves explicit false; extract-stage-c-backup-opts preserves default-relay precedence"
    (let [cfg1 (deploy/build-updater-init-config-from-opts
                {:auto-update-pointer "https://ns1.bitecho.org/ptr.edn"
                 :pointer-url nil
                 :auto-update-interval-ms 60000
                 :poll-interval-ms nil}
                {:node-id "n1" :artifact-role :light-node :current-version "0.1.0"})
          opts-false {:prefer-manifest-first? false :auto-update-pointer "https://ns1.bitecho.org/ptr.edn"}
          cfg2 (deploy/build-updater-init-config-from-opts
                opts-false
                (cond-> {:node-id "n1" :artifact-role :light-node :current-version "0.1.0"}
                  (not (contains? opts-false :prefer-manifest-first?))
                  (assoc :prefer-manifest-first? true)))
          b1 (light-rt/extract-stage-c-backup-opts {} {:relay-url "https://opt.example"} "https://default.example" "s1")
          b2 (light-rt/extract-stage-c-backup-opts {} {:relay-url "https://opt.example"} nil "s1")
          b3 (light-rt/extract-stage-c-backup-opts {"relay_url" "https://cmd.example"} {:relay-url "https://opt.example"} "https://default.example" "s1")]
      (is (= "https://ns1.bitecho.org/ptr.edn" (:pointer-url cfg1)))
      (is (= 60000 (:poll-interval-ms cfg1)))
      (is (false? (:prefer-manifest-first? cfg2)))
      (is (= "https://default.example" (:relay-url b1)))
      (is (= "https://opt.example" (:relay-url b2)))
      (is (= "https://cmd.example" (:relay-url b3))))))
