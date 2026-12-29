(ns bitecho.shell.server-shared-test
  "Gate G-D3 (Rule 1 Strict TDD): Generative `clojure.test.check` & unit tests for
   cross-platform pure helpers lifted into `bitecho.shell.server-shared` and
   `bitecho.light-node.runtime` during mechanical shell collapse."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.observability.core :as obs]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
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
  (testing "server-shared/make-shared-agent-connection-handler enforces connection cap"
    (let [closed (volatile! false)
          cap-logged (volatile! false)
          conns (server-shared/make-io-cell (into {} (map (fn [i] [(str "pk" i) {:phase :open :node i}]) (range 256))))
          handler (server-shared/make-shared-agent-connection-handler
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

;; =============================================================================
;; Graduated Server Shared & Relay Auth Invariants (BIP-060 Wave 9A)
;; =============================================================================

(def ^:private gen-ip
  (gen/fmap (fn [[a b]] (str "198.51." a "." b))
            (gen/tuple (gen/choose 0 255) (gen/choose 1 254))))

(def ^:private gen-seed
  (gen/fmap #(str "w17a-seed-" %) (gen/choose 1 100000)))

(def ^:private gen-nonce
  (gen/fmap #(str "nonce-" %) (gen/choose 1 1000000)))

(defspec ^{:doc "Valid signed v2 /relay/v1/poll requests classify as :zero-burn-relay-authenticated keyed by principal."}
  prop-poll-v2-authenticates-by-principal 50
  (prop/for-all [seed gen-seed
                 ip gen-ip
                 nonce gen-nonce
                 ep (gen/choose 1000 500000)
                 since-seq (gen/choose 0 5000)]
                (let [kp (crypto/generate-keypair seed)
                      pk-hex (basalt/bytes->hex (:public kp))
                      sig (relay/sign-poll-request-v2
                           (:private kp)
                           {:pubkey pk-hex :since-seq since-seq :poll-epoch ep :nonce nonce})
                      req {:pubkey pk-hex
                           :since-seq since-seq
                           :poll-epoch ep
                           :nonce nonce
                           :signature sig
                           :current-epoch ep
                           :now-ms 1700000000000}
                      src (relay/extract-authenticated-relay-poll-source {} req ip)]
                  (and (true? (:authenticated? src))
                       (= :zero-burn-relay-authenticated (:traffic-class src))
                       (= (str "principal:" pk-hex) (:source-id src))
                       (= pk-hex (:source-pubkey src))))))

(defspec ^{:doc "Missing, malformed, tampered, or out-of-skew /relay/v1/poll falls back fail-closed to :unauthenticated-ingress."}
  prop-invalid-or-tampered-poll-falls-back-to-unauth-ip 50
  (prop/for-all [seed gen-seed
                 ip gen-ip
                 nonce gen-nonce
                 ep (gen/choose 1000 500000)]
                (let [kp (crypto/generate-keypair seed)
                      pk-hex (basalt/bytes->hex (:public kp))
                      sig (relay/sign-poll-request-v2
                           (:private kp)
                           {:pubkey pk-hex :since-seq 0 :poll-epoch ep :nonce nonce})
                      tampered (relay/extract-authenticated-relay-poll-source
                                {}
                                {:pubkey pk-hex
                                 :since-seq 0
                                 :poll-epoch ep
                                 :nonce (str nonce "-tampered")
                                 :signature sig
                                 :current-epoch ep
                                 :now-ms 1700000000000}
                                ip)
                      unsigned (relay/extract-authenticated-relay-poll-source
                                {}
                                {:pubkey pk-hex :since-seq 0}
                                ip)
                      bad-skew (relay/extract-authenticated-relay-poll-source
                                {}
                                {:pubkey pk-hex
                                 :since-seq 0
                                 :poll-epoch ep
                                 :nonce nonce
                                 :signature sig
                                 :current-epoch (+ ep 200)
                                 :now-ms 1700000000000}
                                ip)]
                  (every? (fn [s]
                            (and (false? (:authenticated? s))
                                 (= :unauthenticated-ingress (:traffic-class s))
                                 (= ip (:source-id s))
                                 (nil? (:source-pubkey s))))
                          [tampered unsigned bad-skew]))))

(deftest prop-send-envelope-auth-classification-test
  (testing "Valid signed /relay/v1/send envelopes classify by verified sender; forged/malformed fall back to unauth IP"
    (let [mldsa-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "w17a-mldsa-seed")))
          mldsa-signer {:signer-alg :mldsa65
                        :signer-pk (:public-key mldsa-kp)
                        :signer-sk (:private-key mldsa-kp)}
          res (tc/quick-check
               15
               (prop/for-all [seed gen-seed
                              ip gen-ip
                              seq-n (gen/choose 1 1000)]
                             (let [kp (crypto/generate-keypair seed)
                                   pk-hex (basalt/bytes->hex (:public kp))
                                   wrapped (core-mesh/wrap-agent-event
                                            {:bitecho/type :rpc-req
                                             :type :rpc-req
                                             :req-id (str "w17a-" seq-n)
                                             :op :pointer-get
                                             :payload {:seq seq-n}
                                             :ts-ms 1797992800000}
                                            pk-hex
                                            (:private kp)
                                            nil
                                            {:envelope-v2-emit? true
                                             :peer-supports-v2? true
                                             :net-uri env2/default-net-uri
                                             :mldsa65-signer mldsa-signer})
                                   wire-bytes (fressian/encode-wire wrapped)
                                   v2-opts {:verify-v2-fn #(env2/decode-inbound-wire-v1-or-v2 % {:net-uri env2/default-net-uri})}
                                   ok-bytes (relay/extract-authenticated-relay-send-source wire-bytes ip v2-opts)
                                   ok-map (relay/extract-authenticated-relay-send-source wrapped ip v2-opts)
                                   forged-map (relay/extract-authenticated-relay-send-source
                                               (assoc-in wrapped [:sig :bytes] (fressian/utf8->bytes "0000")) ip v2-opts)
                                   garbage (relay/extract-authenticated-relay-send-source "not-valid-envelope" ip v2-opts)]
                               (and (true? (:authenticated? ok-bytes))
                                    (= :zero-burn-relay-authenticated (:traffic-class ok-bytes))
                                    (= (str "principal:" (:from wrapped)) (:source-id ok-bytes))
                                    (= (:from wrapped) (:source-pubkey ok-bytes))
                                    (true? (:authenticated? ok-map))
                                    (= (str "principal:" (:from wrapped)) (:source-id ok-map))
                                    (false? (:authenticated? forged-map))
                                    (= :unauthenticated-ingress (:traffic-class forged-map))
                                    (= ip (:source-id forged-map))
                                    (false? (:authenticated? garbage))
                                    (= :unauthenticated-ingress (:traffic-class garbage))
                                    (= ip (:source-id garbage))))))]
      (is (:pass? res) (pr-str res))))

  (testing "M1: deeply nested / oversized Fressian payloads fail closed under bounded decode before defense bucketing"
    (let [ip "198.51.100.88"
          deep-nested (reduce (fn [acc _] {:nested acc}) {:leaf 1} (range 40))
          deep-bytes (fressian/encode-wire deep-nested)
          res-deep (relay/extract-authenticated-relay-send-source deep-bytes ip)
          oversized-hex (apply str (repeat 600000 "a"))
          res-big (relay/extract-authenticated-relay-send-source oversized-hex ip)]
      (is (false? (:authenticated? res-deep)))
      (is (= :unauthenticated-ingress (:traffic-class res-deep)))
      (is (= ip (:source-id res-deep)))
      (is (nil? (:source-pubkey res-deep)))
      (is (false? (:authenticated? res-big)))
      (is (= :unauthenticated-ingress (:traffic-class res-big)))
      (is (= ip (:source-id res-big)))
      (is (nil? (:source-pubkey res-big)))))

  (testing "L1: verified :v 2 envelope callback classifies into :zero-burn-relay-authenticated by verified sender"
    (let [ip "198.51.100.89"
          v2-bytes (fressian/encode-canonical {:v 2 :t :gossip/msg :from "echp1exampleprincipal"})
          res-ok (relay/extract-authenticated-relay-send-source
                  v2-bytes ip
                  {:verify-v2-fn (fn [_] {:ok? true :wire-version 2 :verified-sender "echp1exampleprincipal"})})
          res-bad (relay/extract-authenticated-relay-send-source
                   v2-bytes ip
                   {:verify-v2-fn (fn [_] {:ok? false :error :invalid-signature})})]
      (is (true? (:authenticated? res-ok)))
      (is (= :zero-burn-relay-authenticated (:traffic-class res-ok)))
      (is (= "principal:echp1exampleprincipal" (:source-id res-ok)))
      (is (= "echp1exampleprincipal" (:source-pubkey res-ok)))
      (is (false? (:authenticated? res-bad)))
      (is (= :unauthenticated-ingress (:traffic-class res-bad)))
      (is (= ip (:source-id res-bad))))))

(deftest shared-nat-isolation-and-no-raw-ip-leak-test
  (testing "Unauthenticated IP flood triggers :ban on shared NAT IP without impacting authenticated principals behind that NAT"
    (let [shared-ip "198.51.100.77"
          kp-a (crypto/generate-keypair "w17a-nat-prism")
          kp-b (crypto/generate-keypair "w17a-nat-axiom")
          pk-a (basalt/bytes->hex (:public kp-a))
          pk-b (basalt/bytes->hex (:public kp-b))
          src-a (relay/extract-authenticated-relay-poll-source
                 {}
                 {:pubkey pk-a :since-seq 0 :poll-epoch 340000 :nonce "n-a"
                  :signature (relay/sign-poll-request-v2
                              (:private kp-a)
                              {:pubkey pk-a :since-seq 0 :poll-epoch 340000 :nonce "n-a"})
                  :current-epoch 340000 :now-ms 1000}
                 shared-ip)
          src-b (relay/extract-authenticated-relay-poll-source
                 {}
                 {:pubkey pk-b :since-seq 0 :poll-epoch 340000 :nonce "n-b"
                  :signature (relay/sign-poll-request-v2
                              (:private kp-b)
                              {:pubkey pk-b :since-seq 0 :poll-epoch 340000 :nonce "n-b"})
                  :current-epoch 340000 :now-ms 1000}
                 shared-ip)
          src-flood (relay/extract-authenticated-relay-poll-source {} {:pubkey pk-a :signature "forged"} shared-ip)
          st0 (defense/init-defense-state {:token-bucket-capacity 3
                                           :refill-per-sec 0
                                           :ban-threshold 3
                                           :ban-duration-ms 300000})
          ;; Flood the unauthenticated bucket on shared-ip until banned
          [st-after-flood last-flood-dec flood-effs]
          (reduce (fn [[st _ effs] i]
                    (let [[st' dec fx] (defense/evaluate-request
                                        st (assoc src-flood :route "/relay/v1/poll" :now-ms (+ 1000 i)))]
                      [st' dec (into effs fx)]))
                  [st0 nil []]
                  (range 10))]
      (is (= :ban (:action last-flood-dec)))
      ;; Zero raw IP leakage in any emitted diagnostic or obs record
      (is (not (str/includes? (pr-str flood-effs) shared-ip)))
      ;; Both authenticated principals behind the exact same NAT IP still pass cleanly!
      (let [[st1 dec-a _] (defense/evaluate-request
                           st-after-flood (assoc src-a :route "/relay/v1/poll" :now-ms 1050))
            [_ dec-b _] (defense/evaluate-request
                         st1 (assoc src-b :route "/relay/v1/poll" :now-ms 1051))]
        (is (= :allow (:action dec-a)))
        (is (= :zero-burn-relay-authenticated (:traffic-class dec-a)))
        (is (= :allow (:action dec-b)))
        (is (= :zero-burn-relay-authenticated (:traffic-class dec-b)))))))

(deftest prop-stage-admission-epoch-and-env2-policy-test
  (testing "resolve-full-node-stage-admission-epoch binds monotonically to finalized epoch"
    (let [res (tc/quick-check
               100
               (prop/for-all [ep (gen/choose 0 500000)
                              fin (gen/choose 0 500000)
                              last-exec (gen/choose 0 500000)]
                             (let [st {:epoch ep
                                       :last-executed-finalized-epoch last-exec
                                       :streamlet {:finalized-epoch fin}}
                                   out (core-infra/resolve-full-node-stage-admission-epoch st)]
                               (and (true? (:bft? out))
                                    (= (max ep fin last-exec) (:block-epoch out))))))]
      (is (:pass? res) (pr-str res))))

  (testing "resolve-full-node-effective-env2-policy defaults to v2 enforcing and fails closed on invalid overrides"
    (let [def-res (core-infra/resolve-full-node-effective-env2-policy {} {} {})
          live-ovr (core-infra/resolve-full-node-effective-env2-policy
                    {}
                    {:config {:domains {:envelope-v2 {:envelope-v2-emit? true}}}}
                    {})
          cli-wins (core-infra/resolve-full-node-effective-env2-policy
                    {:envelope-v2-emit? false
                     :envelope-v2-pin-enforce? false
                     :explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-enforce?}}
                    {:config {:domains {:envelope-v2 {:envelope-v2-emit? true}}}}
                    {})
          bad-ovr (core-infra/resolve-full-node-effective-env2-policy
                   {}
                   {:config {:domains {:envelope-v2 {:envelope-v2-pin-enforce? true
                                                     :envelope-v2-emit? false}}}}
                   {})]
      (is (true? (:ok? def-res)))
      (is (true? (:envelope-v2-read? def-res)))
      (is (true? (:envelope-v2-emit? def-res)))
      (is (true? (:envelope-v2-pin-enforce? def-res)))
      (is (true? (:ok? live-ovr)))
      (is (true? (:envelope-v2-emit? live-ovr)))
      (is (true? (:ok? cli-wins)))
      (is (false? (:envelope-v2-emit? cli-wins)))
      ;; Fail-closed on invalid pin-without-emit override
      (is (false? (:ok? bad-ovr)))
      (is (true? (:envelope-v2-emit? bad-ovr)))
      (is (true? (:envelope-v2-pin-enforce? bad-ovr))))))

(defn- str->bytes [s]
  (fressian/utf8->bytes (str s)))

(defspec ^{:doc "find-header-end-idx locates first CRLFCRLF across arbitrary byte prefixes/suffixes."}
  prop-find-header-end-idx-invariants 50
  (let [safe-byte (gen/such-that #(and (not= % 13) (not= % 10)) (gen/choose 0 127))]
    (prop/for-all [prefix (gen/vector safe-byte 0 32)
                   suffix (gen/vector (gen/choose 0 127) 0 16)
                   present? gen/boolean]
                  (let [raw (if present?
                              (vec (concat prefix [13 10 13 10] suffix))
                              prefix)
                        buf #?(:clj (byte-array raw)
                               :cljs (js/Uint8Array. (clj->js raw)))
                        idx (server-shared/find-header-end-idx buf)]
                    (if present?
                      (= (+ (count prefix) 4) idx)
                      (nil? idx))))))

(defspec ^{:doc "step-atom-pair! atomically applies [st' res] and returns res."}
  prop-step-atom-pair-and-cursor-invariants 40
  (prop/for-all [deltas (gen/vector (gen/choose -50 50) 1 20)]
                (let [a (atom {:total 0 :steps 0})
                      outs (mapv (fn [d]
                                   (server-shared/step-atom-pair!
                                    a
                                    (fn [st]
                                      (let [st' (-> st
                                                    (update :total + d)
                                                    (update :steps inc))]
                                        [st' (:total st')]))))
                                 deltas)]
                  (and (= (count deltas) (:steps @a))
                       (= (reduce + 0 deltas) (:total @a))
                       (= (last outs) (:total @a))))))

(deftest header-end-idx-bound-and-atom-cursor-test
  (testing "explicit len bound ignores CRLFCRLF past len"
    (let [buf (str->bytes "GET / HTTP/1.1\r\n\r\nbody")]
      (is (= 18 (server-shared/find-header-end-idx buf)))
      (is (= 18 (server-shared/find-header-end-idx buf 18)))
      (is (nil? (server-shared/find-header-end-idx buf 17)))))
  (testing "make-atom-cursor provides isolated IDeref/IAtom lens into a single root atom"
    (let [root (atom {:a {:x 1} :b []})
          ca (server-shared/make-atom-cursor root [:a])
          cb (server-shared/make-atom-cursor root [:b])]
      (is (= {:x 1} @ca))
      (swap! ca update :x inc)
      (swap! cb conj :ok)
      (is (= {:x 2} @ca))
      (is (= [:ok] @cb))
      (is (= {:a {:x 2} :b [:ok]} @root))
      (reset! ca {:x 99})
      (is (= {:x 99} @ca))
      (is (= [:ok] @cb)))))

(defspec ^{:doc "verify-relay-replication-auth matches fail-closed semantics across header/secret combinations."}
  prop-verify-relay-replication-auth-invariants 50
  (let [fake-hmac (fn [secret ep body]
                    (when (and secret (pos? (count secret)))
                      (str "hmac:" secret ":" ep ":" (count (or body "")))))
        eq-fn (fn [a b] (= a b))]
    (prop/for-all [replicated? gen/boolean
                   secret (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])
                   ep (gen/elements ["/relay/v1/send" "/relay/v1/ack"])
                   body gen/string-alphanumeric
                   tamper? gen/boolean]
                  (let [expected (fake-hmac secret ep body)
                        auth-hdr (cond
                                   (nil? expected) ""
                                   tamper? (str expected "x")
                                   :else expected)
                        out (server-shared/verify-relay-replication-auth
                             {:replicated-header (if replicated? "TRUE" "false")
                              :auth-header auth-hdr
                              :secret-bytes secret
                              :endpoint ep
                              :body-bytes body
                              :compute-hmac-fn fake-hmac
                              :timing-safe-eq-fn eq-fn})]
                    (cond
                      (not replicated?)
                      (= {:ok? true :replicated? false} out)

                      (and (some? expected) (not tamper?))
                      (= {:ok? true :replicated? true} out)

                      :else
                      (= {:ok? false :error :unauthorized-replication} out))))))

(deftest verify-relay-replication-auth-fallback-test
  (testing "fallback-verify-fn is honored only when no shared secret is configured"
    (is (= {:ok? true :replicated? true}
           (server-shared/verify-relay-replication-auth
            {:replicated-header "true"
             :auth-header ""
             :secret-bytes nil
             :endpoint "/relay/v1/send"
             :body-bytes nil
             :compute-hmac-fn (fn [_ _ _] nil)
             :timing-safe-eq-fn =
             :fallback-verify-fn (fn [] true)})))
    (is (= {:ok? false :error :unauthorized-replication}
           (server-shared/verify-relay-replication-auth
            {:replicated-header "true"
             :auth-header ""
             :secret-bytes nil
             :endpoint "/relay/v1/send"
             :body-bytes nil
             :compute-hmac-fn (fn [_ _ _] nil)
             :timing-safe-eq-fn =
             :fallback-verify-fn (fn [] false)})))))

(deftest parse-artifact-ingest-plan-test
  (testing "ignores non-artifact envelopes cleanly"
    (is (nil? (server-shared/parse-artifact-ingest-plan {:type :ping} "sender-1" 1000)))
    (is (nil? (server-shared/parse-artifact-ingest-plan "not-hex-or-map" "sender-1" 1000))))
  (testing "extracts put-blob and publish-pointer events in canonical order"
    (let [raw-bytes (str->bytes "hello-wave20a")
          env {:bitecho/type :artifact-replicate
               :sender "sender-a"
               :blob {:bytes raw-bytes :media-type "text/plain"}
               :pointer {:authority "aabbcc"
                         :subnet "bitecho.org/dev"
                         :path "/plans/test.txt"
                         :seq 7
                         :target "deadbeef"
                         :sig "0011"}}
          plan (server-shared/parse-artifact-ingest-plan env "fallback-sender" 42000)]
      (is (= 2 (count plan)))
      (is (= :put-blob (:type (first plan))))
      (is (= "aabbcc" (:sender (first plan))))
      (is (= 42000 (:now-ms (first plan))))
      (is (= :publish-pointer (:type (second plan))))
      (is (= "plans/test.txt" (get-in (second plan) [:pointer :pointer/path]))))))

(deftest service-gateway-init-and-wal-format-test
  (testing "default-OFF returns nil with zero side effects"
    (let [loaded? (atom false)]
      (is (nil? (server-shared/validate-and-init-native-datalog-gateway
                 {:cfg {}
                  :ident nil
                  :default-state-dir "data/infra"
                  :load-wal-lines-fn (fn [_] (reset! loaded? true) [])
                  :now-ms 1000})))
      (is (false? @loaded?))))
  (testing "enabled fails closed on blank state-dir or missing key"
    (is (thrown-with-msg?
         #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
         #"state-dir"
         (server-shared/validate-and-init-native-datalog-gateway
          {:cfg {:enable-datalog-service-gateway? true :state-dir "   "}
           :ident {:pubkey "aa" :privkey (str->bytes "k")}
           :default-state-dir "data/infra"
           :load-wal-lines-fn (fn [_] [])
           :now-ms 1000})))
    (is (thrown-with-msg?
         #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
         #"provider signing key"
         (server-shared/validate-and-init-native-datalog-gateway
          {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/gw-test"}
           :ident {}
           :default-state-dir "data/infra"
           :load-wal-lines-fn (fn [_] [])
           :now-ms 1000}))))
  (testing "enabled with valid key returns initialized gateway state"
    (let [kp (crypto/generate-keypair)
          ident {:pubkey (basalt/bytes->hex (:public kp))
                 :privkey (:private kp)}
          res (server-shared/validate-and-init-native-datalog-gateway
               {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/gw-test"}
                :ident ident
                :default-state-dir "data/infra"
                :load-wal-lines-fn (fn [_] [])
                :now-ms 123456})]
      (is (map? res))
      (is (= "/tmp/gw-test" (:state-dir res)))
      (is (map? (:gw-st res)))
      (is (true? (get-in res [:policy :enabled?])))))
  (testing "format-service-gateway-wal-payload filters wal-append-fsync and validates state-dir"
    (is (nil? (server-shared/format-service-gateway-wal-payload "/tmp/x" [{:fx/type :other}])))
    (is (thrown-with-msg?
         #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
         #"state-dir"
         (server-shared/format-service-gateway-wal-payload "" [{:fx/type :fx/persist :op :wal-append-fsync :record {:a 1}}])))
    (let [s (server-shared/format-service-gateway-wal-payload
             "/tmp/x"
             [{:fx/type :fx/persist :op :wal-append-fsync :record {:a 1}}
              {:fx/type :noop}
              {:fx/type :fx/persist :op :wal-append-fsync :record {:b 2}}])]
      (is (= "{:a 1}\n{:b 2}\n" s)))))

(def ^:private gen-token
  (gen/such-that #(pos? (count %)) gen/string-alphanumeric 50))

(def ^:private gen-hex-pk
  (gen/fmap #(str "302a300506032b6570032100" (apply str %))
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(defspec ^{:doc "build-pointers-snapshot-payload + encode-pointers-snapshot + load-pointers-snapshot round-trip cleanly."}
  prop-pointers-snapshot-payload-and-fressian-roundtrip
  40
  (prop/for-all [sid gen-token
                 ptr-path gen-token
                 cid gen-hex-pk
                 floor (gen/one-of [(gen/return nil) (gen/choose 0 100000)])
                 with-op? gen/boolean]
                (let [subnet-state (cond-> {:subnet-id sid
                                            :policy {:subnet/id sid}
                                            :data {:pointers {[sid ptr-path] {:pointer/target cid :pointer/seq 1}}}}
                                     (some? floor) (assoc :policy-seq-floor floor)
                                     with-op? (assoc :operational-params {:k 1}))
                      payload (server-shared/build-pointers-snapshot-payload subnet-state)
                      encoded (server-shared/encode-pointers-snapshot subnet-state)
                      decoded (server-shared/load-pointers-snapshot
                               "/tmp/state"
                               {:read-bytes! (fn [_] encoded)
                                :on-error! (fn [_] (throw (ex-info "unexpected error" {})))})]
                  (and (= sid (:subnet-id payload) (:subnet-id decoded))
                       (= (:pointers payload) (:pointers decoded))
                       (= (when (some? floor) (long floor)) (:policy-seq-floor decoded))
                       (= (when with-op? {:k 1}) (:operational-params decoded))))))

(defspec ^{:doc "collect-seen-validator-pks and collect-remaining-snapshot-peers filter seen validators case-insensitively."}
  prop-peer-http-snapshot-target-and-remaining-peers
  40
  (prop/for-all [pks (gen/vector-distinct gen-hex-pk {:min-elements 1 :max-elements 6})
                 seen-count (gen/choose 0 6)]
                (let [seen-pks-raw (take (min seen-count (count pks)) pks)
                      snaps (mapv (fn [pk] {:validator-pubkey (str/upper-case pk)}) seen-pks-raw)
                      seen-set (server-shared/collect-seen-validator-pks snaps)
                      all-nodes (into {} (map-indexed (fn [i pk] [(keyword (str "n" i)) {:ip4 (str "10.0.0." (inc i)) :http-port 8080 :pubkey pk}]) pks))
                      rem-nodes (server-shared/collect-remaining-snapshot-peers all-nodes seen-set)
                      rem-pks (set (map #(str/lower-case (:pubkey %)) rem-nodes))]
                  (and (= (set seen-pks-raw) seen-set)
                       (empty? (set/intersection rem-pks seen-set))
                       (= (count rem-nodes) (- (count pks) (count seen-set)))))))

(defspec ^{:doc "build-peer-datachannel-opts respects :use-turn-relay? precedence and build-agent-unwrap-opts defaults :envelope-v2-read? true."}
  prop-peer-datachannel-opts-and-agent-unwrap-opts
  40
  (prop/for-all [port (gen/choose 1024 65535)
                 setup (gen/elements [:active :passive])
                 use-turn (gen/elements [nil true false])
                 force-relay gen/boolean
                 env2-read (gen/elements [:absent true false])
                 net-uri (gen/one-of [(gen/return nil) gen-token])]
                (let [turn-cfg (cond-> {:force-relay? force-relay}
                                 (some? use-turn) (assoc :use-turn-relay? use-turn))
                      dc-opts (server-shared/build-peer-datachannel-opts port setup turn-cfg)
                      cfg (cond-> {}
                            (not= env2-read :absent) (assoc :envelope-v2-read? env2-read)
                            (some? net-uri) (assoc :network-uri net-uri))
                      unwrap-opts (server-shared/build-agent-unwrap-opts cfg)]
                  (and (= port (:port dc-opts))
                       (= setup (:setup dc-opts))
                       (cond
                         (some? use-turn) (= use-turn (:use-turn-relay? dc-opts))
                         force-relay (true? (:use-turn-relay? dc-opts))
                         :else (not (contains? dc-opts :use-turn-relay?)))
                       (= (if (= env2-read :absent) true (boolean env2-read))
                          (:envelope-v2-read? unwrap-opts))
                       (= net-uri (:net-uri unwrap-opts))))))

(defspec ^{:doc "next-agent-conn-generation strictly exceeds max existing generation and is always >= 1."}
  prop-dc-channel-id-and-next-agent-generation
  40
  (prop/for-all [gens (gen/vector (gen/choose 0 500) 0 8)
                 ch-id (gen/choose 0 100)
                 key-style (gen/elements [:channel-id :stream-id :nested :none])]
                (let [conns-map (into {} (map-indexed (fn [i g] [(str "p" i) {:generation g}]) gens))
                      next-g (server-shared/next-agent-conn-generation conns-map)
                      evt (case key-style
                            :channel-id {:channel-id ch-id}
                            :stream-id {:stream-id ch-id}
                            :nested {:channel {:id ch-id}}
                            :none {})]
                  (and (>= next-g 1)
                       (every? #(> next-g %) gens)
                       (= (if (= key-style :none) 0 ch-id)
                          (server-shared/extract-dc-channel-id evt))
                       (= (not= key-style :none)
                          (server-shared/has-dc-channel-id? evt))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest load-pointers-snapshot-and-tls-hot-reload-test
  (testing "load-pointers-snapshot returns nil on missing state-dir/bytes and emits on-error! on corrupt bytes"
    (let [errs (volatile! [])]
      (is (nil? (server-shared/load-pointers-snapshot nil {:read-bytes! (fn [_] nil)})))
      (is (nil? (server-shared/load-pointers-snapshot "/tmp/x" {:read-bytes! (fn [_] nil)})))
      (is (nil? (server-shared/load-pointers-snapshot
                 "/tmp/x"
                 {:read-bytes! (fn [_] (throw (ex-info "corrupt-snapshot" {})))
                  :on-error! #(vswap! errs conj %)})))
      (is (= 1 (count @errs)))))

  (testing "maybe-hot-reload-tls! reloads only tls/current-cert with target and :tls-secret, and catches errors"
    (let [applied (volatile! nil)
          errs (volatile! [])]
      (server-shared/maybe-hot-reload-tls!
       {:tls-secret "s"}
       {:pointer/path "other/path" :pointer/target "abc"}
       {:load-cert-key! (fn [_] {:cert-pem "C" :key-pem "K"})
        :apply-cert-key! #(vreset! applied [%1 %2])})
      (is (nil? @applied))

      (server-shared/maybe-hot-reload-tls!
       {:tls-secret "s"}
       {:pointer/path "tls/current-cert" :pointer/target "abc"}
       {:load-cert-key! (fn [_] {:cert-pem "CERT" :key-pem "KEY"})
        :apply-cert-key! #(vreset! applied [%1 %2])})
      (is (= ["CERT" "KEY"] @applied))

      (server-shared/maybe-hot-reload-tls!
       {:tls-secret "s"}
       {:pointer/path "tls/current-cert" :pointer/target "abc"}
       {:load-cert-key! (fn [_] (throw (ex-info "decrypt failed" {})))
        :apply-cert-key! (fn [_ _] nil)
        :on-error! #(vswap! errs conj %)})
      (is (= 1 (count @errs))))))

(deftest handle-stun-datagram-lifecycle-test
  (testing "STUN datagram handler responds to valid binding requests, counts invalid packets, rate-limits, and catches send errors"
    (let [lim (atom (dns-proto/init-limiter {:capacity 2.0 :refill-per-sec 0.0}))
          sent (volatile! [])
          invalid (volatile! [])
          limited (volatile! [])
          send-errs (volatile! [])
          valid-req (stun-proto/encode-binding-request #?(:clj (byte-array 12) :cljs (js/Uint8Array. 12)))
          bad-req #?(:clj (byte-array [1 2 3]) :cljs (js/Uint8Array. #js [1 2 3]))]
      (server-shared/handle-stun-datagram!
       lim valid-req "203.0.113.10" 5015 1000
       {:send-response! #(vswap! sent conj %)
        :on-rate-limited! #(vswap! limited conj %)
        :on-invalid! #(vswap! invalid conj %)
        :on-send-error! #(vswap! send-errs conj %)})
      (is (= 1 (count @sent)))
      (is (empty? @invalid))
      (is (empty? @limited))

      (server-shared/handle-stun-datagram!
       lim bad-req "203.0.113.10" 5015 1000
       {:send-response! #(vswap! sent conj %)
        :on-rate-limited! #(vswap! limited conj %)
        :on-invalid! #(vswap! invalid conj %)})
      (is (= 1 (count @invalid)))

      ;; 3rd packet exceeds capacity 2.0 -> rate-limited
      (server-shared/handle-stun-datagram!
       lim valid-req "203.0.113.10" 5015 1000
       {:send-response! #(vswap! sent conj %)
        :on-rate-limited! #(vswap! limited conj %)
        :on-invalid! #(vswap! invalid conj %)})
      (is (= 1 (count @limited)))

      ;; Fresh limiter with throwing send-response! -> on-send-error!
      (let [lim2 (atom (dns-proto/init-limiter {:capacity 5.0 :refill-per-sec 0.0}))]
        (server-shared/handle-stun-datagram!
         lim2 valid-req "203.0.113.11" 5015 1000
         {:send-response! (fn [_] (throw (ex-info "udp-send-boom" {})))
          :on-send-error! #(vswap! send-errs conj %)})
        (is (= 1 (count @send-errs)))))))

(deftest peer-chain-state-query-and-agent-open-callbacks-test
  (testing "open-peer-conns-for-query filters open nodes and send-peer-chain-state-queries! isolates send exceptions"
    (let [pconns (atom {:a {:phase :open :node :n1 :channel-id 2}
                        :b {:phase :closed :node :n2 :channel-id 0}
                        :c {:phase :open :node :n3 :channel-id 4}})
          open (server-shared/open-peer-conns-for-query pconns)
          payload (server-shared/encode-peer-chain-state-query "pk1" "n1")
          delivered (volatile! [])]
      (is (= 2 (count open)))
      (is (= {:type :peer-chain-state-query :target-pubkey "pk1" :nonce "n1"}
             (fressian/decode-wire payload)))
      (server-shared/send-peer-chain-state-queries!
       open payload
       (fn [n _bytes ch]
         (when (= n :n1) (throw (ex-info "send failed" {})))
         (vswap! delivered conj [n ch]))
       :channel-id)
      (is (= [[:n3 4]] @delivered))))

  (testing "resolve-peer-http-snapshot-target defaults ns1..ns3 to port 80 and make-agent-open-callbacks gates gossip replay"
    (is (= {:ip "35.212.172.159" :http-port 80 :accountz-port nil}
           (server-shared/resolve-peer-http-snapshot-target {:node-id :ns1 :ip4 "35.212.172.159"})))
    (let [events (volatile! [])
          replays (volatile! [])
          ck (atom "pk-auth")
          ng (atom 1)
          cbs (server-shared/make-agent-open-callbacks
               {:agent-conns (atom {"pk-auth" {:node :agent1}})
                :conn-key-fn #(deref ck)
                :node-gen-fn #(deref ng)
                :agent-node :agent1
                :apply-event! (fn [_acs k ev] (vswap! events conj [k (:type ev) (:channel-id ev)]) {:node :agent1})
                :replay-gossip! (fn [k] (vswap! replays conj k))})]
      ((:on-open cbs) {})
      (is (= 0 (count @replays)))
      ((:on-open cbs) {:channel-id 3})
      (is (= ["pk-auth"] @replays))
      ((:on-data-channel cbs) {:stream-id 5})
      (is (= ["pk-auth" "pk-auth"] @replays))
      (is (= [["pk-auth" :on-open 0]
              ["pk-auth" :on-open 3]
              ["pk-auth" :on-data-channel 5]]
             @events))))

  (testing "apply-register-home-set-ice!, forward-agent-dm-and-bridges!, and build-disk-blob-chunk-res"
    (let [pwds (atom {})
          ice-calls (volatile! [])
          node {:state-atom (atom {})}]
      (server-shared/apply-register-home-set-ice!
       node {:type :register-home-set :ice-ufrag "u1" :ice-pwd "p1" :sender "s1"} pwds
       {:max-pwds 8 :set-remote-ice! #(vswap! ice-calls conj [%2 %3])})
      (is (= [["u1" "p1"]] @ice-calls))
      #?(:clj (is (= "p1" (get @pwds "u1")))))
    (let [sent (volatile! [])
          bridge-seen (volatile! 0)
          ac2 (atom {"pk1" {:node :n1 :channel-id 2}
                     :colocated-bridge-http {:on-message (fn [_] (vswap! bridge-seen inc))}})
          payload (fressian/encode-wire {:type :direct-message :msg-id "dm-1" :text "hi"})]
      (server-shared/forward-agent-dm-and-bridges!
       ac2 "pk1" payload
       {:send-node! (fn [n _ ch] (vswap! sent conj [n ch]))
        :apply-event! (fn [_ _ _] nil)
        :channel-id-fn :channel-id})
      (is (= [[:n1 2]] @sent))
      (is (= 1 @bridge-seen)))
    (is (= {:type :artifact-blob-chunk-res :ok? true :cid "c1" :offset 0 :length 4
            :total-bytes 4 :eof? true :bytes "bs" :req-id "r1"}
           (server-shared/build-disk-blob-chunk-res "c1" "r1" {:ok? true :offset 0 :length 4 :total-bytes 4 :eof? true :bytes "bs"})))
    (is (= {:type :artifact-blob-chunk-res :ok? false :error :not-found :cid "c1" :req-id "r2"}
           (server-shared/build-disk-blob-chunk-res "c1" "r2" {:ok? false})))))

;; =============================================================================
;; 3. Static Northstar Ratchets (Zero Server Dup Defns Across All 3 Pairs!)
;; =============================================================================

(def ^:private gen-cid
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(defspec ^{:doc "compute-counter-rate-deltas always yields non-negative deltas, zero on nil prev-rates, and exact next-rates."}
  prop-compute-counter-rate-deltas
  50
  (prop/for-all [prev-failed (gen/one-of [(gen/return nil) (gen/choose 0 5000)])
                 prev-verr (gen/choose 0 5000)
                 cur-failed (gen/choose 0 5000)
                 cur-verr (gen/choose 0 5000)
                 cur-5xx (gen/choose 0 5000)]
                (let [prev (when (some? prev-failed) {:failed prev-failed :verr prev-verr})
                      cur {:failed cur-failed :verr cur-verr :http-5xx cur-5xx}
                      {:keys [deltas next-rates]} (server-shared/compute-counter-rate-deltas prev cur)]
                  (and (= {:failed (long cur-failed) :verr (long cur-verr) :http-5xx (long cur-5xx)}
                          next-rates)
                       (every? #(>= (val %) 0) deltas)
                       (if (nil? prev)
                         (every? zero? (vals deltas))
                         (and (= (max 0 (- cur-failed prev-failed)) (:failed deltas))
                              (= (max 0 (- cur-verr prev-verr)) (:verr deltas))
                              (= (long cur-5xx) (:http-5xx deltas))))))))

(defspec ^{:doc "next-monotonic-telemetry-seq strictly exceeds prev-seq and prev-on-chain and is >= floor(now-ms / 1000)."}
  prop-next-monotonic-telemetry-seq
  50
  (prop/for-all [prev-seq (gen/choose 0 1000000)
                 prev-on-chain (gen/one-of [(gen/return nil) (gen/choose 0 1000000)])
                 now-ms (gen/choose 0 2000000000000)]
                (let [s (server-shared/next-monotonic-telemetry-seq prev-seq now-ms prev-on-chain)]
                  (and (> s prev-seq)
                       (> s (long (or prev-on-chain 0)))
                       (>= s (quot now-ms 1000))))))

(defspec ^{:doc "build-node-telemetry-runtime-summary preserves bounds: max >= p99 >= 0 and rounded slope."}
  prop-build-node-telemetry-runtime-summary
  40
  (prop/for-all [rss (gen/choose 0 1000000000)
                 heap-used (gen/choose 0 500000000)
                 heap-total (gen/choose 0 1000000000)
                 slope (gen/double* {:min -1e6 :max 1e6 :NaN? false :infinite? false})
                 headroom (gen/choose 0 100)
                 samples (gen/vector (gen/choose 0 2000) 0 32)
                 enc-ms (gen/choose 0 5000)]
                (let [summary (server-shared/build-node-telemetry-runtime-summary
                               {:rss-bytes rss
                                :heap-used-bytes heap-used
                                :heap-total-bytes heap-total
                                :heap-slope-bytes-per-min slope
                                :v8-heap-headroom-pct headroom
                                :lag-samples samples
                                :rtm {:last-snapshot-encode-ms enc-ms
                                      :snapshot-encode-cpu-ms (quot enc-ms 2)
                                      :snapshot-encode-wall-ms enc-ms}})]
                  (and (= "nodejs" (:runtime summary))
                       (= rss (:rss-bytes summary))
                       (= (Math/round (double slope)) (:heap-slope-bytes-per-min summary))
                       (>= (:event-loop-lag-max-ms summary) (:event-loop-lag-p99-ms summary))
                       (>= (:event-loop-lag-p99-ms summary) 0.0)
                       (= enc-ms (:last-snapshot-encode-ms summary))))))

(defspec ^{:doc "build-artifact-list-payload partitions live pointers vs tombstones, filters subnet & prefix, and sorts deterministically."}
  prop-build-artifact-list-payload
  40
  (prop/for-all [sub-a gen-token
                 sub-b (gen/such-that #(not= % "other") gen-token 50)
                 p1 gen-token
                 p2 gen-token
                 cid1 gen-cid
                 cid2 gen-cid
                 seq1 (gen/choose 1 1000)]
                (let [inst {:subnet-id sub-a
                            :data {:pointers {[sub-a (str "pfx/" p1)] {:pointer/subnet sub-a
                                                                       :pointer/path (str "pfx/" p1)
                                                                       :pointer/target cid1
                                                                       :pointer/seq seq1
                                                                       :pointer/authority "auth1"
                                                                       :pointer/sig-alg :mldsa65}
                                              [sub-a (str "pfx/tomb-" p2)] {:pointer/subnet sub-a
                                                                            :pointer/path (str "pfx/tomb-" p2)
                                                                            :pointer/target nil
                                                                            :pointer/seq (inc seq1)}
                                              [(str sub-b "-other") (str "pfx/" p2)] {:pointer/subnet (str sub-b "-other")
                                                                                      :pointer/path (str "pfx/" p2)
                                                                                      :pointer/target cid2
                                                                                      :pointer/seq seq1}}}
                            :tombstones #{(str "pfx/legacy-" p1) "other/x"}}
                      filtered (server-shared/build-artifact-list-payload
                                inst {:subnet-filter sub-a :prefix "pfx/" :include-legacy-tombstones? false})
                      unfiltered (server-shared/build-artifact-list-payload
                                  inst {:prefix "pfx/" :include-legacy-tombstones? true})]
                  (and (true? (:ok filtered))
                       (= 1 (:count filtered))
                       (= (str "pfx/" p1) (get (first (:pointers filtered)) "path"))
                       (= "mldsa65" (get (first (:pointers filtered)) "sig_alg"))
                       (= [(str "pfx/tomb-" p2)] (:tombstones filtered))
                       (= 2 (:count unfiltered))
                       (some #(= (str "pfx/legacy-" p1) %) (:tombstones unfiltered))
                       (not (some #(= "other/x" %) (:tombstones unfiltered)))))))

(defspec ^{:doc "build-pointer-publish-response handles accepted, idempotent, and rejected pointer updates deterministically."}
  prop-build-pointer-publish-response
  40
  (prop/for-all [sid gen-token
                 p gen-token
                 cid gen-cid
                 other-cid (gen/such-that #(not= % "0") gen-cid 50)
                 s (gen/choose 1 1000)
                 applied? gen/boolean
                 same-target? gen/boolean
                 existing-higher? gen/boolean]
                (let [ptr {:pointer/subnet sid :pointer/path p :pointer/target cid :pointer/seq s :pointer/authority "a1"}
                      ex-seq (if existing-higher? (+ s 2) (max 0 (dec s)))
                      ex-target (if same-target? cid (str "diff-" other-cid))
                      inst {:subnet-id sid
                            :data {:pointers {[sid p] {:pointer/subnet sid :pointer/path p
                                                       :pointer/target ex-target :pointer/seq ex-seq :pointer/authority "a1"}}}}
                      resp (server-shared/build-pointer-publish-response
                            {:ptr ptr
                             :sub-res {:applied? applied? :error :stale-seq}
                             :inst inst
                             :fallback-error :pointer-rejected})]
                  (cond
                    applied?
                    (and (= 200 (:status resp))
                         (true? (get (:body resp) "ok"))
                         (nil? (get (:body resp) "idempotent"))
                         (= s (get (:body resp) "seq")))

                    (and same-target? existing-higher?)
                    (and (= 200 (:status resp))
                         (true? (get (:body resp) "ok"))
                         (true? (get (:body resp) "idempotent"))
                         (= ex-seq (get (:body resp) "seq")))

                    :else
                    (and (= 403 (:status resp))
                         (false? (get (:body resp) "ok"))
                         (= "stale-seq" (get (:body resp) "error")))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest telemetry-stall-step-and-publication-builder-test
  (testing "record-telemetry-stall-step detects stall onset & recovery transitions"
    (let [ledger0 (obs/record-startup-event nil {:node-id "node1" :now-ms 1000})
          [l1 t1?] (server-shared/record-telemetry-stall-step
                    ledger0 {:node-id "node1" :now-ms 2000 :head-epoch 10 :finalized-epoch 10 :max-frozen-ms 5000})
          [l2 t2?] (server-shared/record-telemetry-stall-step
                    l1 {:node-id "node1" :now-ms 10000 :head-epoch 10 :finalized-epoch 10 :max-frozen-ms 5000})
          [l3 t3?] (server-shared/record-telemetry-stall-step
                    l2 {:node-id "node1" :now-ms 15000 :head-epoch 11 :finalized-epoch 11 :max-frozen-ms 5000})]
      (is (false? t1?))
      (is (true? t2?) "crossing max-frozen-ms flips active stall on")
      (is (some? (:active-stall-started-ms l2)))
      (is (true? t3?) "advancing finalized-epoch flips active stall off")
      (is (nil? (:active-stall-started-ms l3)))))

  (testing "prepare-node-telemetry-publication builds canonical signed digest EDN payload"
    (let [ledger (obs/record-startup-event nil {:node-id "ns1" :now-ms 1000})
          pub (server-shared/prepare-node-telemetry-publication
               {:node-id "ns1"
                :version "0.23.28-test"
                :bundle-sha256 "abc123"
                :started-ms 1000
                :now-ms 61000
                :ledger ledger
                :head-epoch 42
                :finalized-epoch 42
                :runtime-summary (server-shared/build-node-telemetry-runtime-summary
                                  {:rss-bytes 1000 :heap-used-bytes 500 :heap-total-bytes 800
                                   :heap-slope-bytes-per-min 12.6 :v8-heap-headroom-pct 50
                                   :lag-samples [1.0 2.0 3.0] :rtm {}})
                :service-counters {:peers-connected 3}
                :defense-counters {:conn-dropped 0 :conn-stale 0}})]
      (is (= "telemetry/ns1/digest.edn" (:path pub)))
      (is (fressian/bytes? (:edn-bytes pub)))
      (is (= 60000 (get-in pub [:digest :uptime-ms]))))))

(deftest artifact-http-shared-helpers-test
  (testing "evaluate-artifact-blob-pre-enforcement defers only when replicated with non-blank auth header"
    (let [deferred (server-shared/evaluate-artifact-blob-pre-enforcement
                    {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                     :replicated? true :peer-auth-hdr "deadbeef"})
          rejected (server-shared/evaluate-artifact-blob-pre-enforcement
                    {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                     :replicated? false :peer-auth-hdr nil})]
      (is (true? (:defer-peer-pressure? deferred)))
      (is (true? (get-in deferred [:gate :admitted?])))
      (is (false? (:defer-peer-pressure? rejected)))
      (is (false? (get-in rejected [:gate :admitted?])))))

  (testing "classify-blob-put-error-status maps all rejection reasons consistently"
    (is (= 413 (server-shared/classify-blob-put-error-status :payload-too-large)))
    (is (= 429 (server-shared/classify-blob-put-error-status :self-path-owner-blob-rate-limited)))
    (is (= 507 (server-shared/classify-blob-put-error-status :chunk-store-quota-exceeded)))
    (is (= 403 (server-shared/classify-blob-put-error-status :not-in-allowlist)))
    (is (= 403 (server-shared/classify-blob-put-error-status :invalid-blob-cid)))
    (is (= 503 (server-shared/classify-blob-put-error-status :unknown-transient)))
    (is (= 403 (server-shared/classify-blob-put-error-status :unknown-gate {:default-status 403}))))

  (testing "build-artifact-gate-rejection formats enforcement and pressure responses identically"
    (let [enf (server-shared/build-artifact-gate-rejection
               :enforcement {:status 403 :error :http-storage-write-disabled :mode :enforce :diagnose {:reason :r1}})
          prs (server-shared/build-artifact-gate-rejection
               :pressure {:status 503 :error "node-under-pressure" :retry-after-sec 5 :retry-after-ms 5000 :diagnose {:reason :r2}})]
      (is (= 403 (:status enf)))
      (is (= {"ok" false "error" "http-storage-write-disabled" "mode" "enforce"} (:body enf)))
      (is (= 503 (:status prs)))
      (is (= {"Retry-After" "5"} (:headers prs)))
      (is (= {"ok" false "error" "node-under-pressure" "retry_after_ms" 5000} (:body prs)))))

  (testing "build-pointer-get-response handles found (with target header) and 404"
    (let [miss (server-shared/build-pointer-get-response {:ptr nil :subnet "s1" :path "p1"})
          hit (server-shared/build-pointer-get-response
               {:ptr {:pointer/subnet "s1" :pointer/path "p1" :pointer/target "cid99" :pointer/seq 7 :pointer/authority "auth1"}
                :subnet "s1" :path "p1"})]
      (is (= 404 (:status miss)))
      (is (= {"ok" false "error" "pointer-not-found" "subnet" "s1" "path" "p1"} (:body-json miss)))
      (is (= 200 (:status hit)))
      (is (= "cid99" (get (:headers hit) "X-Bitecho-Blob-Cid")))
      (is (string? (:body-edn hit))))))

;; =============================================================================
;; 3. Static Structural Ratchets (Northstar Atom Ceiling, Unification & 0/0/0)
;; =============================================================================

(defspec ^{:doc "parse-relay-poll-inputs respects body > query > header precedence, clamps wait-ms in [0, 25000], and detects invalid waits & query PoP."}
  prop-parse-relay-poll-inputs
  50
  (prop/for-all [pk gen-token
                 since-seq (gen/choose 0 10000)
                 since-bseq (gen/choose 0 10000)
                 wait-raw (gen/choose -500 50000)
                 subs (gen/vector gen-token 0 4)
                 with-query-sig? gen/boolean]
                (let [qparams (cond-> {"since_seq" (str since-seq)}
                                with-query-sig? (assoc "sig" "deadbeef"))
                      hdrs {"x-bitecho-pubkey" pk
                            "x-bitecho-since-broadcast-seq" (str since-bseq)
                            "x-bitecho-wait-ms" (str wait-raw)
                            "x-bitecho-subnets" (str/join "," subs)}
                      parsed (server-shared/parse-relay-poll-inputs
                              {:body-json nil
                               :query-params qparams
                               :header-fn #(get hdrs %)})]
                  (and (= pk (:pubkey parsed))
                       (= since-seq (:since-seq parsed))
                       (= since-bseq (:since-broadcast-seq parsed))
                       (<= 0 (:wait-ms-clamped parsed) 25000)
                       (= (or (neg? wait-raw) (> wait-raw 25000)) (:invalid-wait? parsed))
                       (= with-query-sig? (:missing-query-pop? parsed))
                       (= (when (seq subs) subs) (:subnets parsed))))))

(defspec ^{:doc "parse-relay-ack-inputs and parse-relay-chain-state-inputs normalize snake/kebab keys & local-only flags deterministically."}
  prop-parse-relay-ack-and-chain-state-inputs
  50
  (prop/for-all [pk gen-token
                 ack-seq (gen/choose 0 100000)
                 ack-bseq (gen/choose 0 100000)
                 ep (gen/choose 0 500000)
                 local-flag (gen/elements ["true" "1" "TRUE" "false" "0" "" nil])]
                (let [ack (server-shared/parse-relay-ack-inputs
                           {:body-json {"up_to_seq" ack-seq "ack-broadcast-seq" ack-bseq "nonce" "n1" "sig" "s1"}
                            :query-params {"pubkey" pk}
                            :header-fn (constantly nil)})
                      cs (server-shared/parse-relay-chain-state-inputs
                          {:body-json {"pubkey" pk "epoch" ep "local_only" local-flag}
                           :query-params {}
                           :header-fn (constantly nil)})]
                  (and (= pk (:pubkey ack) (:pubkey cs))
                       (= ack-seq (:ack-seq ack))
                       (= ack-bseq (:ack-broadcast-seq ack))
                       (= ep (:epoch cs))
                       (= (contains? #{"true" "1"} (str/lower-case (str (or local-flag ""))))
                          (:local-only? cs))))))

(defspec ^{:doc "parse-directory-route handles both single-segment and multi-segment /directory/v1/* paths with lowercase trimmed net-uri."}
  prop-parse-directory-route
  50
  (prop/for-all [default-net gen-token
                 seg1 gen-token
                 extra-segs (gen/vector gen-token 0 3)]
                (let [clean-path (str "/directory/v1/" (str/join "/" (cons seg1 extra-segs)))
                      res (server-shared/parse-directory-route clean-path default-net)]
                  (if (seq extra-segs)
                    (and (= (str/lower-case seg1) (:net-uri res))
                         (= (str/join "/" extra-segs) (:dir-path res)))
                    (and (= (str/lower-case default-net) (:net-uri res))
                         (= seg1 (:dir-path res)))))))

(defspec ^{:doc "build-faucet-claim-req ALWAYS forces :authenticator-verified? false regardless of client JSON fields."}
  prop-faucet-claim-req-always-fails-closed
  50
  (prop/for-all [nonce gen-token
                 pk gen-token
                 cred gen-token
                 spoofed gen/boolean
                 bound? gen/boolean
                 ep (gen/one-of [(gen/return nil) (gen/choose 0 500000)])]
                (let [body {"nonce" nonce
                            "claimant_pubkey" pk
                            "credential_id_hash" cred
                            "authenticator_verified" spoofed
                            "authenticator-verified?" spoofed
                            "attestation" {"hw_pubkey" "hw1" "cred_hash_bound?" bound?}}
                      req (server-shared/build-faucet-claim-req body {:default-net-uri "devnet.bitecho.org" :epoch ep})]
                  (and (false? (:authenticator-verified? req))
                       (= nonce (:nonce req))
                       (= pk (:claimant-pubkey req))
                       (= cred (:credential-id-hash req))
                       (= bound? (get-in req [:attestation :cred-hash-bound?]))
                       (= ep (:epoch req))))))

(defspec ^{:doc "build-relay-poll-wakeup-response filters inbox by effective since-seq & TTL and returns canonical map."}
  prop-build-relay-poll-wakeup-response
  40
  (prop/for-all [pk gen-token
                 since-seq (gen/choose 0 5)
                 msg-count (gen/choose 0 6)]
                (let [now-ms 1000000
                      inbox (mapv (fn [i] {:relay-seq (inc i) :received-at (- now-ms 1000)}) (range msg-count))
                      relay-st {:relay-id "relay-test"
                                :ttl-ms 60000
                                :inbox-seqs {pk msg-count}
                                :inboxes {pk inbox}
                                :broadcasts []
                                :next-broadcast-seq 0}
                      resp (server-shared/build-relay-poll-wakeup-response
                            relay-st {:norm-pk pk :since-seq since-seq :since-bseq 0 :sub-filter-set nil :now-ms now-ms})
                      eff-since (if (> since-seq msg-count) 0 since-seq)
                      expected-count (max 0 (- msg-count eff-since))]
                  (and (true? (get resp "ok"))
                       (= pk (get resp "pubkey"))
                       (= "relay-test" (get resp "relay_id"))
                       (= expected-count (count (get resp "messages")))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest relay-error-classification-and-rpc-inline-response-test
  (testing "classify-relay-send-error-status maps every relay send error deterministically"
    (is (= 413 (server-shared/classify-relay-send-error-status :payload-too-large)))
    (is (= 413 (server-shared/classify-relay-send-error-status :lobby-payload-too-large)))
    (is (= 402 (server-shared/classify-relay-send-error-status :insufficient-balance-at-relay)))
    (is (= 429 (server-shared/classify-relay-send-error-status :unsolicited-p2p-rate-limited)))
    (is (= 403 (server-shared/classify-relay-send-error-status :invalid-signature)))
    (is (= 403 (server-shared/classify-relay-send-error-status :subnet-speak-denied)))
    (is (= 403 (server-shared/classify-relay-send-error-status :cleartext-rejected-on-encrypted-subnet)))
    (is (= 403 (server-shared/classify-relay-send-error-status :encrypted-broadcast-epoch-revoked)))
    (is (= 400 (server-shared/classify-relay-send-error-status :malformed-envelope))))

  (testing "build-relay-rpc-dispatch-opts defaults :envelope-v2-read? true and includes :net-uri"
    (is (= {:async? true :envelope-v2-read? true}
           (server-shared/build-relay-rpc-dispatch-opts {} true)))
    (is (= {:async? false :envelope-v2-read? false :net-uri "devnet.bitecho.org"}
           (server-shared/build-relay-rpc-dispatch-opts {:envelope-v2-read? false :network-uri "devnet.bitecho.org"} false))))

  (testing "build-relay-rpc-inline-response handles ok and error rpc-out maps"
    (let [ok-r (server-shared/build-relay-rpc-inline-response
                {:status 200 :rpc-res {:ok? true :req-id "r1"} :rpc-res-hex "aabb"})
          err-r (server-shared/build-relay-rpc-inline-response
                 {:status 402 :rpc-res {:ok? false :req-id "r2" :error :payment-required} :rpc-res-hex "ccdd"})]
      (is (= 200 (:status ok-r)))
      (is (= {"ok" true "req_id" "r1" "rpc_res_hex" "aabb"} (:body ok-r)))
      (is (= 402 (:status err-r)))
      (is (= {"ok" false "req_id" "r2" "rpc_res_hex" "ccdd" "error" "payment-required"} (:body err-r))))))

(deftest directory-signed-blob-and-pointer-builder-test
  (testing "build-directory-signed-blob-and-pointer countersigns valid PoP and produces signed blob + pointer"
    (let [agent-kp (crypto/generate-keypair "wave27a-dir-agent")
          agent-pk (basalt/bytes->hex (:public agent-kp))
          pop-map (hub-identity/create-directory-pop
                   (:private agent-kp) {:domain "bitecho.org" :nickname "alice" :pubkey agent-pk :epoch 10})
          res (server-shared/build-directory-signed-blob-and-pointer
               {:rt {}
                :inst {:policy {:subnet/id "bitecho.org"} :data {:pointers {}}}
                :net-uri "bitecho.org"
                :ptr-path "dir/bitecho.org/alice"
                :pop-map pop-map
                :current-epoch 10
                :now-ms 123456789
                :fressian? true})]
      (is (true? (:ok? res)))
      (is (string? (:auth-pub res)))
      (is (some? (get-in res [:blob :blob/cid])))
      (is (= 1 (get-in res [:pointer :pointer/seq])))
      (is (= "dir/bitecho.org/alice" (get-in res [:pointer :pointer/path]))))))

(deftest faucet-claim-and-spend-dac-response-helpers-test
  (testing "build-faucet-claim-response and build-faucet-spend-dac-response map status & optional fields"
    (let [c-err (server-shared/build-faucet-claim-response {:ok? false :error :bad-nonce :reason "expired"})
          c-ok (server-shared/build-faucet-claim-response
                {:ok? true :mode :direct :nullifier-path "n/1" :nullifier-cid "c1"
                 :hardware-nullifier "h1" :signed-transfer {:amount 100}})
          sd-dis (server-shared/build-faucet-spend-dac-response {:ok? false :error :faucet-spend-dac-disabled :reason "off"})
          sd-ok (server-shared/build-faucet-spend-dac-response
                 {:ok? true :dac-id "d1" :vault-id "v1" :issuer "i1" :holder "h1"
                  :cap 100 :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 10
                  :auth-mode :invite :vault-spend-dac-issue-payload {} :signed-spend-dac {}}
                 {:fwd-targets ["node1"]})]
      (is (= 400 (:status c-err)))
      (is (= "bad-nonce" (get (:body c-err) "error")))
      (is (= 200 (:status c-ok)))
      (is (= {:amount 100} (get (:body c-ok) "signed_transfer")))
      (is (= 403 (:status sd-dis)))
      (is (= 200 (:status sd-ok)))
      (is (= ["node1"] (get (:body sd-ok) "validator_forward_targets"))))))

;; =============================================================================
;; 3. Static Structural Ratchets (Northstar Atom Ceiling, Unification & 0/0/0)
;; =============================================================================

;; =============================================================================
;; Graduated Wave 28A, 29A, 32A, 33 Server Shared & Pointer Fencing Suites
;; =============================================================================

(def ^:private gen-hex-char
  (gen/elements (vec "0123456789abcdefABCDEF")))

(def ^:private gen-cid64
  (gen/fmap #(apply str %) (gen/vector gen-hex-char 64)))

(def ^:private gen-safe-segment
  (gen/fmap #(str "f" (apply str %))
            (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789-_")) 1 12)))

(def ^:private gen-safe-filename
  (gen/fmap (fn [[base ext]] (str base ext))
            (gen/tuple gen-safe-segment (gen/elements [".cjs" ".js" ".edn" ".txt" ".jar"]))))

;; ---------------------------------------------------------------------------
;; 1. /dist/* request parser & 5-branch priority decision planner
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Generated `/dist/*` requests normalize path, `.sha256`, and pinned CIDs."}
  prop-parse-dist-request-normalizes-paths-and-pinned-cids 60
  (prop/for-all [fname gen-safe-filename
                 sha? gen/boolean
                 cid gen-cid64
                 pin-via (gen/elements [:none :query :inline-query :if-match])]
                (let [rel (if sha? (str fname ".sha256") fname)
                      raw-path (case pin-via
                                 :inline-query (str "/dist/" rel "?cid=" cid)
                                 (str "/dist/" rel))
                      qstr (when (= pin-via :query) (str "cid=" cid))
                      im (when (= pin-via :if-match) (str "\"" cid "\""))
                      parsed (server-shared/parse-dist-request {:raw-path raw-path
                                                                :query-str qstr
                                                                :if-match im})]
                  (and (map? parsed)
                       (= rel (:rel-path parsed))
                       (= sha? (:sha-req? parsed))
                       (= fname (:target-name parsed))
                       (= (str "dist/" rel) (:dist-path parsed))
                       (= (str "dist/" fname) (:base-dist-path parsed))
                       (= fname (:base-file-name parsed))
                       (if (= pin-via :none)
                         (nil? (:pinned-cid parsed))
                         (= (str/lower-case cid) (:pinned-cid parsed)))))))

(deftest parse-dist-request-rejects-traversal-and-blank-test
  (is (nil? (server-shared/parse-dist-request {:raw-path "/dist/"})))
  (is (nil? (server-shared/parse-dist-request {:raw-path "/dist"})))
  (is (nil? (server-shared/parse-dist-request {:raw-path "/dist/../secret.edn"})))
  (is (nil? (:pinned-cid (server-shared/parse-dist-request {:raw-path "/dist/app.js"
                                                            :query-str "cid=not-a-cid"
                                                            :if-match "\"short\""})))))

(defspec ^{:doc "Denied or tombstoned `/dist/*` pointers always yield hard `:not-found`."}
  prop-decide-dist-response-hard-404-on-denied-never-falls-back 60
  (prop/for-all [fname gen-safe-filename
                 sha? gen/boolean
                 which-denied (gen/elements [:direct :base :pinned])]
                (let [parsed (server-shared/parse-dist-request {:raw-path (str "/dist/" fname (when sha? ".sha256"))})
                      dec (server-shared/decide-dist-response
                           {:parsed parsed
                            :direct-res (if (= which-denied :direct) {:denied? true} {:ok? false})
                            :base-res (if (= which-denied :base) {:denied? true} {:ok? false})
                            :pinned-res (if (= which-denied :pinned) {:denied? true} {:ok? false})})]
                  (= :not-found (:action dec)))))

(deftest decide-dist-response-five-branch-precedence-test
  (let [cid (apply str (repeat 64 "a"))
        cid2 (apply str (repeat 64 "b"))
        sha-parsed (server-shared/parse-dist-request {:raw-path "/dist/sub/bitecho-light-node.cjs.sha256"})
        bin-parsed (server-shared/parse-dist-request {:raw-path "/dist/bitecho-light-node.cjs"
                                                      :query-str (str "cid=" cid2)})]
    (testing "explicit .sha256 pointer takes precedence over synthesized base pointer"
      (let [d (server-shared/decide-dist-response
               {:parsed sha-parsed
                :direct-res {:ok? true :blob {:blob/cid cid}}
                :base-res {:ok? true :blob {:blob/cid cid2}}})]
        (is (= :serve-blob (:action d)))
        (is (= cid (get-in d [:resolved :blob :blob/cid])))))
    (testing "synthesized .sha256 carries exact body and pointer headers"
      (let [d (server-shared/decide-dist-response
               {:parsed sha-parsed
                :direct-res {:ok? false}
                :base-res {:ok? true
                           :blob {:blob/cid cid}
                           :pointer {:pointer/authority "pk-auth"
                                     :pointer/seq 42
                                     :pointer/sig "sig-hex"}}})]
        (is (= :serve-sha256 (:action d)))
        (is (= (str cid "  bitecho-light-node.cjs\n") (:body d)))
        (is (= "pk-auth" (get-in d [:headers "X-Bitecho-Pointer-Pubkey"])))
        (is (= "42" (get-in d [:headers "X-Bitecho-Pointer-Seq"])))
        (is (= "sig-hex" (get-in d [:headers "X-Bitecho-Pointer-Signature"])))
        (is (= (str "\"" cid "\"") (get-in d [:headers "ETag"])))))
    (testing "pinned CID preserves matching active pointer or synthesizes path pointer"
      (let [d-match (server-shared/decide-dist-response
                     {:parsed bin-parsed
                      :direct-res {:ok? true :pointer {:pointer/path "dist/bitecho-light-node.cjs"
                                                       :pointer/target cid2 :pointer/seq 7}}
                      :pinned-res {:ok? true :blob {:blob/cid cid2}}})
            d-old (server-shared/decide-dist-response
                   {:parsed bin-parsed
                    :direct-res {:ok? true :pointer {:pointer/path "dist/bitecho-light-node.cjs"
                                                     :pointer/target cid :pointer/seq 8}}
                    :pinned-res {:ok? true :blob {:blob/cid cid2}}})]
        (is (= :serve-blob (:action d-match)))
        (is (= 7 (get-in d-match [:resolved :pointer :pointer/seq])))
        (is (= :serve-blob (:action d-old)))
        (is (= {:pointer/path "dist/bitecho-light-node.cjs"} (get-in d-old [:resolved :pointer])))))
    (testing "live active pointer and disk fallback"
      (is (= :serve-blob (:action (server-shared/decide-dist-response
                                   {:parsed bin-parsed
                                    :direct-res {:ok? true :blob {:blob/cid cid}}
                                    :pinned-res nil}))))
      (is (= :disk-fallback (:action (server-shared/decide-dist-response
                                      {:parsed bin-parsed
                                       :direct-res {:ok? false}
                                       :pinned-res {:ok? false}})))))))

;; ---------------------------------------------------------------------------
;; 2. RPC context shared helpers
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Directory lookup candidate resolution preserves domain/nickname ordering."}
  prop-resolve-directory-lookup-candidates-shape 50
  (prop/for-all [dom gen-safe-segment
                 nick gen-safe-segment
                 qualified? gen/boolean]
                (let [raw (if qualified? (str dom "/" nick) nick)
                      res (server-shared/resolve-directory-lookup-candidates
                           {:name raw :default-domain "bitecho.org"})]
                  (and (= (if qualified? dom "bitecho.org") (:net-uri res))
                       (= nick (:path res))
                       (= [(str "dir/" (:net-uri res) "/" nick)
                           (str "dir/" nick)
                           (str "directory/" nick ".json")]
                          (:candidates res))))))

(deftest rpc-pointer-and-capability-helpers-test
  (let [inst {:data {:pointers {["s1" "a/1"] {:pointer/seq 1 :pointer/target "c1"}
                                ["s1" "b/2"] {:pointer/seq 2 :pointer/target "c2"}
                                ["s1" "capabilities/cap-x"] {:pointer/seq 3 :pointer/target "cx"}
                                ["s2" "a/3"] {:pointer/seq 4 :pointer/target "c3"}}}}]
    (is (= {:ok? true :data {:subnet_id "s1" :path "a/1" :pointer {:pointer/seq 1 :pointer/target "c1"}}}
           (server-shared/rpc-pointer-get {:subnet_id "s1" :path "a/1"} inst "global")))
    (is (= {:ok? false :error :not-found}
           (server-shared/rpc-pointer-get {:path "missing"} inst "s1")))
    (is (= {:ok? true
            :data {:subnet_id "s1"
                   :pointers [{:path "a/1" :pointer_seq 1 :pointer_target "c1"}]}}
           (server-shared/rpc-pointer-list {:prefix "a/"} inst "s1")))
    (is (= {:ok? true
            :data {:capability_id "cap-x" :subnet_id "s1" :pointer {:pointer/seq 3 :pointer/target "cx"}}}
           (server-shared/rpc-capability-invoke {:capability_id "cap-x"} inst "s1")))
    (is (= {:ok? false :error :missing-capability-id}
           (server-shared/rpc-capability-invoke {:capability_id "  "} inst "s1")))
    (is (= {:ok? false :error :capability-not-found}
           (server-shared/rpc-capability-invoke {:capability_id "nope"} inst "s1")))))

(deftest build-rpc-relay-event-test
  (let [env {:type :sealed-message :payload "x"}
        send-ev (server-shared/build-rpc-relay-event :relay-send {:envelope env} {:current-epoch 100 :now-ms 5000})
        poll-ev (server-shared/build-rpc-relay-event :relay-poll {:pubkey "pk" :subnet_id "s1" :since_seq 7} {:now-ms 5000})
        ack-ev (server-shared/build-rpc-relay-event :relay-ack {:pubkey "pk" :up_to_seq 9 :poll_epoch 100} {:current-epoch 100 :now-ms 5000})]
    (is (= {:ok? true :event {:type :relay-submit :envelope env :current-epoch 100 :now-ms 5000}} send-ev))
    (is (= {:ok? false :error :relay-unavailable}
           (server-shared/build-rpc-relay-event :relay-send {:envelope nil} {:now-ms 5000})))
    (is (= :relay-poll (get-in poll-ev [:event :type])))
    (is (= 7 (get-in poll-ev [:event :since-seq])))
    (is (= "s1" (get-in poll-ev [:event :subnet-id])))
    (is (:ok? ack-ev))
    (is (= 9 (:ack-seq ack-ev)))
    (is (= {:type :relay-ack :pubkey "pk" :ack-seq 9 :up-to-seq 9
            :current-epoch 100 :poll-epoch 100 :now-ms 5000}
           (select-keys (:event ack-ev)
                        [:type :pubkey :ack-seq :up-to-seq :current-epoch :poll-epoch :now-ms])))
    (is (= {:ok? false :error :unsupported-relay-op}
           (server-shared/build-rpc-relay-event :bogus {} {:now-ms 5000})))))

(deftest prepare-rpc-directory-register-parity-test
  (let [kp (crypto/generate-keypair "wave28a-dir-agent")
        pk (basalt/bytes->hex (:public kp))
        pop (hub-identity/create-directory-pop
             (:private kp)
             {:pubkey pk
              :nickname "alice-w28"
              :domain "bitecho.org"
              :epoch 500})
        inst {:policy {:subnet/id "bitecho.org/dir"} :data {:pointers {}}}
        res (server-shared/prepare-rpc-directory-register
             {:rt {}
              :inst inst
              :pop pop
              :domain "bitecho.org"
              :current-epoch 500
              :now-ms 123456
              :resolve-existing-fn (constantly nil)})]
    (is (:ok? res))
    (is (= "bitecho.org/alice-w28" (:uri res)))
    (is (= "dir/bitecho.org/alice-w28" (:ptr-path res)))
    (is (= "alice-w28" (:nickname res)))
    (is (map? (:blob res)))
    (is (map? (:pointer res)))
    (is (false? (:ok? (server-shared/prepare-rpc-directory-register
                       {:rt {} :inst inst :pop {:nickname "../bad"} :current-epoch 500 :now-ms 123456}))))))

(deftest verify-http-read-auth-with-nonce-fail-closed-test
  (let [nonce-atom (atom {})
        res (server-shared/verify-http-read-auth-with-nonce!
             {:header-fn (constantly nil)
              :method "GET"
              :clean-path "/artifact/v1/blob/abc"
              :subnet-id "bitecho.org/dev"
              :now-ms 100000
              :server-epoch 500
              :nonce-atom nonce-atom})]
    (is (false? (:ok? res)))))

;; ---------------------------------------------------------------------------
;; 3. Shared web/API route planners (/app redirects, /incidents/*, /sandbox-frame, sunset)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "App redirect planner preserves `?query` across `/app` (301) and alias paths (302)."}
  prop-build-app-redirect-response-preserves-query 40
  (prop/for-all [path (gen/elements ["/app" "/onboard" "/onboard/" "/onboarding" "/onboarding/" "/chat" "/chat/"])
                 q (gen/one-of [(gen/return nil) (gen/return "") (gen/return "tab=chat&v=1")])]
                (let [r (server-shared/build-app-redirect-response path q)
                      exp-loc (if (and (string? q) (not (str/blank? q))) (str "/app/?" q) "/app/")]
                  (and (map? r)
                       (= (if (= path "/app") 301 302) (:status r))
                       (= exp-loc (get-in r [:headers "Location"]))
                       (str/includes? (:body r) exp-loc)))))

(deftest resolve-incident-and-sandbox-and-sunset-helpers-test
  (let [sub {:subnet-id "bitecho.org/infra"
             :data {:pointers {["bitecho.org/infra" "incidents/INC-1.md"] {:pointer/target "cid-md"}
                               ["bitecho.org/infra" "incidents/index.edn"] {:pointer/target "cid-edn"}}}}]
    (is (= {:ok? true :cid "cid-md" :content-type "text/markdown; charset=utf-8"}
           (server-shared/resolve-incident-request "/incidents/INC-1.md" sub)))
    (is (= {:ok? true :cid "cid-edn" :content-type "application/edn; charset=utf-8"}
           (server-shared/resolve-incident-request "/infra/incidents/index.edn" sub)))
    (is (= {:ok? false :status 400 :body "Invalid incident path"}
           (server-shared/resolve-incident-request "/incidents/../etc/passwd" sub)))
    (is (= {:ok? false :status 404 :body "Not Found"}
           (server-shared/resolve-incident-request "/incidents/missing.json" sub))))
  (is (= 200 (:status (server-shared/build-sandbox-frame-response "GET"))))
  (is (= 200 (:status (server-shared/build-sandbox-frame-response :HEAD))))
  (is (nil? (:body (server-shared/build-sandbox-frame-response :HEAD))))
  (is (= 405 (:status (server-shared/build-sandbox-frame-response "POST"))))
  (is (= "Forbidden\n" (server-shared/http-status-text 403)))
  (is (= "Service Unavailable\n" (server-shared/http-status-text 503)))
  (is (= "Not Found\n" (server-shared/http-status-text 404)))
  (let [chk (server-shared/check-legacy-http-sunset
             "/relay/v1/poll"
             {:rt {:config {:legacy-http-sunset-enforced? false}} :current-epoch 100})]
    (is (:allowed? chk))))

;; ---------------------------------------------------------------------------
;; 4. Static Northstar & single-source ratchets
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Raw bytes payload normalizes into a valid content-addressed blob."}
  prop-parse-artifact-blob-payload-raw-bytes 40
  (prop/for-all [s (gen/not-empty gen/string-ascii)]
                (let [bs #?(:clj (.getBytes ^String s "UTF-8")
                            :cljs (.from js/Buffer s "utf8"))
                      res (server-shared/parse-artifact-blob-payload
                           {:body-bytes bs
                            :content-type "text/plain"
                            :empty-bytes #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))})]
                  (and (:ok? res)
                       (= "text/plain" (get-in res [:blob :blob/media-type]))
                       (= 64 (count (get-in res [:blob :blob/cid])))))))

(deftest parse-artifact-blob-and-pointer-payload-test
  (testing "JSON blob wrapper extracts inner blob map"
    (let [raw-hex (fressian/bytes->hex #?(:clj (.getBytes "hi" "UTF-8")
                                          :cljs (.from js/Buffer "hi" "utf8")))
          jstr (str "{\"blob\":{\"bytes_hex\":\"" raw-hex "\",\"media_type\":\"text/plain\"}}")
          jbs #?(:clj (.getBytes jstr "UTF-8") :cljs (.from js/Buffer jstr "utf8"))
          res (server-shared/parse-artifact-blob-payload
               {:body-bytes jbs
                :content-type "application/json"
                :parse-json-fn (constantly {"blob" {"bytes_hex" raw-hex "media_type" "text/plain"}})
                :empty-bytes #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))})]
      (is (:ok? res))
      (is (= "text/plain" (get-in res [:blob :blob/media-type])))))
  (testing "pointer payload parses EDN and rejects malformed input"
    (let [cid (apply str (repeat 64 "a"))
          ptr-str (pr-str {:pointer/subnet "bitecho.org/dev"
                           :pointer/path "docs/a.md"
                           :pointer/authority "pk1"
                           :pointer/seq 1
                           :pointer/target cid
                           :pointer/sig "sig1"})
          ok-ptr (server-shared/parse-artifact-pointer-payload {:body-str ptr-str})]
      (is (= "docs/a.md" (:pointer/path ok-ptr)))
      (is (= cid (:pointer/target ok-ptr)))
      (is (nil? (server-shared/parse-artifact-pointer-payload {:body-str "not-valid-pointer"}))))))

;; ---------------------------------------------------------------------------
;; 2. Byte-range & header planner (200 / 206 / 416)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Byte-range planner emits 200 for nil range, 206 for valid ranges, and 416 for unsatisfiable ranges."}
  prop-plan-blob-byte-response-invariants 60
  (prop/for-all [cid gen-cid64
                 total (gen/choose 1 10000)
                 mode (gen/elements [:full :valid-range :unsatisfiable])]
                (let [start (quot total 4)
                      end (min (dec total) (+ start (quot total 2)))
                      rhdr (case mode
                             :full nil
                             :valid-range (str "bytes=" start "-" end)
                             :unsatisfiable (str "bytes=" (+ total 10) "-" (+ total 20)))
                      plan (server-shared/plan-blob-byte-response
                            {:cid cid :content-type "application/octet-stream" :total-size total :range-hdr rhdr})]
                  (case mode
                    :full (and (= 200 (:status plan))
                               (= 0 (:start plan))
                               (= total (:length plan))
                               (= (str total) (get-in plan [:headers "Content-Length"])))
                    :valid-range (and (= 206 (:status plan))
                                      (= start (:start plan))
                                      (= end (:end plan))
                                      (= (inc (- end start)) (:length plan))
                                      (= (str "bytes " start "-" end "/" total)
                                         (get-in plan [:headers "Content-Range"])))
                    :unsatisfiable (and (= 416 (:status plan))
                                        (= (str "bytes */" total)
                                           (get-in plan [:headers "Content-Range"])))))))

;; ---------------------------------------------------------------------------
;; 3. Anchor prev-target, chunk-store quota, & artifact blob POST/GET gates
;; ---------------------------------------------------------------------------

(deftest anchor-prev-target-and-chunk-quota-test
  (let [inst {:subnet-id "bitecho.org/infra"
              :data {:pointers {["bitecho.org/infra" "anchor/sub1"] {:pointer/target "old-cid"}
                                ["bitecho.org/infra" "witness/w1"] {:pointer/target "old-wit"}}}}]
    (is (= "old-cid" (server-shared/resolve-anchor-prev-target
                      inst {:pointer/subnet "bitecho.org/infra" :pointer/path "anchor/sub1" :pointer/target "new-cid"} false)))
    (is (nil? (server-shared/resolve-anchor-prev-target
               inst {:pointer/subnet "bitecho.org/infra" :pointer/path "anchor/sub1" :pointer/target "old-cid"} false)))
    (is (nil? (server-shared/resolve-anchor-prev-target
               inst {:pointer/subnet "bitecho.org/infra" :pointer/path "witness/w1" :pointer/target "new-wit"} false)))
    (is (= "old-wit" (server-shared/resolve-anchor-prev-target
                      inst {:pointer/subnet "bitecho.org/infra" :pointer/path "witness/w1" :pointer/target "new-wit"} true))))
  (let [q-ok (server-shared/evaluate-chunk-store-quota
              {:committed-bytes 100 :staged-unhashed-bytes 50 :incoming-bytes 50
               :config {:http {:max-chunk-store-bytes 500}}})
        q-bad (server-shared/evaluate-chunk-store-quota
               {:committed-bytes 400 :staged-unhashed-bytes 50 :incoming-bytes 100
                :config {:http {:max-chunk-store-bytes 500}}})]
    (is (:ok? q-ok))
    (is (false? (:ok? q-bad)))))

(defspec ^{:doc "Blob POST gate planner fails closed on enforcement, pressure, missing staged-atom, quota, or auth errors."}
  prop-plan-artifact-blob-post-gates-fail-closed 50
  (prop/for-all [fail-mode (gen/elements [:ok :enforcement :pressure :staged-missing :quota :auth-403 :auth-503])]
                (let [res (server-shared/plan-artifact-blob-post-gates
                           {:method :POST
                            :path "/artifact/v1/blob"
                            :metering-mode (if (= fail-mode :enforcement) :enforce :off)
                            :replicated? false
                            :defer-peer-pressure? (= fail-mode :pressure)
                            :pressure-fn (constantly (if (= fail-mode :pressure)
                                                       {:admitted? false :status 503 :error :backpressure-shedding}
                                                       {:admitted? true}))
                            :staged-missing? (= fail-mode :staged-missing)
                            :quota-res (if (= fail-mode :quota)
                                         {:ok? false :bytes-at-rest 900 :quota-bytes 1000}
                                         {:ok? true})
                            :auth-res (case fail-mode
                                        :auth-403 {:ok? false :error :invalid-signature}
                                        :auth-503 {:ok? false :error :server-epoch-unsynced :retryable? true}
                                        {:ok? true :sender "pk-ok"})})]
                  (case fail-mode
                    :ok (and (:ok? res) (= "pk-ok" (:sender res)))
                    :enforcement (and (not (:ok? res)) (= :enforcement (:kind res)))
                    :pressure (and (not (:ok? res)) (= :pressure (:kind res)))
                    :staged-missing (and (not (:ok? res)) (= 503 (:status res)))
                    :quota (and (not (:ok? res)) (= 507 (:status res)))
                    :auth-403 (and (not (:ok? res)) (= 403 (:status res)))
                    :auth-503 (and (not (:ok? res)) (= 503 (:status res)) (= "5" (get-in res [:headers "Retry-After"])))))))

(deftest evaluate-blob-get-enforcement-test
  (let [cid (apply str (repeat 64 "c"))
        res (server-shared/evaluate-blob-get-enforcement
             {:method :GET :path (str "/artifact/v1/blob/" cid) :metering-mode :off
              :pub-blob-cids #{cid} :pub-web-target? false :matching-ptrs []
              :admitted-subnet nil :read-auth-ok? false :config {} :meter-policy {}
              :ncid cid :policy :public})]
    (is (true? (get-in res [:enf-gate :admitted?])))
    (is (true? (:public-read-tier? res)))))

;; ---------------------------------------------------------------------------
;; 4. Resolved web/dist blob response planner, chain-state auth, quorum & dir
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Resolved web/dist blob planner emits 304 on ETag match, 206/416 on Range, and 200 full otherwise."}
  prop-plan-resolved-blob-response-invariants 50
  (prop/for-all [cid gen-cid64
                 total (gen/choose 10 8192)
                 mode (gen/elements [:not-modified :range-ok :range-416 :full])]
                (let [resolved {:blob {:blob/cid cid :blob/media-type "application/octet-stream"}
                                :pointer {:pointer/authority "pk1" :pointer/seq 7 :pointer/sig "sig7"}}
                      plan (server-shared/plan-resolved-blob-response
                            {:resolved resolved
                             :fallback-name "index.html"
                             :total-size total
                             :inm (when (= mode :not-modified) (str "\"" cid "\""))
                             :range-hdr (case mode
                                          :range-ok "bytes=0-4"
                                          :range-416 (str "bytes=" (+ total 5) "-" (+ total 9))
                                          nil)
                             :extra-headers {"X-Extra" "1"}
                             :include-vary-on-304? true})]
                  (case mode
                    :not-modified (and (= :not-modified (:action plan)) (= 304 (:status plan))
                                       (= "Accept-Encoding" (get-in plan [:headers "Vary"])))
                    :range-ok (and (= :range (:action plan)) (= 206 (:status plan)) (= 5 (:length plan))
                                   (= "text/html; charset=utf-8" (:content-type plan))
                                   (= "7" (get-in plan [:headers "X-Bitecho-Pointer-Seq"])))
                    :range-416 (and (= :range-not-satisfiable (:action plan)) (= 416 (:status plan)))
                    :full (and (= :full (:action plan)) (= 200 (:status plan))
                               (= "1" (get-in plan [:auth-headers "X-Extra"]))
                               (= cid (get-in plan [:auth-headers "X-Bitecho-Blob-Cid"])))))))

(deftest chain-state-auth-quorum-and-directory-helpers-test
  (testing "evaluate-chain-state-auth! updates defense atom and honors open/strict config"
    (let [def-atom (atom {})
          open-res (server-shared/evaluate-chain-state-auth!
                    {:req-map {:pubkey nil :nonce "n1"} :def-atom def-atom :config {} :inst nil :socket-ip "127.0.0.1" :now-ms 1000})
          strict-res (server-shared/evaluate-chain-state-auth!
                      {:req-map {:pubkey nil :nonce "n2"} :def-atom def-atom
                       :config {:require-chain-state-auth? true} :inst nil :socket-ip "127.0.0.1" :now-ms 1000})]
      (is (:ok? open-res))
      (is (not (:ok? strict-res)))
      (is (map? (:defense-state @def-atom)))))
  (testing "evaluate-validator-epoch-quorum fails closed with counted :diagnose on empty snapshots"
    (let [res (server-shared/evaluate-validator-epoch-quorum
               {:bootstrap {} :rt-mirror {} :snaps [] :pubkey "pk" :nonce "n1" :trusted #{"v1"} :cur-ep 10})]
      (is (false? (:ok? res)))
      (is (= :validator-epoch-quorum-failed (:error res)))
      (is (= :validator-epoch-quorum-failed (get-in res [:diagnose :reason])))))
  (testing "parse-directory-post-payload handles JSON and Fressian wrappers cleanly"
    (let [raw-bs #?(:clj (.getBytes "{\"pop\":{\"k\":\"v\"},\"rotation_record\":{\"seq\":2}}" "UTF-8")
                    :cljs (.from js/Buffer "{\"pop\":{\"k\":\"v\"},\"rotation_record\":{\"seq\":2}}" "utf8"))
          j-res (server-shared/parse-directory-post-payload
                 {:content-type "application/json" :body-bytes raw-bs
                  :parse-json-fn (constantly {"pop" {"k" "v"} "rotation_record" {"seq" 2}})})
          f-bs (fressian/encode-canonical {:pop {:k "vf"} :rotation-record {:seq 3}})
          f-res (server-shared/parse-directory-post-payload
                 {:content-type "application/fressian" :body-bytes f-bs :parse-json-fn (constantly nil)})]
      (is (false? (:fressian? j-res)))
      (is (= {"k" "v"} (:pop-map j-res)))
      (is (= {"seq" 2} (:rotation-record j-res)))
      (is (true? (:fressian? f-res)))
      (is (= {:k "vf"} (:pop-map f-res)))
      (is (= {:seq 3} (:rotation-record f-res)))))
  (testing "submit-directory-registration! fails closed with 400 on invalid pop"
    (let [res (server-shared/submit-directory-registration!
               {:built {:ok? false} :net-uri "bitecho.org" :dir-path "alice"
                :now-ms 1000 :submit-event! (constantly {:applied? false})})]
      (is (= 400 (:status res)))
      (is (= "invalid-directory-pop" (get-in res [:body "error"]))))))

;; ---------------------------------------------------------------------------
;; 5. Parity + static Northstar ratchets (JVM)
;; ---------------------------------------------------------------------------

(defn- make-test-consensus-env2
  [from-pid]
  {:v 2
   :t :chain/consensus
   :id "w32a-leader-term-0-golden"
   :net env2/default-net-uri
   :from from-pid
   :to {:kind :validator :id "node1"}
   :cap {:min-v 1 :max-v 2}
   :epoch 345400
   :body {:kind :vote :view 1 :epoch 345400
          :block-cid "0000000000000000000000000000000000000000000000000000000000000001"}})

(deftest wave32a-leader-term-0-envelope-v2-golden-vectors
  (let [seed #?(:clj (byte-array (map unchecked-byte (range 21 53)))
                :cljs (js/Uint8Array. (clj->js (vec (range 21 53)))))
        kp (crypto/pure-ed25519-keypair seed)
        pub-hex (basalt/bytes->hex (:public kp))
        pid (principal/canonical-principal-id pub-hex {:allow-v0? true})
        env (make-test-consensus-env2 pid)
        wire-bytes (core-mesh/encode-agent-envelope-wire env)]
    (testing "ShellDtlsAttestation with :term 0 (genesis/bootstrap) is accepted when enforced"
      (let [att0 (env2/make-dtls-attestation
                  {:peer-fp "00:11:22:33" :peer-pubkey "aa" :dtls-version "DTLSv1.3"
                   :dtls-group "X25519MLKEM768" :generation 1 :term 0})
            res (env2/decode-inbound-wire-v1-or-v2
                 wire-bytes
                 {:envelope-v2-read? true
                  :expected-net env2/default-net-uri
                  :enforce-dtls-attestation? true
                  :dtls-attestation att0})]
        (is (= 0 (:term att0)))
        (is (true? (:ok? res)) (str "Expected term 0 accepted, got: " (pr-str res)))
        (is (= 0 (get-in res [:envelope :dtls-attestation :term])))))

    (testing "ShellDtlsAttestation with :term 1 is accepted when enforced"
      (let [att1 (env2/make-dtls-attestation
                  {:peer-fp "00:11:22:33" :peer-pubkey "aa" :dtls-version "DTLSv1.3"
                   :dtls-group "X25519MLKEM768" :generation 1 :term 1})
            res (env2/decode-inbound-wire-v1-or-v2
                 wire-bytes
                 {:envelope-v2-read? true
                  :expected-net env2/default-net-uri
                  :enforce-dtls-attestation? true
                  :dtls-attestation att1})]
        (is (= 1 (:term att1)))
        (is (true? (:ok? res)))))

    (testing "Negative :term -1 and non-integer :term fail closed with :env2-consensus-unverified"
      (doseq [bad-term [-1 -42 "0" nil :zero]]
        (let [att-bad (env2/make-dtls-attestation
                       {:peer-fp "00:11:22:33" :peer-pubkey "aa" :dtls-version "DTLSv1.3"
                        :dtls-group "X25519MLKEM768" :generation 1 :term bad-term})
              res (env2/decode-inbound-wire-v1-or-v2
                   wire-bytes
                   {:envelope-v2-read? true
                    :expected-net env2/default-net-uri
                    :enforce-dtls-attestation? true
                    :dtls-attestation att-bad})]
          (is (nil? (:term att-bad)) (str "Expected nil :term for bad-term " (pr-str bad-term)))
          (is (false? (:ok? res)))
          (is (= :env2-consensus-unverified (:error res))))))))

(deftest wave32a-leader-term-0-pointer-fencing-generative-test
  (testing "Lexicographic [leader-term seq] ordering handles term 0 cleanly across generative sequences"
    (let [res (tc/quick-check
               50
               (prop/for-all
                [t0 (gen/elements [0 0 1 2 3])
                 s0 (gen/choose 1 100)
                 t1 (gen/elements [0 1 2 3])
                 s1 (gen/choose 1 100)]
                (let [p0 {:pointer/leader-term t0 :pointer/seq s0 :pointer/target "a"}
                      p1 {:pointer/leader-term t1 :pointer/seq s1 :pointer/target "b"}
                      ord (record/compare-record-order p0 p1 {:principal-type :leader})
                      cmp (let [ct (compare (long t1) (long t0))]
                            (if (zero? ct) (compare (long s1) (long s0)) ct))
                      expected (cond (pos? cmp) :advance
                                     (neg? cmp) :stale
                                     :else :equivocation)]
                  (= ord expected))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest wave33-p2-idempotent-same-seq-vs-equivocation-and-regression-test
  (testing "P2: steady-state 60s re-poll (same :seq + identical :domains :envelope-v2) is an idempotent 0-diag no-op"
    (let [sa (atom {})
          ptr-empty {:seq 1798044679 :domains {}}
          ptr-on {:seq 1798045000 :domains {:envelope-v2 {:envelope-v2-emit? true}}}]
      ;; Initial empty domains pointer + 3 steady-state 60s re-polls -> 0 stale diagnostics
      (dotimes [_ 4]
        (ln-shared/apply-config-pointer-env2-override! sa ptr-empty))
      (is (= 1798044679 (:config-pointer-env2-seq @sa)))
      (is (nil? (:config-pointer-env2-override @sa)))
      (is (= 0 (long (or (get-in @sa [:diagnostics :config-pointer-env2-stale-seq]) 0))))

      ;; Flip pointer (higher :seq) + 3 steady-state 60s re-polls -> override active, 0 stale diagnostics
      (dotimes [_ 4]
        (ln-shared/apply-config-pointer-env2-override! sa ptr-on))
      (is (= 1798045000 (:config-pointer-env2-seq @sa)))
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 0 (long (or (get-in @sa [:diagnostics :config-pointer-env2-stale-seq]) 0))))

      ;; Same :seq with DIFFERENT :domains (equivocation!) -> rejected & counted (+1)
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 1798045000 :domains {:envelope-v2 {:envelope-v2-emit? false}}})
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 1 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))

      ;; Strict regression (< prev-seq) -> rejected & counted (+1)
      (ln-shared/apply-config-pointer-env2-override! sa ptr-empty)
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 2 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))

      ;; Missing :seq after sequenced pointer -> rejected & counted (+1)
      (ln-shared/apply-config-pointer-env2-override! sa {:domains {}})
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 3 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))))

  (testing "P2 generative (Rule 1): arbitrary streams distinguish idempotent same-seq re-polls from equivocation/regressions"
    (let [gen-ptr (gen/let [seq-val (gen/one-of [(gen/choose 1 15) (gen/return nil)])
                            emit? (gen/elements [true false nil])]
                    (cond-> {:domains (if (some? emit?)
                                        {:envelope-v2 {:envelope-v2-emit? emit?}}
                                        {})}
                      (some? seq-val) (assoc :seq seq-val)))
          res (tc/quick-check
               80
               (prop/for-all [ptrs (gen/vector gen-ptr 1 35)]
                             (let [model (reduce
                                          (fn [{:keys [max-seq ov stale]} ptr]
                                            (let [s (:seq ptr)
                                                  raw-ov (get-in ptr [:domains :envelope-v2])
                                                  norm-ov (when (and (map? raw-ov) (seq raw-ov)) raw-ov)
                                                  idem? (and (number? max-seq)
                                                             (number? s)
                                                             (= (long s) (long max-seq))
                                                             (= norm-ov ov))
                                                  stale? (and (number? max-seq)
                                                              (not idem?)
                                                              (or (not (number? s))
                                                                  (<= (long s) (long max-seq))))]
                                              (cond
                                                idem? {:max-seq max-seq :ov ov :stale stale}
                                                stale? {:max-seq max-seq :ov ov :stale (inc stale)}
                                                :else {:max-seq (if (number? s) (long s) max-seq)
                                                       :ov norm-ov
                                                       :stale stale})))
                                          {:max-seq nil :ov nil :stale 0}
                                          ptrs)
                                   final-st (reduce ln-shared/apply-config-pointer-env2-override {} ptrs)]
                               (and (= (:max-seq model) (:config-pointer-env2-seq final-st))
                                    (= (:ov model) (:config-pointer-env2-override final-st))
                                    (= (:stale model)
                                       (long (or (get-in final-st [:diagnostics :config-pointer-env2-stale-seq]) 0)))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; Graduated Light-Node Shared Suites (Waves 20B-28B, BIP-060 Wave 9A)
;; =============================================================================

(def ^:private gen-w20b-seed
  (gen/fmap #(str "w20b-seed-" %) (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-sid
  (gen/fmap #(str "sid-" %) (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "Wave 20B S2: hub-msg/build-p2p-link-bind-envelope & verify-p2p-link-bind preserve exact bitecho-p2p-link-bind-v1|<norm-sender>|<sid> wire parity and reject tampered sender/sid/sig/type."}
  prop-p2p-link-bind-canonical-parity-and-tamper-rejection 40
  (prop/for-all [seed gen-w20b-seed
                 sid gen-sid
                 upper? gen/boolean]
                (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes seed)))
                      pub-hex (basalt/bytes->hex (:public kp))
                      input-pub (if upper? (str/upper-case pub-hex) pub-hex)
                      env (hub-msg/build-p2p-link-bind-envelope input-pub (:private kp) sid)
                      norm-sender (hub-common/normalize-pubkey-hex input-pub)
                      expected-sig (fressian/bytes->hex
                                    (crypto/sign (:private kp)
                                                 (fressian/utf8->bytes
                                                  (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid))))
                      tampered-sid (assoc env :session-id (str sid "-x"))
                      tampered-type (assoc env :type :other :bitecho/type :other)
                      tampered-sig (assoc env :signature (str (if (str/starts-with? (:signature env) "a") "b" "a")
                                                              (subs (:signature env) 1)))]
                  (and (= :p2p-link-bind (:type env))
                       (= :p2p-link-bind (:bitecho/type env))
                       (= norm-sender (:sender env))
                       (= sid (:session-id env))
                       (= expected-sig (:signature env))
                       (true? (hub-msg/verify-p2p-link-bind env))
                       (not (hub-msg/verify-p2p-link-bind tampered-sid))
                       (not (hub-msg/verify-p2p-link-bind tampered-type))
                       (not (hub-msg/verify-p2p-link-bind tampered-sig))
                       (not (hub-msg/verify-p2p-link-bind nil))))))

(defspec ^{:doc "Wave 20B S6: shared light_node_shared helpers (admit-bounded-peer-entry!, execute-conn-effects!, record-conn-diagnostic!, connection-live?, sync-conn-diagnostics!, record-ctl-latency!, send-routed-envelopes!) preserve Rule 4/5 invariants across JVM & CLJS."}
  prop-shared-light-node-shell-helpers-invariants 25
  (prop/for-all [max-peers (gen/choose 1 4)
                 n-peers (gen/choose 1 8)
                 ctl-ms (gen/choose 1 1500)]
                (let [peers-atom (atom {})
                      st-atom (atom {:diagnostics {} :connected? true})
                      closed (atom [])
                      _ (doseq [i (range n-peers)]
                          (let [pid (str "peer-" i)
                                entry {:close-fn #(swap! closed conj pid)}]
                            (if (even? i)
                              (ln-shared/admit-bounded-peer-entry!
                               peers-atom pid entry max-peers :shell/p2p-peers st-atom)
                              (ln-shared/admit-bounded-peer-entry!
                               peers-atom pid entry {:max-peers max-peers
                                                     :registry-name :shell/p2p-peers
                                                     :state-atom st-atom}))))
                      expected-evictions (max 0 (- n-peers max-peers))
                      actual-evictions (long (or (get-in @st-atom [:diagnostics :peer-registry-cap-evicted]) 0))
                      ;; execute-conn-effects!
                      closed-nodes (atom [])
                      diag-log (atom [])
                      _ (ln-shared/execute-conn-effects!
                         [{:effect :close-node :node :n1}
                          {:effect :diagnose :reason :test-diag}]
                         {:close-node! #(swap! closed-nodes conj %)
                          :diagnostics-atom diag-log})
                      ;; record-conn-diagnostic!
                      _ (ln-shared/record-conn-diagnostic! st-atom :udp-listen-failed {:port 5011})
                      ;; connection-live? + sync-conn-diagnostics!
                      cid-atom (atom 0)
                      conn-atom (atom {:ok? true :phase :open :generation 2 :channel-id cid-atom})
                      live-open? (ln-shared/connection-live? @conn-atom @st-atom)
                      live-closed? (ln-shared/connection-live? (assoc @conn-atom :phase :closed) @st-atom)
                      _ (ln-shared/sync-conn-diagnostics!
                         st-atom conn-atom
                         {:runtime :jvm
                          :mesh-summary-fn (fn [c] (status-core/derive-node-mesh-summary {:conn c}))})
                      ;; record-ctl-latency!
                      rt-atom (atom {:telemetry {:ctl-ms [] :diagnostics {}}})
                      lat-effs (ln-shared/record-ctl-latency! rt-atom ctl-ms st-atom 500)
                      ;; send-routed-envelopes! (empty envs => ok)
                      routed-empty (ln-shared/send-routed-envelopes! [] (atom nil) nil nil st-atom nil)]
                  (and (= (min n-peers max-peers) (count @peers-atom))
                       (= expected-evictions (count @closed))
                       (= expected-evictions actual-evictions)
                       (= [:n1] @closed-nodes)
                       (= 1 (count @diag-log))
                       (= 1 (get-in @st-atom [:diagnostics :udp-listen-failed]))
                       (true? live-open?)
                       (false? live-closed?)
                       (true? (:connected? @st-atom))
                       (= :jvm (get-in @st-atom [:runtime-ctx :runtime]))
                       (map? (get-in @st-atom [:runtime-ctx :mesh-summary]))
                       (= (> ctl-ms 500) (boolean (seq lat-effs)))
                       (true? (:ok? routed-empty))))))

(defspec ^{:doc "Wave 22B: Lifted pure/orchestration helpers in light_node_shared preserve exact parity across random inputs."}
  prop-wave22b-shared-light-node-helpers-invariants 25
  (prop/for-all [req-pqc? (gen/one-of [(gen/return :omit) gen/boolean])
                 pubkeys (gen/vector (gen/elements ["pk-a" "pk-b" "pk-c"]) 0 3)
                 devops-enabled? gen/boolean
                 exec-ok? gen/boolean
                 wait-open-immediate? gen/boolean]
                (let [;; 1. bootstrap-load-opts
                      b-opts (cond-> {}
                               (not= :omit req-pqc?) (assoc :require-pqc-identity? req-pqc?)
                               (seq pubkeys) (assoc :trusted-directory-pubkeys pubkeys))
                      b-res (ln-shared/bootstrap-load-opts b-opts)
                      b-ok? (if (and (= :omit req-pqc?) (empty? pubkeys))
                              (nil? b-res)
                              (and (if (= :omit req-pqc?)
                                     (not (contains? b-res :require-pqc-identity?))
                                     (= (boolean req-pqc?) (:require-pqc-identity? b-res)))
                                   (if (seq pubkeys)
                                     (= (set pubkeys) (:expected-authority-pubkey b-res))
                                     (not (contains? b-res :expected-authority-pubkey)))))
          ;; 2. pointer-not-found / semantic-rejection / classify-pointer-get-rpc-res
                      nf-res (ln-shared/classify-pointer-get-rpc-res
                              {:ok? false :error :pointer-not-found :transport :http}
                              "bitecho.org/dev" "plans/a.edn")
                      rej-res (ln-shared/classify-pointer-get-rpc-res
                               {:ok? false :status 403 :error :read-denied}
                               "bitecho.org/dev" "plans/a.edn")
                      retry-res (ln-shared/classify-pointer-get-rpc-res
                                 {:ok? false :status 503 :error :timeout}
                                 "bitecho.org/dev" "plans/a.edn")
                      cls-ok? (and (true? (ln-shared/pointer-not-found-rpc-res? {:error :not-found}))
                                   (true? (ln-shared/pointer-seq-rpc-semantic-rejection? {:status 402}))
                                   (= {:ok? true :seq 0 :found? false :transport :http} nf-res)
                                   (false? (:ok? rej-res))
                                   (= 403 (:status rej-res))
                                   (nil? retry-res))
          ;; 3. handle-devops-rpc-exec-request!
                      replies (atom [])
                      _ (ln-shared/handle-devops-rpc-exec-request!
                         {:enable-peer-devops-admin? devops-enabled?}
                         #(swap! replies conj %)
                         {"op" "devops/status" "session_id" "s1" "req_id" "r1" "idempotency_key" "k1" "payload" {}}
                         (fn [_opts op _payload _req-id idem]
                           (if exec-ok?
                             {:ok? true :op op :idempotency-key idem :output "ok-out"}
                             {:ok? false :op op :error :devops-denied})))
                      devops-ok? (if-not devops-enabled?
                                   (empty? @replies)
                                   (let [rep (first @replies)]
                                     (and (= 1 (count @replies))
                                          (= "rpc-respond" (get rep "cmd"))
                                          (= exec-ok? (get rep "ok"))
                                          (if exec-ok?
                                            (map? (get rep "result"))
                                            (= "devops-denied" (get rep "error"))))))
          ;; 4. maybe-wait-open!
                      sa (atom {:sessions {"sid-1" {:state (if wait-open-immediate? "open" "offered")}}})
                      emitted (atom [])
                      done-box (atom nil)
                      _ (ln-shared/maybe-wait-open!
                         {"ok" true "session_id" "sid-1" "state" "offered"}
                         "sid-1" 10 sa {} nil
                         #(swap! emitted conj %)
                         #(reset! done-box %)
                         {:now-ms-fn (let [t (atom 0)] #(swap! t + 20))
                          :delay! (fn [_ms f] (f))
                          :poll-relay! (fn [_u _pk _sk] nil)})
                      wait-ok? (and (= 1 (count @emitted))
                                    (= (if wait-open-immediate? "open" "offered")
                                       (get @done-box "state"))
                                    (= (not wait-open-immediate?)
                                       (boolean (get @done-box "wait_timed_out"))))]
                  (and b-ok? cls-ok? devops-ok? wait-ok?))))

(deftest wave22b-reconcile-boot-mode-b-floors-save-before-unlink-test
  (testing "reconcile-boot-mode-b-floors! persists reset floors strictly BEFORE unlinking recovery marker"
    (let [order (atom [])
          res (ln-shared/reconcile-boot-mode-b-floors!
               "/tmp/fake/state.fressian"
               "/tmp/fake"
               {:mode-b-floors {:release-generation 5 :floor-epoch 180 :pointer-floor 180 :known-head-floors {}}}
               3
               {:lkg-recovery? true
                :chain-state-qc {:verified? true :finalized-epoch 120}
                :on-save-state! (fn [_] (swap! order conj :save))
                :on-unlink-marker! (fn [_] (swap! order conj :unlink))}
               {:inspect-marker! (fn [_] {:present? true :marker-mode "0600" :marker-fsynced? true :marker-path "/tmp/fake/lkg-recovery.marker"})
                :file-exists? (fn [_] true)
                :save-state! (fn [_ _] (swap! order conj :save-called))
                :unlink-and-fsync-marker! (fn [_] (swap! order conj :unlink-called))})]
      (is (true? (:ok? res)))
      (is (= :lkg-reset (:action res)))
      (is (= [:save :save-called :unlink :unlink-called] @order)))))

(defspec ^{:doc "Generative parity for `send-all-envelopes!` (sync + CPS), `prepare-daemon-delegation`, and `daemon-control-unreachable-error`."}
  prop-wave23b-send-and-delegation-invariants
  25
  (prop/for-all [n-envs (gen/choose 0 5)
                 fail-at (gen/choose -1 5)
                 pid (gen/choose 100 99999)
                 port (gen/choose 1024 65535)
                 verb (gen/elements ["status" "account" "escrows" "put" "artifact-put" "send"])
                 sync? gen/boolean
                 auto-sync? gen/boolean]
                (let [envs (mapv #(str "env-" %) (range n-envs))
                      sync-seen (atom [])
                      sync-ok? (ln-shared/send-all-envelopes!
                                (fn [e]
                                  (let [idx (count @sync-seen)]
                                    (swap! sync-seen conj e)
                                    (not= idx fail-at)))
                                envs)
                      cps-seen (atom [])
                      cps-res (atom :unset)
                      _ (ln-shared/send-all-envelopes!
                         (fn [e cb]
                           (let [idx (count @cps-seen)]
                             (swap! cps-seen conj e)
                             (cb (not= idx fail-at))))
                         envs
                         #(reset! cps-res %))
                      expected-ok? (or (zero? n-envs) (not (and (<= 0 fail-at) (< fail-at n-envs))))
                      err-map (ln-shared/daemon-control-unreachable-error pid port)
                      prep (ln-shared/prepare-daemon-delegation
                            {"pid" pid "port" port "token" "tok-1"}
                            {"cmd" verb}
                            {:sync? sync? :auto-sync? auto-sync?})
                      expected-sync? (or sync? (and auto-sync? (contains? #{"account" "escrows"} verb)))
                      expected-to (if (contains? #{"put" "artifact-put"} verb) 60000 15000)]
                  (and (= expected-ok? sync-ok?)
                       (= expected-ok? @cps-res)
                       (= {"ok" false "error" "daemon-control-unreachable" "pid" pid "port" port "status" "rejected"}
                          err-map)
                       (= pid (:pid prep))
                       (= port (:port prep))
                       (= "tok-1" (:token prep))
                       (= expected-to (:timeout-ms prep))
                       (= expected-sync? (true? (get (:eff-cmd prep) "sync")))))))

(deftest wave23b-shared-helpers-parity-test
  (testing "init-conn-state & apply-conn-event! attach peer-id and run lifecycle + close effects"
    (let [c0 (ln-shared/init-conn-state :jvm-light-node)
          ca (atom c0)
          closed (atom [])]
      (is (= :jvm-light-node (get-in c0 [:shell-lifecycle :peer-id])))
      (let [c1 (ln-shared/apply-conn-event! :jvm-light-node #(swap! closed conj %) ca {:type :dial-started :node :n1})]
        (is (= :dialing (:phase c1)))
        (is (= 1 (:generation c1))))))

  (testing "dispatch-auto-reply! handles live send, sync reconnect, cps reconnect, and fail-closed diagnostics"
    (let [sa (atom {:connected? true})
          ca (atom (ln-shared/init-conn-state :jvm-light-node))
          events (atom [])
          sent (atom [])
          io-opts {:apply-conn-event! (partial ln-shared/apply-conn-event! :jvm-light-node (fn [_] nil))
                   :sync-conn-diagnostics! (fn [_ _] nil)}]
      ;; Live send succeeds without reconnect
      (ln-shared/dispatch-auto-reply!
       ["e1"] (atom (fn [e] (swap! sent conj e) true)) sa ca #(swap! events conj %)
       (fn [] (throw (ex-info "should-not-reconnect" {}))) {} io-opts)
      (is (= ["e1"] @sent))
      (is (empty? @events))
      ;; Sync reconnect succeeds when initial send-fn fails
      (ln-shared/dispatch-auto-reply!
       ["e2"] (atom (fn [_] false)) sa ca #(swap! events conj %)
       (fn [] {:ok? true :send-fn (fn [e] (swap! sent conj e) true)}) {} io-opts)
      (is (= ["e1" "e2"] @sent))
      ;; CPS reconnect fails -> fail-closed diagnostic + event
      (ln-shared/dispatch-auto-reply!
       ["e3"] (atom nil) sa ca #(swap! events conj %)
       (fn [cb] (cb {:ok? false :error "dial-err"})) {} (assoc io-opts :reconnect-mode :cps))
      (is (false? (:connected? @sa)))
      (is (= "dial-err" (:connection-error @sa)))
      (is (= "connection-failed" (get (first @events) "event")))))

  (testing "check-fd-pressure! supports both root telemetry atom (Node) and nested [:telemetry] (JVM)"
    (let [node-tm (atom {})
          jvm-tm (atom {:telemetry {}})
          sa (atom {})
          evs (atom [])
          high-fd {:open_fds 900 :fd_limit_soft 1000 :fd_utilization_pct 90.0}]
      (is (= high-fd (ln-shared/check-fd-pressure! node-tm [] sa #(swap! evs conj %) high-fd)))
      (is (= 1 (get-in @node-tm [:diagnostics :fd-pressure-high])))
      (is (= 1 (get-in @sa [:diagnostics :fd-pressure-high])))
      (is (= 1 (count @evs)))
      (is (= high-fd (ln-shared/check-fd-pressure! jvm-tm [:telemetry] sa #(swap! evs conj %) high-fd)))
      (is (= 1 (get-in @jvm-tm [:telemetry :diagnostics :fd-pressure-high])))
      (is (= 2 (get-in @sa [:diagnostics :fd-pressure-high])))
      (is (= 2 (count @evs)))))

  (testing "parse-cmd-file-chunk parses newline-terminated + balanced trailing JSON cleanly"
    (let [txt "{\"cmd\":\"status\"}\n{\"cmd\":\"get\"}{\"cmd\":\"partial"
          res (ln-shared/parse-cmd-file-chunk
               10 (count txt) (.lastIndexOf txt "\n")
               (fn [s e] (subs txt s e))
               count)]
      (is (= ["{\"cmd\":\"status\"}" "{\"cmd\":\"get\"}"] (:lines res)))
      (is (= (+ 10 (count "{\"cmd\":\"status\"}\n{\"cmd\":\"get\"}")) (:next-offset res)))))

  (testing "emit-events-out-with-diagnostics! counts Rule 5 diagnostics on append failure"
    (let [sa (atom {})
          err-cnt (atom 0)
          warns (atom [])]
      (ln-shared/emit-events-out-with-diagnostics!
       "/tmp/fake-events.jsonl" {"ok" true}
       (fn [_ _] (throw (ex-info "disk-full" {})))
       #(swap! err-cnt inc)
       sa
       #(swap! warns conj %))
      (is (= 1 @err-cnt))
      (is (= 1 (get-in @sa [:diagnostics :events-out-write-failed])))
      (is (= 1 (get-in @sa [:diagnostics :dropped])))
      (is (= 1 (count @warns)))))

  (testing "cleanup-partial-serve-startup! (Wave 22B L1) stops all acquired resources idempotently"
    (let [events (atom [])
          cleaned? (atom false)
          daemon-running? (atom true)
          serve-map (atom {:serve-conn-atoms {:s1 :c1}})]
      (ln-shared/cleanup-partial-serve-startup!
       {:cleaned-flag cleaned?
        :on-dissoc-serve-conn! #(swap! serve-map update :serve-conn-atoms dissoc :s1)
        :stop-updater! #(swap! events conj :updater-stopped)
        :daemon-running? daemon-running?
        :release-lock! #(swap! events conj :lock-released)
        :ctrl-svc {:stop! #(swap! events conj :ctrl-stopped)}
        :stop-mdns! #(swap! events conj :mdns-stopped)
        :ingress-listener {:stop! #(swap! events conj :ingress-stopped)}})
      ;; Second invocation MUST be a no-op (idempotent)
      (ln-shared/cleanup-partial-serve-startup!
       {:cleaned-flag cleaned?
        :on-dissoc-serve-conn! #(swap! events conj :should-not-run)
        :stop-updater! #(swap! events conj :should-not-run)
        :daemon-running? daemon-running?
        :release-lock! #(swap! events conj :should-not-run)})
      (is (false? @daemon-running?))
      (is (empty? (:serve-conn-atoms @serve-map)))
      (is (some #{:updater-stopped} @events))
      (is (some #{:ctrl-stopped} @events))
      (is (some #{:mdns-stopped} @events))
      (is (some #{:ingress-stopped} @events))
      (is (some #{:lock-released} @events))
      (is (not-any? #{:should-not-run} @events)))))

(def ^:private gen-nonempty-token
  (gen/such-that #(and (pos? (count %)) (not (str/includes? % "/")))
                 gen/string-alphanumeric
                 50))

(defspec ^{:doc "node-transport-ip extracts identical transport IP from raw addr, derefable addr, or routing-key."}
  prop-node-transport-ip-matches-defense
  40
  (prop/for-all [octet1 (gen/choose 1 254)
                 octet2 (gen/choose 0 254)
                 octet3 (gen/choose 0 254)
                 octet4 (gen/choose 1 254)
                 port (gen/choose 1024 65535)
                 wrap-mode (gen/elements [:raw :volatile :routing-key])]
                (let [ip-str (str octet1 "." octet2 "." octet3 "." octet4)
                      addr-str (str ip-str ":" port)
                      dc-node (case wrap-mode
                                :raw {:remote-addr addr-str}
                                :volatile {:remote-addr (volatile! addr-str)}
                                :routing-key {:routing-key addr-str})]
                  (= (defense/extract-transport-ip addr-str)
                     (ln-shared/node-transport-ip dc-node)))))

(defspec ^{:doc "resolve-proxy-url and resolve-relay-url delegate identically to bitecho.light-node.args."}
  prop-resolve-proxy-and-relay-url-parity
  40
  (prop/for-all [explicit (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])
                 env-val (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])]
                (let [getenv-fn (fn [_k] env-val)]
                  (and (= (light-args/resolve-proxy-url explicit getenv-fn)
                          (ln-shared/resolve-proxy-url explicit getenv-fn))
                       (= (light-args/resolve-relay-url explicit getenv-fn)
                          (ln-shared/resolve-relay-url explicit getenv-fn))))))

(defspec ^{:doc "resolve-directory-target splits qualified <domain>/<nick> on last slash and preserves unqualified targets."}
  prop-resolve-directory-target-qualified-split
  50
  (prop/for-all [default-dom gen-nonempty-token
                 qual-dom gen-nonempty-token
                 nick gen-nonempty-token
                 qualified? gen/boolean]
                (let [raw (if qualified? (str qual-dom "/" nick) nick)
                      {:keys [domain nickname raw-nickname]} (ln-shared/resolve-directory-target default-dom raw)]
                  (and (= raw-nickname raw)
                       (= nickname nick)
                       (= domain (if qualified? qual-dom default-dom))))))

(defspec ^{:doc "build-directory-fallback-urls returns canonical [v1, /directory/<nick>.json, /<nick>] order."}
  prop-build-directory-fallback-urls-order
  40
  (prop/for-all [dom (gen/one-of [(gen/return nil) (gen/return "  ") gen-nonempty-token])
                 net-uri (gen/one-of [(gen/return nil) gen-nonempty-token])
                 nick gen-nonempty-token]
                (let [eff-dom (if (or (nil? dom) (str/blank? dom)) "bitecho.org" (str/trim dom))
                      eff-net (or net-uri "bitecho.org")
                      urls (ln-shared/build-directory-fallback-urls dom net-uri nick)]
                  (= urls
                     [(str "https://" eff-dom "/directory/v1/" eff-net "/" nick)
                      (str "https://" eff-dom "/directory/" nick ".json")
                      (str "https://" eff-dom "/" nick)]))))

(defspec ^{:doc "execute-structured-devops-plan! fails closed whenever :enable-peer-devops-admin? is not true."}
  prop-devops-plan-fails-closed-by-default
  30
  (prop/for-all [flag (gen/elements [nil false "true" 1 :yes])
                 op (gen/elements [:statusz :healthz :journal-tail :unknown])]
                (let [exec-called? (volatile! false)
                      res (ln-shared/execute-structured-devops-plan!
                           {:enable-peer-devops-admin? flag}
                           op {} "req-1" "idem-1"
                           (fn [_plan] (vreset! exec-called? true) {:ok? true :output "nope"}))]
                  (and (false? @exec-called?)
                       (false? (:ok? res))))))

(defspec ^{:doc "submit-relay-envelopes-sequential! short-circuits on first failure and succeeds when all succeed."}
  prop-submit-relay-envelopes-sequential
  40
  (prop/for-all [outcomes (gen/vector (gen/elements [:ok :fail]) 0 8)]
                (let [envs (mapv (fn [i o] {:idx i :outcome o}) (range (count outcomes)) outcomes)
                      calls (volatile! 0)
                      result (volatile! nil)
                      first-fail-idx (first (keep-indexed (fn [i o] (when (= o :fail) i)) outcomes))]
                  (ln-shared/submit-relay-envelopes-sequential!
                   "https://ns1.bitecho.org/relay/v1"
                   envs
                   (fn [_rurl env _opts cb]
                     (vswap! calls inc)
                     (if (= :ok (:outcome env))
                       (cb {:ok true})
                       (cb {"ok" false "error" (str "boom-" (:idx env))})))
                   #(vreset! result %))
                  (if (nil? first-fail-idx)
                    (and (= @calls (count envs))
                         (= {:ok? true} @result))
                    (and (= @calls (inc first-fail-idx))
                         (false? (:ok? @result))
                         (= (str "boom-" first-fail-idx) (:error @result)))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest check-daemon-status-lifecycle-test
  (testing "returns nil without posting when control.json missing or lacks port/token"
    (let [posted? (volatile! false)
          res1 (volatile! :unset)
          res2 (volatile! :unset)]
      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] nil)
        :post-ctl-http! (fn [& _] (vreset! posted? true))}
       #(vreset! res1 %))
      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"pid" 42})
        :post-ctl-http! (fn [& _] (vreset! posted? true))}
       #(vreset! res2 %))
      (is (false? @posted?))
      (is (nil? @res1))
      (is (nil? @res2))))

  (testing "returns decorated status map on HTTP 200 ok response and nil on non-200 or error"
    (let [ok-res (volatile! nil)
          bad-status-res (volatile! :unset)
          err-res (volatile! :unset)]
      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"port" 5555 "token" "tok" "pid" 999})
        :post-ctl-http! (fn [port token cmd-map timeout-ms cb]
                          (is (= 5555 port))
                          (is (= "tok" token))
                          (is (= {"cmd" "get"} cmd-map))
                          (is (= 2000 timeout-ms))
                          (cb {:ok? true :status 200 :body "{\"ok\":true,\"epoch\":12}"}))
        :parse-json (fn [_] {"ok" true "epoch" 12})}
       #(vreset! ok-res %))
      (is (= {"ok" true "epoch" 12 "running" true "pid" 999 "control_port" 5555} @ok-res))

      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"port" 5555 "token" "tok" "pid" 999})
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? true :status 500 :body "{}"}))
        :parse-json (fn [_] {"ok" true})}
       #(vreset! bad-status-res %))
      (is (nil? @bad-status-res))

      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"port" 5555 "token" "tok" "pid" 999})
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? false :error "ECONNREFUSED"}))
        :parse-json (fn [_] nil)}
       #(vreset! err-res %))
      (is (nil? @err-res)))))

(deftest try-delegate-one-shot-to-daemon-fail-closed-test
  (testing "delegates cleanly when daemon replies with JSON map"
    (let [res (volatile! nil)]
      (ln-shared/try-delegate-one-shot-to-daemon!
       "/tmp/sd" {"cmd" "status"} {}
       {:read-control-json (fn [_] {"port" 4444 "token" "t" "pid" 1234})
        :pid-alive? (fn [_] true)
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? true :status 200 :body "{\"ok\":true}"}))
        :parse-json (fn [_] {"ok" true "delegated" true})}
       #(vreset! res %))
      (is (= {"ok" true "delegated" true} @res))))

  (testing "fails closed when daemon PID is alive but HTTP fails; returns nil when PID is dead"
    (let [alive-res (volatile! nil)
          dead-res (volatile! :unset)]
      (ln-shared/try-delegate-one-shot-to-daemon!
       "/tmp/sd" {"cmd" "status"} {}
       {:read-control-json (fn [_] {"port" 4444 "token" "t" "pid" 1234})
        :pid-alive? (fn [pid] (= 1234 pid))
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? false :error "timeout"}))
        :parse-json (fn [_] nil)}
       #(vreset! alive-res %))
      (is (= false (get @alive-res "ok")))
      (is (= "daemon-control-unreachable" (get @alive-res "error")))

      (ln-shared/try-delegate-one-shot-to-daemon!
       "/tmp/sd" {"cmd" "status"} {}
       {:read-control-json (fn [_] {"port" 4444 "token" "t" "pid" 1234})
        :pid-alive? (fn [_] false)
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? false :error "ECONNREFUSED"}))
        :parse-json (fn [_] nil)}
       #(vreset! dead-res %))
      (is (nil? @dead-res)))))

(deftest run-ctl-cmd-file-resolution-test
  (testing "ln-shared/run-ctl! resolves --cmd-file JSON when subverb and ctl-cmd-map are nil"
    (let [posted (volatile! nil)
          emitted (volatile! nil)]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/sd" :cmd-file "/tmp/cmd.json"}
       {:emit! #(vreset! emitted %)
        :finish! (fn [r _] r)
        :control-exists? (fn [_] true)
        :read-control-json (fn [_] {"port" 7777 "token" "abc"})
        :read-cmd-file-json (fn [p] (when (= p "/tmp/cmd.json") {"cmd" "status"}))
        :build-cmd-map (fn [_ _] (throw (ex-info "should not be called" {})))
        :parse-json-or-raw (fn [_] {"ok" true "from_cmd_file" true})
        :http-post-ctl! (fn [_ _ cmd-map _ cb]
                          (vreset! posted cmd-map)
                          (cb {:ok? true :status 200 :body "{\"ok\":true}"}))})
      (is (= {"cmd" "status"} @posted))
      (is (= {"ok" true "from_cmd_file" true} @emitted)))))

(deftest check-events-out-mismatch-and-cursor-wait-event-test
  (testing "check-events-out-mismatch! warns only when canonical paths differ"
    (let [warns (volatile! [])]
      (ln-shared/check-events-out-mismatch!
       "/sd" "/sd/events.jsonl"
       {:read-control-json (fn [_] {"events_out" "/other/events.jsonl"})
        :canonical-path identity
        :warn! #(vswap! warns conj %)})
      (is (= 1 (count @warns)))
      (is (str/includes? (first @warns) "events-out-mismatch"))

      (ln-shared/check-events-out-mismatch!
       "/sd" "/sd/events.jsonl"
       {:read-control-json (fn [_] {"events_out" "/sd/events.jsonl"})
        :canonical-path identity
        :warn! #(vswap! warns conj %)})
      (is (= 1 (count @warns)))))

  (testing "run-wait-event! supports inode-aware cursor adapter (:init-cursor + :read-new-lines-with-cursor!)"
    (let [emitted (volatile! nil)
          done (volatile! nil)
          calls (volatile! 0)]
      (ln-shared/run-wait-event!
       {:state-dir "/sd" :timeout-ms 500 :poll-ms 1}
       {:default-state-dir (fn [] "/sd")
        :join-path (fn [d f] (str d "/" f))
        :init-cursor (fn [_ep _scan?] {:offset 10 :ino 77})
        :read-new-lines-with-cursor!
        (fn [_ep cur]
          (let [n (vswap! calls inc)]
            (if (= n 1)
              {:lines [] :cursor (assoc cur :offset 10)}
              {:lines ["{\"event\":\"broadcast-received\",\"seq\":5}"]
               :cursor {:offset 48 :ino 78}})))
        :parse-json (fn [_] {"event" "broadcast-received" "seq" 5})
        :emit! #(vreset! emitted %)
        :schedule-next! (fn [_ms f] (f))}
       #(vreset! done %))
      (is (= 2 @calls))
      (is (true? (:ok? @done)))
      (is (= 5 (get @emitted "seq"))))))

(deftest fetch-directory-descriptor-http-fallback-test
  (testing "sequentially tries URLs then falls back to local file"
    (let [visited (volatile! [])
          res (volatile! nil)
          valid-desc-json "{\"pubkey\":\"abc\",\"nickname\":\"alice\"}"]
      (ln-shared/fetch-directory-descriptor-http-fallback!
       "bitecho.org" "alice" {:network-uri "bitecho.org"}
       {:http-get-string! (fn [url _timeout cb]
                            (vswap! visited conj url)
                            (cb (when (str/ends-with? url "/directory/alice.json")
                                  valid-desc-json)))
        :read-local-file (fn [_nick] nil)}
       #(vreset! res %))
      (is (= ["https://bitecho.org/directory/v1/bitecho.org/alice"
              "https://bitecho.org/directory/alice.json"]
             @visited))
      (is (map? @res)))

    (let [local-res (volatile! nil)]
      (ln-shared/fetch-directory-descriptor-http-fallback!
       "bitecho.org" "bob" {}
       {:http-get-string! (fn [_ _ cb] (cb nil))
        :read-local-file (fn [nick]
                           (when (= nick "bob")
                             "{\"pubkey\":\"def\",\"nickname\":\"bob\"}"))}
       #(vreset! local-res %))
      (is (map? @local-res)))))

(deftest query-statusz-with-validator-test
  (testing "uses validator wire query first and falls back to HTTP with counted diagnostic on failure"
    (let [st (atom {})
          res-wire (volatile! nil)
          res-fallback (volatile! nil)]
      (ln-shared/query-statusz-with-validator!
       st
       {:identity {:pubkey "pk"} :node {:id "n1"} :relay-url "https://ns1.bitecho.org"}
       {:query-validator-statusz! (fn [_id _node _req _opts cb]
                                    (cb {:ok? true :data {:epoch 100}}))
        :http-get-json! (fn [& _] (throw (ex-info "HTTP should not run when wire succeeds" {})))}
       #(vreset! res-wire %))
      (is (true? (:ok? @res-wire)))
      (is (= :wire (:transport @res-wire)))
      (is (= {:epoch 100} (:statusz @res-wire)))

      (ln-shared/query-statusz-with-validator!
       st
       {:identity {:pubkey "pk"} :node {:id "n1"} :relay-url "https://ns1.bitecho.org"}
       {:query-validator-statusz! (fn [_id _node _req _opts cb] (cb nil))
        :http-get-json! (fn [url _timeout cb]
                          (is (= "https://ns1.bitecho.org/statusz" url))
                          (cb {:ok? true :data {"epoch" 101}}))}
       #(vreset! res-fallback %))
      (is (true? (:ok? @res-fallback)))
      (is (= :http (:transport @res-fallback)))
      (is (true? (:fallback? @res-fallback)))
      (is (= 1 (get-in @st [:diagnostics :statusz-http-fallback]))))))

(deftest mirror-envelopes-and-keybox-commit-test
  (testing "mirror-envelopes-to-relay! skips :p2p-direct? and counts failed mirrors (Rule 5)"
    (let [st (atom {})
          conn (atom {:transport :datachannel})
          submitted (volatile! [])
          done (volatile! nil)]
      (ln-shared/mirror-envelopes-to-relay!
       "https://ns1.bitecho.org/relay/v1"
       conn
       st
       [{:id 1 :p2p-direct? true}
        {:id 2}
        {:id 3}]
       (fn [_rurl env _opts cb]
         (vswap! submitted conj (:id env))
         (cb (if (= 2 (:id env)) {:ok true} {:ok false :error "denied"})))
       #(vreset! done %))
      (is (= [2 3] @submitted))
      (is (true? @done))
      (is (= 1 (get-in @st [:diagnostics :relay-mirror-failed])))))

  (testing "extract-unlocked-kem-member-keys prefers live-kem-keys-atom and trusted-root-boot-error-payload formats cleanly"
    (let [live (atom {:kem-member-keys {:k 2}})]
      (is (= {:k 2} (ln-shared/extract-unlocked-kem-member-keys {:live-kem-keys-atom live :kem-member-keys {:k 1}})))
      (is (= {:k 1} (ln-shared/extract-unlocked-kem-member-keys {:kem-member-keys {:k 1}})))
      (is (= {"ok" false
              "event" "diagnose"
              "reason" "trusted-root-manifest-unavailable"
              "lkg_recovery_action" "fail-closed"
              "lkg_available" false}
             (ln-shared/trusted-root-boot-error-payload :trusted-root-manifest-unavailable {})))))

  (testing "execute-structured-devops-plan! redacts secrets in output and error detail"
    (let [ok-res (ln-shared/execute-structured-devops-plan!
                  {:enable-peer-devops-admin? true}
                  :statusz {} "req-1" "idem-1"
                  (fn [_plan] {:ok? true :output "Bearer supersecret-token-12345"}))
          err-res (ln-shared/execute-structured-devops-plan!
                   {:enable-peer-devops-admin? true}
                   :statusz {} "req-2" "idem-2"
                   (fn [_plan] (throw (ex-info "Bearer supersecret-token-12345" {}))))]
      (when (:ok? ok-res)
        (is (= (peer-rpc/redact-string-secrets "Bearer supersecret-token-12345")
               (:output ok-res))))
      (is (false? (:ok? err-res)))
      (when (:detail err-res)
        (is (not (str/includes? (:detail err-res) "supersecret-token-12345")))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

(defspec ^{:doc "read-existing-lock-holder prefers lock-info pid/token and falls back to ctrl-info pid."}
  prop-read-existing-lock-holder-invariants
  50
  (prop/for-all [lock-pid (gen/one-of [(gen/return nil) (gen/choose 1 999999)])
                 ctrl-pid (gen/one-of [(gen/return nil) (gen/choose 1 999999)])
                 tok (gen/one-of [(gen/return nil) gen/string-alphanumeric])
                 ts (gen/one-of [(gen/return nil) (gen/choose 1000 9999999)])]
                (let [lock-info (when (or lock-pid tok ts)
                                  (cond-> {}
                                    lock-pid (assoc :pid lock-pid)
                                    tok (assoc :token tok)
                                    ts (assoc :timestamp-ms ts)))
                      ctrl-info (when ctrl-pid {"pid" ctrl-pid})
                      res (ln-shared/read-existing-lock-holder lock-info ctrl-info)
                      expected-pid (or lock-pid ctrl-pid)]
                  (if (or (map? lock-info) (some? expected-pid))
                    (and (= expected-pid (:pid res))
                         (= (when (map? lock-info) (:token lock-info)) (:token res))
                         (= (when (map? lock-info) (:timestamp-ms lock-info)) (:timestamp-ms res)))
                    (nil? res)))))

(defspec ^{:doc "acquire-serve-lock! activates leader on free lock, reclaims dead stale lock, and rejects live duplicate."}
  prop-acquire-serve-lock-lifecycle-invariants
  50
  (prop/for-all [my-pid (gen/choose 100 50000)
                 other-pid (gen/choose 50001 99999)
                 scenario (gen/elements [:free :stale-dead :live-duplicate :live-ctrl-fallback])
                 dup-err (gen/elements ["duplicate-instance" "already-running"])]
                (let [lock-cell (volatile! (case scenario
                                             :free nil
                                             :stale-dead {:pid other-pid :token "old" :timestamp-ms 100}
                                             :live-duplicate {:pid other-pid :token "live" :timestamp-ms 200}
                                             :live-ctrl-fallback nil))
                      ctrl-info (when (= scenario :live-ctrl-fallback) {"pid" other-pid})
                      alive-pids (case scenario
                                   (:live-duplicate :live-ctrl-fallback) #{other-pid}
                                   #{})
                      res (ln-shared/acquire-serve-lock!
                           "/tmp/sd"
                           {:current-pid my-pid
                            :token "tok-self"
                            :timestamp-ms 1000
                            :runtime "test"
                            :duplicate-error dup-err
                            :pid-alive-fn #(contains? alive-pids %)}
                           {:ensure-dir! (fn [_] nil)
                            :lock-path (fn [d] (str d "/serve.lock"))
                            :ctrl-path (fn [d] (str d "/control.json"))
                            :exists? (fn [p]
                                       (if (str/ends-with? p "serve.lock")
                                         (some? @lock-cell)
                                         (some? ctrl-info)))
                            :read-lock-holder (fn [_ _]
                                                (ln-shared/read-existing-lock-holder @lock-cell ctrl-info))
                            :write-exclusive! (fn [_ payload]
                                                (if (some? @lock-cell)
                                                  :exists
                                                  (do (vreset! lock-cell payload) :created)))
                            :delete-file! (fn [_] (vreset! lock-cell nil) true)})]
                  (case scenario
                    :free
                    (and (true? (:ok? res))
                         (false? (:reclaimed-stale-lock? res))
                         (= my-pid (:locked-pid res))
                         (= my-pid (:pid @lock-cell)))

                    :stale-dead
                    (and (true? (:ok? res))
                         (true? (:reclaimed-stale-lock? res))
                         (= other-pid (:stale-pid res))
                         (= my-pid (:pid @lock-cell)))

                    (:live-duplicate :live-ctrl-fallback)
                    (and (false? (:ok? res))
                         (= dup-err (:error res))
                         (= other-pid (:locked-pid res))
                         (= my-pid (:attempted-pid res))
                         (some? (:diagnose res)))))))

(defspec ^{:doc "release-serve-lock! deletes only when on-disk pid and token match expected owner."}
  prop-release-serve-lock-owner-guard
  50
  (prop/for-all [owner-pid (gen/choose 1 10000)
                 exp-pid (gen/one-of [(gen/return nil) (gen/return 1) (gen/choose 1 10000)])
                 owner-tok (gen/elements ["t1" "t2"])
                 exp-tok (gen/elements [nil "t1" "t2"])]
                (let [deleted? (volatile! false)
                      should-del? (and (or (nil? exp-pid) (= (long exp-pid) (long owner-pid)))
                                       (or (nil? exp-tok) (= exp-tok owner-tok)))]
                  (ln-shared/release-serve-lock!
                   "/tmp/sd" exp-pid exp-tok
                   {:lock-path (fn [d] (str d "/serve.lock"))
                    :exists? (fn [_] true)
                    :read-edn (fn [_] {:pid owner-pid :token owner-tok})
                    :delete-file! (fn [_] (vreset! deleted? true) true)})
                  (= should-del? @deleted?))))

(defspec ^{:doc "probe-stun-srflx! retries servers in order, stops on first ok, and counts :stun-gather-failed when all fail."}
  prop-probe-stun-srflx-retry-and-diagnose
  40
  (prop/for-all [outcomes (gen/vector (gen/elements [:ok :fail]) 0 6)]
                (let [servers (mapv (fn [i] {:host (str "stun" i ".test") :port (+ 3478 i)})
                                    (range (count outcomes)))
                      probed (volatile! [])
                      diags (volatile! [])
                      result (volatile! nil)
                      first-ok (first (keep-indexed (fn [i o] (when (= o :ok) i)) outcomes))]
                  (ln-shared/probe-stun-srflx!
                   servers
                   {:timeout-ms 250}
                   {:probe-one! (fn [{:keys [host port]} _timeout cb]
                                  (let [idx (count @probed)]
                                    (vswap! probed conj host)
                                    (if (= :ok (nth outcomes idx))
                                      (cb {:ok? true :ip "198.51.100.7" :port 55555 :server {:host host :port port}})
                                      (cb {:ok? false :error :stun-timeout}))))
                    :on-all-failed! (fn [n] (vswap! diags conj n))}
                   #(vreset! result %))
                  (cond
                    (empty? outcomes)
                    (and (= {:ok? false :error :no-stun-servers} @result)
                         (empty? @probed)
                         (empty? @diags))

                    (some? first-ok)
                    (and (true? (:ok? @result))
                         (= (inc first-ok) (count @probed))
                         (empty? @diags))

                    :else
                    (and (= {:ok? false :error :stun-gather-failed} @result)
                         (= (count outcomes) (count @probed))
                         (= [(count outcomes)] @diags))))))

(defspec ^{:doc "run-light-node-cli! dispatches every CLI mode to its exact handler."}
  prop-run-light-node-cli-dispatch
  40
  (prop/for-all [mode (gen/elements [:invalid-cli-flags :help :mcp :daemon :ctl :serve :wait-event :one-shot])]
                (let [called (volatile! nil)
                      parsed (case mode
                               :invalid-cli-flags {:mode :invalid-cli-flags :cli-flag-error {"ok" false "error" "unknown-cli-flag"}}
                               :help {:mode :help :help-verb nil}
                               {:mode mode :flag :ok})
                      res (ln-shared/run-light-node-cli!
                           ["--dummy"]
                           {:parse-args (fn [_] parsed)
                            :on-invalid-flags (fn [err] (vreset! called [:invalid err]) err)
                            :on-help (fn [help-resp] (vreset! called [:help (boolean (get help-resp "ok"))]) help-resp)
                            :mcp (fn [p] (vreset! called [:mcp (:mode p)]) :mcp-ok)
                            :daemon (fn [p] (vreset! called [:daemon (:mode p)]) :daemon-ok)
                            :ctl (fn [p] (vreset! called [:ctl (:mode p)]) :ctl-ok)
                            :serve (fn [p] (vreset! called [:serve (:mode p)]) :serve-ok)
                            :wait-event (fn [p] (vreset! called [:wait-event (:mode p)]) :wait-ok)
                            :one-shot (fn [p] (vreset! called [:one-shot (:mode p)]) :oneshot-ok)})]
                  (case mode
                    :invalid-cli-flags (and (= :invalid (first @called)) (false? (get res "ok")))
                    :help (and (= :help (first @called)) (true? (get res "ok")))
                    (= [mode mode] @called)))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest dial-validator-oneshot-dc-lifecycle-test
  (testing "starts TCP vs UDP transport, sets max message size, closes node on settle, and handles start exception"
    (let [events (volatile! [])
          res-tcp (volatile! nil)
          res-err (volatile! nil)]
      (ln-shared/dial-validator-oneshot-dc!
       {:pubkey "pk"} {:ip "127.0.0.1" :agent-port 5010} {:transport :tcp :timeout-ms 100}
       {:build-node-config (fn [_ _ _] {:cfg true})
        :create-node (fn [_] {:id :n1})
        :build-remote-sdp (fn [_ _] "v=0")
        :make-callbacks (fn [_node settle!] {:on-open #(settle! {:ok? true :epoch 9})})
        :start-tcp! (fn [_ _ cbs] (vswap! events conj :start-tcp) ((:on-open cbs)))
        :start-udp! (fn [_ _ _] (vswap! events conj :start-udp))
        :set-max-message-size! (fn [_] (vswap! events conj :max-msg))
        :close! (fn [n] (vswap! events conj [:close (:id n)]))
        :schedule-timeout! (fn [_ms _f] :tid-1)
        :clear-timeout! (fn [tid] (vswap! events conj [:clear tid]))}
       #(vreset! res-tcp %))
      (is (= {:ok? true :epoch 9} @res-tcp))
      (is (some #{:start-tcp} @events))
      (is (some #{[:close :n1]} @events))
      (is (some #{[:clear :tid-1]} @events))

      (ln-shared/dial-validator-oneshot-dc!
       {:pubkey "pk"} {:ip "127.0.0.1" :agent-port 5010} {:transport :datachannel :timeout-ms 100}
       {:build-node-config (fn [_ _ _] {:cfg true})
        :create-node (fn [_] {:id :n2})
        :build-remote-sdp (fn [_ _] "v=0")
        :make-callbacks (fn [_ _] {})
        :start-tcp! (fn [& _] nil)
        :start-udp! (fn [& _] (throw (ex-info "udp-boom" {})))
        :set-max-message-size! (fn [_] nil)
        :close! (fn [_] nil)
        :schedule-timeout! (fn [_ _] nil)
        :clear-timeout! (fn [_] nil)}
       #(vreset! res-err %))
      (is (nil? @res-err)))))

(deftest read-verified-disk-cache-blob-and-storage-telemetry-test
  (testing "read-verified-disk-cache-blob verifies SHA-256 == cid and rejects corrupt bytes"
    (let [payload (fressian/utf8->bytes "wave25b-verified-blob")
          valid-cid (data/compute-cid payload)
          corrupt (fressian/utf8->bytes "tampered-bytes")
          ok-res (ln-shared/read-verified-disk-cache-blob
                  "/sd" valid-cid
                  {:join-blob-path (fn [d s c] (str d "/cache/blobs/" s "/" c))
                   :exists? (fn [_] true)
                   :read-bytes! (fn [_] payload)})
          bad-res (ln-shared/read-verified-disk-cache-blob
                   "/sd" valid-cid
                   {:join-blob-path (fn [d s c] (str d "/cache/blobs/" s "/" c))
                    :exists? (fn [_] true)
                    :read-bytes! (fn [_] corrupt)})]
      (is (true? (:ok? ok-res)))
      (is (= valid-cid (:cid ok-res)))
      (is (false? (:ok? bad-res)))))

  (testing "build-base-storage-telemetry produces canonical :storage, :latency, :os, and :binary-sha256"
    (let [ctx (ln-shared/build-base-storage-telemetry
               {:state-bytes 1234
                :cache-budget-bytes 4096
                :events-log-bytes 50
                :events-log-max-bytes 1000
                :state-save-ms [1 2]
                :ctl-ms [3]
                :event-loop-lag-ms [4]
                :os-threshold-state {:active {:fd-high false}}}
               {:disk-idx-bytes 88
                :host-free-bytes 99999
                :os-fd {:open-fds 12}
                :binary-sha256 "abcd1234"})]
      (is (= 1234 (get-in ctx [:storage :state-bytes])))
      (is (= 88 (get-in ctx [:storage :cache-index-bytes])))
      (is (= 99999 (get-in ctx [:storage :host-free-disk-bytes])))
      (is (= [1 2] (get-in ctx [:latency :state-save-ms])))
      (is (= {:fd-high false} (get-in ctx [:os :thresholds])))
      (is (= "abcd1234" (:binary-sha256 ctx)))))

  (testing "fetch-inband-chain-state-quorum! handles empty bootstrap nodes and custom fetcher"
    (let [res-empty (volatile! nil)
          res-fetch (volatile! nil)]
      (ln-shared/fetch-inband-chain-state-quorum!
       {:pubkey-hex "pk"} {:nodes {}} "pk" nil {}
       {:gen-nonce! (constantly "n1") :query-all-nodes! (fn [_ _ _ _ _ cb] (cb []))}
       #(vreset! res-empty %))
      (is (false? (:ok? @res-empty)))
      (is (= "empty-bootstrap-nodes" (:error @res-empty)))
      (ln-shared/fetch-inband-chain-state-quorum!
       {:pubkey-hex "pk"} {:nodes {"n1" {:id "n1"}}} "pk" nil
       {:inband-snapshot-fetcher (fn [_] [])}
       {:gen-nonce! (constantly "n1") :query-all-nodes! (fn [_ _ _ _ _ cb] (cb []))}
       #(vreset! res-fetch %))
      (is (map? @res-fetch)))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

(defspec ^{:doc "validate-ctl-http-request enforces Bearer auth before /ctl POST routing."}
  prop-validate-ctl-http-request-auth-and-routing 50
  (prop/for-all [token (gen/not-empty gen/string-alphanumeric)
                 auth-ok? gen/boolean
                 method (gen/elements ["POST" "GET" "PUT" "DELETE"])
                 path (gen/elements ["/ctl" "/healthz" "/" "/ctl/extra"])]
                (let [auth-hdr (if auth-ok? (str "Bearer " token) (str "Bearer wrong-" token))
                      res (ln-shared/validate-ctl-http-request
                           {:method method :path path :auth-hdr auth-hdr :expected-token token})]
                  (cond
                    (not auth-ok?)
                    (and (false? (:ok? res)) (= 401 (:status res)) (= "unauthorized" (get-in res [:body "error"])))

                    (and (= method "POST") (= path "/ctl"))
                    (true? (:ok? res))

                    :else
                    (and (false? (:ok? res)) (= 404 (:status res)) (= "not-found" (get-in res [:body "error"])))))))

(defspec ^{:doc "parse-ctl-wait-request and ctl-wait-has-matching-event? consistently evaluate filters and peek."}
  prop-parse-ctl-wait-request-and-matching 40
  (prop/for-all [peek-val (gen/elements [nil false true "true"])
                 cursor (gen/one-of [(gen/return nil) (gen/choose 0 10)])
                 min-seq (gen/one-of [(gen/return nil) (gen/choose 1 10)])
                 sub (gen/elements [nil "devnet.bitecho.org" "chat/team"])]
                (let [cmd (cond-> {"cmd" "wait"}
                            (some? peek-val) (assoc "peek" peek-val)
                            (some? cursor) (assoc "cursor" cursor)
                            (some? min-seq) (assoc "min_seq" min-seq)
                            (some? sub) (assoc "subnet_id" sub))
                      parsed (ln-shared/parse-ctl-wait-request cmd)
                      empty-st {:event-queue [] :event-history []}
                      match-st {:event-queue [{"event" "broadcast-received"
                                               "event_id" 50
                                               "seq" 50
                                               "subnet_id" (or sub "devnet.bitecho.org")}]
                                :event-history [{"event" "broadcast-received"
                                                 "event_id" 50
                                                 "seq" 50
                                                 "subnet_id" (or sub "devnet.bitecho.org")}]}]
                  (and (= (or (true? peek-val) (= peek-val "true")) (:peek? parsed))
                       (pos? (:timeout-ms parsed))
                       (false? (ln-shared/ctl-wait-has-matching-event? empty-st parsed))
                       (true? (ln-shared/ctl-wait-has-matching-event? match-st parsed))))))

(defspec ^{:doc "p2p-https-probe-ok? and p2p-https-loopback-fallback-url handle remote vs loopback hosts."}
  prop-p2p-https-probe-and-loopback-fallback 40
  (prop/for-all [ok-shape (gen/elements [:ok-str :ok-kw :msgs-str :msgs-kw :bad-nil :bad-false])
                 host (gen/elements ["127.0.0.1" "localhost" "::1" "peer.example.org" "198.51.100.10"])]
                (let [resp (case ok-shape
                             :ok-str {"ok" true}
                             :ok-kw {:ok true}
                             :msgs-str {"messages" []}
                             :msgs-kw {:messages []}
                             :bad-nil nil
                             :bad-false {"ok" false})
                      expected-ok? (contains? #{:ok-str :ok-kw :msgs-str :msgs-kw} ok-shape)
                      initial-url (str "https://" host ":18080/relay/v1")
                      fb (ln-shared/p2p-https-loopback-fallback-url initial-url host)
                      is-loopback? (contains? #{"127.0.0.1" "localhost" "::1"} (str/lower-case host))]
                  (and (= expected-ok? (ln-shared/p2p-https-probe-ok? resp))
                       (if is-loopback?
                         (nil? fb)
                         (= "http://127.0.0.1:18080" fb))))))

(defspec ^{:doc "write-cache-blob-sync!, save-cache-index-sync!, and delete-cache-blob-sync! preserve CID idempotency."}
  prop-write-save-delete-cache-sync-roundtrip 30
  (prop/for-all [payload (gen/not-empty gen/string-alphanumeric)]
                (let [bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid bs)
                      store (volatile! {})
                      writes (volatile! 0)
                      io {:join-blob-path (fn [sd shard norm] (str sd "/cache/blobs/" shard "/" norm))
                          :join-index-path (fn [sd] (str sd "/cache/index.fressian"))
                          :exists? #(contains? @store %)
                          :file-size #(let [v (get @store %)] (if v (fressian/count-bytes v) 0))
                          :read-bytes! #(get @store %)
                          :write-atomic! (fn [p data-bs]
                                           (vswap! writes inc)
                                           (vswap! store assoc p data-bs))
                          :delete-file! (fn [p]
                                          (if (contains? @store p)
                                            (do (vswap! store dissoc p) true)
                                            false))}
                      w1 (ln-shared/write-cache-blob-sync! "/tmp/s" cid bs io)
                      w2 (ln-shared/write-cache-blob-sync! "/tmp/s" cid bs io)
                      idx-res (ln-shared/save-cache-index-sync! "/tmp/s" {:entries {cid {:size (fressian/count-bytes bs)}}} io)
                      del-res (ln-shared/delete-cache-blob-sync! "/tmp/s" cid io)]
                  (and (true? (:ok? w1))
                       (false? (:skipped? w1))
                       (true? (:ok? w2))
                       (true? (:skipped? w2))
                       (= 2 @writes)
                       (true? (:ok? idx-res))
                       (pos? (:bytes idx-res))
                       (true? (:deleted? del-res))
                       (not (contains? @store (:path w1)))))))

(defspec ^{:doc "save-light-state-sync! refuses to clobber deferred migration state and counts diagnostic."}
  prop-save-light-state-sync-deferred-vs-write 30
  (prop/for-all [deferred? gen/boolean
                 epoch (gen/choose 1 1000)]
                (let [deferred-count (volatile! 0)
                      written (volatile! nil)
                      st {:epoch epoch :migration-deferred? deferred?}
                      res (ln-shared/save-light-state-sync!
                           "/tmp/state.fressian" st
                           {:on-deferred! #(vswap! deferred-count inc)
                            :write-atomic! (fn [p bs] (vreset! written {:path p :bytes bs}))})]
                  (if deferred?
                    (and (false? res) (= 1 @deferred-count) (nil? @written))
                    (and (true? res) (= 0 @deferred-count) (some? (:bytes @written)))))))

(defspec ^{:doc "read-new-cmd-file-lines! tracks offsets, truncation reset, and complete newline-delimited lines."}
  prop-read-new-cmd-file-lines-offset-and-newlines 40
  (prop/for-all [lines (gen/vector (gen/not-empty gen/string-alphanumeric) 1 5)
                 trailing-partial (gen/elements ["" "{\"partial\":"])]
                (let [content (str (str/join "\n" lines) "\n" trailing-partial)
                      bs (fressian/utf8->bytes content)
                      len (fressian/count-bytes bs)
                      io {:exists? (constantly true)
                          :file-size (constantly len)
                          :read-chunk! (fn [_p off rem-len]
                                         (let [slice-str (subs content off (+ off rem-len))
                                               slice-bs (fressian/utf8->bytes slice-str)]
                                           {:read-n (fressian/count-bytes slice-bs)
                                            :byte-at (fn [idx] #?(:clj (aget ^bytes slice-bs idx) :cljs (aget slice-bs idx)))
                                            :slice-utf8 (fn [a b] (subs slice-str a b))
                                            :utf8-len (fn [s] (fressian/count-bytes (fressian/utf8->bytes s)))}))}
                      r1 (ln-shared/read-new-cmd-file-lines! "/tmp/cmds.jsonl" 0 io)
                      r-trunc (ln-shared/read-new-cmd-file-lines! "/tmp/cmds.jsonl" (+ len 50) io)]
                  (and (= lines (:lines r1))
                       (= (- len (count trailing-partial)) (:next-offset r1))
                       (= lines (:lines r-trunc))))))

;; =============================================================================
;; 2. Deterministic Contract Tests
;; =============================================================================

(deftest control-json-and-wait-loops-contract-test
  (testing "build-control-json-info produces canonical control.json map"
    (is (= {"port" 5020 "token" "tok" "pid" 1234 "events_out" "/tmp/events.jsonl"}
           (ln-shared/build-control-json-info 5020 "tok" 1234 "/tmp/events.jsonl")))
    (is (= 0 (get (ln-shared/build-control-json-info 5020 "tok" nil nil) "pid"))))

  (testing "run-ctl-wait-async! short-circuits on peek and matches queued event"
    (let [sa (atom {:event-queue [{"event" "broadcast-received" "seq" 1}]})
          out (volatile! nil)]
      (ln-shared/run-ctl-wait-async!
       {"cmd" "wait" "peek" true} sa
       {:exec-cmd! (fn [_ cb] (cb {"ok" true "peeked" true}))
        :schedule-next! (fn [_ f] (f))}
       #(vreset! out %))
      (is (= {"ok" true "peeked" true} @out)))
    (let [sa (atom {:event-queue [{"event" "broadcast-received" "seq" 2}]})
          out (volatile! nil)]
      (ln-shared/run-ctl-wait-async!
       {"cmd" "wait" "timeout_ms" 200} sa
       {:exec-cmd! (fn [_ cb] (cb {"ok" true "matched" true}))
        :schedule-next! (fn [_ f] (f))}
       #(vreset! out %))
      (is (= {"ok" true "matched" true} @out))))

  (testing "run-ctl-wait-sync! aborts cleanly when daemon-running? becomes false"
    (let [sa (atom {:event-queue []})
          running? (atom false)
          res (ln-shared/run-ctl-wait-sync!
               {"cmd" "wait" "timeout_ms" 500}
               sa
               {:try-pop-ready! (fn [_] nil)
                :exec-cmd! (fn [_] {"ok" true "timed_out" true})
                :daemon-running? #(deref running?)
                :sleep! (fn [_] nil)})]
      (is (= {"ok" false "error" "daemon-shutting-down"} res)))))

(deftest p2p-https-poll-dc-handlers-and-ingress-listeners-test
  (testing "ingest-p2p-https-poll-batch! advances seq cursors and skips malformed hex safely"
    (let [sa (atom {:pubkey "pk-local"})
          ingested (volatile! 0)
          res (ln-shared/ingest-p2p-https-poll-batch!
               sa
               {"messages" [{"relay_seq" 7 "envelope_hex" "not-valid-hex"}]
                "broadcasts" []
                "last_broadcast_seq" 19}
               "https://ns1.bitecho.org/relay/v1"
               nil
               (fn [_] nil)
               (fn [& _] nil)
               (atom {})
               (atom {})
               3 10
               (fn [_] (throw (ex-info "bad-hex" {})))
               #(vswap! ingested inc))]
      (is (= 7 (:since-mseq res)))
      (is (= 19 (:since-bseq res)))
      (is (= 0 @ingested))))

  (testing "make-p2p-dc-peer-handlers wires peer-send! and peer-close!"
    (let [sent (volatile! [])
          closed? (volatile! false)
          ch-id (volatile! 5)
          assigned-gen (atom nil)
          on-close-fired? (atom false)
          handlers (ln-shared/make-p2p-dc-peer-handlers
                    {:state-atom (atom {})
                     :p2p-peers-atom (atom {})
                     :ingress-peers-atom (atom {})
                     :peer-pk "pk-peer"
                     :sid "sid-1"
                     :privkey-bytes nil
                     :emit-event! (fn [_] nil)
                     :send-routed-envelopes! (fn [& _] nil)
                     :cand {:host "127.0.0.1" :port 5011 :transport :tcp}
                     :dial-info {}
                     :normalize-fingerprint identity
                     :proxy-url nil
                     :client-node {:node :stub}
                     :get-channel-id #(deref ch-id)
                     :assigned-gen assigned-gen
                     :on-close-fired? on-close-fired?
                     :bytes-pred fressian/bytes?
                     :api-send! (fn [_ payload cid] (vswap! sent conj [cid payload]))
                     :api-close! (fn [_] (vreset! closed? true))})]
      (is (true? ((:peer-send! handlers) (fressian/utf8->bytes "ping"))))
      (is (= 1 (count @sent)))
      ((:peer-close! handlers))
      (is (true? @closed?))))

  (testing "start-p2p-ingress-listeners! records UDP bind failure diagnostic without dropping TCP listener"
    (let [udp-errs (volatile! [])
          stopped (volatile! [])
          res (ln-shared/start-p2p-ingress-listeners!
               {:cert-data {:fp "ab"} :ice-creds {:ufrag "u" :pwd "p"}}
               {:p2p-peers-atom (atom {})}
               5011 5012 (atom {}) (atom {:order []})
               (fn [_] nil)
               {:listen-tcp! (fn [opts _] {:kind :tcp :port (:port opts)})
                :listen-udp! (fn [_ _] (throw (ex-info "udp-bind-busy" {})))
                :on-udp-error! (fn [e] (vswap! udp-errs conj (ex-message e)))
                :close! (fn [l] (vswap! stopped conj (:kind l)))})]
      (is (= 5011 (:tcp-port res)))
      (is (= 5012 (:udp-port res)))
      (is (some? (:listener res)))
      (is (nil? (:udp-listener res)))
      (is (= ["udp-bind-busy"] @udp-errs))
      ((:stop! res))
      (is (= [:tcp] @stopped)))))

(deftest decode-and-migrate-light-state-and-keystore-opts-test
  (testing "corrupt bytes emit counted :local-state-corrupt-fallback diagnostic and return nil"
    (let [corrupt (volatile! nil)
          res (ln-shared/decode-and-migrate-light-state!
               "/tmp/state.fressian"
               (fressian/utf8->bytes "not-fressian-bytes")
               {}
               {:on-corrupt! #(vreset! corrupt %)
                :migrate-legacy! (fn [_ st _] {:ok? true :state st})})]
      (is (nil? res))
      (is (= :local-state-corrupt-fallback (:reason @corrupt)))))

  (testing "valid state migrates cleanly and marks :migration-deferred? when migration fails"
    (let [encoded (hub-pers/encode-light-state {:epoch 9 :pubkey "pk1"})
          ok-st (ln-shared/decode-and-migrate-light-state!
                 "/tmp/state.fressian" encoded {}
                 {:on-corrupt! (fn [_] (throw (ex-info "unexpected" {})))
                  :migrate-legacy! (fn [_ st _] {:ok? true :state (assoc st :migration-deferred? true)})})
          def-st (ln-shared/decode-and-migrate-light-state!
                  "/tmp/state.fressian" encoded {}
                  {:on-corrupt! (fn [_] (throw (ex-info "unexpected" {})))
                   :migrate-legacy! (fn [_ st _] {:ok? false :state st})})]
      (is (= 9 (:epoch ok-st)))
      (is (not (contains? ok-st :migration-deferred?)))
      (is (true? (:migration-deferred? def-st)))
      (is (= 1 (get-in def-st [:diagnostics :migration-insufficient-disk-space])))))

  (testing "normalize-keystore-opts maps passphrase, file aliases, and kdf-iterations"
    (is (= {:passphrase "pw" :passphrase-file "/tmp/k" :kdf-iterations 200000}
           (ln-shared/normalize-keystore-opts
            {:passphrase "pw" :keystore-passphrase-file "/tmp/k" :kdf-iterations 200000})))
    (is (= {:passphrase-file "/tmp/p2"}
           (ln-shared/normalize-keystore-opts
            {:keystore-passphrase-file "/tmp/p1" :passphrase-file "/tmp/p2"})))))

(deftest handle-artifact-chunked-put-and-get-contract-test
  (testing "handle-artifact-put-chunked! fails closed on missing file and missing relay"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          out1 (volatile! nil)
          out2 (volatile! nil)]
      (ln-shared/handle-artifact-put-chunked!
       {"file" "/nonexistent"} sa {} "https://ns1.bitecho.org/relay/v1"
       {:file-info (constantly {:exists? false})}
       #(vreset! out1 %))
      (is (= "missing-file" (get-in @out1 [:response "error"])))
      (ln-shared/handle-artifact-put-chunked!
       {"file" "/tmp/a.bin"} sa {} nil
       {:file-info (constantly {:exists? true :total-bytes 4 :basename "a.bin"})}
       #(vreset! out2 %))
      (is (= "no-relay-configured" (get-in @out2 [:response "error"])))))

  (testing "handle-artifact-get-chunked! rejects missing relay, conflicting targets, and missing targets"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          o1 (volatile! nil)
          o2 (volatile! nil)
          o3 (volatile! nil)]
      (ln-shared/handle-artifact-get-chunked!
       {"cid" (apply str (repeat 64 "a"))} sa {} nil {} #(vreset! o1 %))
      (is (= "no-relay-configured" (get-in @o1 [:response "error"])))
      (ln-shared/handle-artifact-get-chunked!
       {"cid" (apply str (repeat 64 "a")) "path" "x/y"} sa {} "https://ns1.bitecho.org/relay/v1" {} #(vreset! o2 %))
      (is (= "conflicting-artifact-targets" (get-in @o2 [:response "error"])))
      (ln-shared/handle-artifact-get-chunked!
       {} sa {} "https://ns1.bitecho.org/relay/v1" {} #(vreset! o3 %))
      (is (= "missing-cid-or-path" (get-in @o3 [:response "error"]))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

(defspec ^{:doc "extract-cmd-passphrase-opts resolves passphrase and file aliases with cmd-map taking precedence over opts."}
  prop-extract-cmd-passphrase-opts-precedence 50
  (prop/for-all [cmd-pw (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])
                 opt-pw (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])
                 file-key (gen/elements ["keystore_passphrase_file" "keystore-passphrase-file" "passphrase_file" "passphrase-file"])
                 cmd-file (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])
                 opt-file (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])]
                (let [cmd-map (cond-> {}
                                cmd-pw (assoc "passphrase" cmd-pw)
                                cmd-file (assoc file-key cmd-file))
                      opts (cond-> {}
                             opt-pw (assoc :passphrase opt-pw)
                             opt-file (assoc :keystore-passphrase-file opt-file))
                      res (ln-shared/extract-cmd-passphrase-opts cmd-map opts)]
                  (and (= (or cmd-pw opt-pw) (:passphrase res))
                       (= (or cmd-file opt-file) (:passphrase-file res))))))

(defspec ^{:doc "parse-positive-kem-seq accepts positive integers/numeric strings, returns nil on nil, and :invalid otherwise."}
  prop-parse-positive-kem-seq-invariants 50
  (prop/for-all [kind (gen/elements [:nil :pos-int :pos-str :zero :neg-int :bad-str])
                 n (gen/choose 1 100000)]
                (let [raw (case kind
                            :nil nil
                            :pos-int n
                            :pos-str (str " " n " ")
                            :zero 0
                            :neg-int (- n)
                            :bad-str (str "bad-" n))
                      res (ln-shared/parse-positive-kem-seq raw)]
                  (case kind
                    :nil (nil? res)
                    (:pos-int :pos-str) (= (long n) res)
                    (= :invalid res)))))

(defspec ^{:doc "hydrate-pointer-readthrough! verifies fetched artifact-cid bytes fail-closed and counts CID mismatches."}
  prop-hydrate-pointer-readthrough-artifact-cid-verify 40
  (prop/for-all [payload (gen/not-empty gen/string-alphanumeric)
                 tamper? gen/boolean]
                (let [bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid bs)
                      served (if tamper? (fressian/utf8->bytes (str payload "-tampered")) bs)
                      sa (atom {:subnet-id "devnet.bitecho.org"})
                      out (volatile! nil)]
                  (ln-shared/hydrate-pointer-readthrough!
                   sa "artifact-get" {"cmd" "artifact-get" "cid" cid} ["https://ns1.bitecho.org/relay/v1"]
                   {:url-encode identity
                    :get-bytes! (fn [_url _path _sub _timeout cb] (cb {:ok? true :bytes served}))
                    :get-string! (fn [_url _path _sub _timeout cb] (cb nil))
                    :parse-json (fn [_] nil)}
                   #(vreset! out %))
                  (if tamper?
                    (and (nil? (get-in @out [:artifact-blobs cid]))
                         (= 1 (get-in @out [:diagnostics :remote-blob-cid-mismatch])))
                    (and (some? (get-in @out [:artifact-blobs cid]))
                         (nil? (get-in @out [:diagnostics :remote-blob-cid-mismatch])))))))

(defn- make-capability-publish-fixture
  [cap-id]
  (let [kp (crypto/generate-keypair)
        pk-hex (fressian/bytes->hex (:public-key kp))
        sk (:private-key kp)
        st0 (hub-pers/init-light-state {:pubkey pk-hex}
                                       {:subnet-id "bitecho.org/lab-01"
                                        :subscribed-subnets #{"bitecho.org/lab-01"}
                                        :epoch 42})
        pub-res (hub-dispatch/handle-command
                 st0
                 {"cmd" "capability-publish"
                  "subnet_id" "bitecho.org/lab-01"
                  "capability_id" cap-id
                  "capability_type" "storage/blob-pinning"
                  "price_echo" 10
                  "burn_floor" 1
                  "seq" 1}
                 sk)]
    {:state-atom (atom (:state pub-res))
     :pub-res pub-res
     :pubkey-hex pk-hex
     :privkey-bytes sk}))

(defspec ^{:doc "replicate-published-pointer! fails closed on payment/enforce RPC errors without invoking legacy HTTP."}
  prop-replicate-published-pointer-fails-closed-on-rpc-enforce 20
  (prop/for-all [status (gen/elements [402 403 409])
                 rpc-err (gen/elements [:payment-required :spend-dac-denied :unauthorized-pointer-path :pointer-seq-stale])]
                (let [{:keys [state-atom pub-res pubkey-hex privkey-bytes]} (make-capability-publish-fixture "cap-rpc-enforce")
                      legacy-called? (volatile! false)
                      out (volatile! nil)]
                  (ln-shared/replicate-published-pointer!
                   state-atom "capability-publish"
                   (assoc pub-res :blob-auth-identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes})
                   "https://ns1.bitecho.org/relay/v1"
                   {:bytes-pred fressian/bytes?
                    :storage-rpc-put! (fn [_ _ _ _ cb] (cb {:ok? false :status status :rpc-error rpc-err :rpc-res {:ok? false :error rpc-err} :stage :blob}))
                    :post-legacy-blob! (fn [& _] (vreset! legacy-called? true))
                    :post-legacy-pointer! (fn [& _] (vreset! legacy-called? true))}
                   #(vreset! out %))
                  (and (false? @legacy-called?)
                       (false? (:ok? @out))
                       (= status (:status @out))
                       (= (name rpc-err) (:error @out))
                       (= 1 (get-in @state-atom [:diagnostics :remote-pointer-publish-failed]))))))

;; =============================================================================
;; 2. Deterministic Contract Tests
;; =============================================================================

(deftest hydrate-pointer-readthrough-list-and-fallback-contract-test
  (testing "artifact-list readthrough hydrates pointers and skips cleanly when relay list is empty"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          out (volatile! nil)]
      (ln-shared/hydrate-pointer-readthrough!
       sa "artifact-list" {"cmd" "artifact-list" "subnet_id" "bitecho.org/dev"} []
       {:url-encode identity
        :get-string! (fn [& _] (throw (ex-info "should-not-run" {})))
        :get-bytes! (fn [& _] (throw (ex-info "should-not-run" {})))
        :parse-json (fn [_] nil)}
       #(vreset! out %))
      (is (= @sa @out))))

  (testing "replicate-published-pointer! falls back to legacy HTTP with counted diagnostic when credentials absent"
    (let [{:keys [state-atom pub-res]} (make-capability-publish-fixture "cap-legacy")
          out (volatile! nil)]
      (ln-shared/replicate-published-pointer!
       state-atom "capability-publish" pub-res
       "https://ns1.bitecho.org/relay/v1"
       {:bytes-pred fressian/bytes?
        :post-legacy-blob! (fn [_url _bs _hdrs cb] (cb {:status 200 :body "ok"}))
        :post-legacy-pointer! (fn [_url _edn cb] (cb {:status 200 :body "ok"}))}
       #(vreset! out %))
      (is (true? (:ok? @out)))
      (is (= :publish-pointer (:stage @out)))
      (is (= 1 (get-in @state-atom [:diagnostics :capability-publish-legacy-http-fallback]))))))

(deftest rotate-principal-and-kem-keys-guard-contract-test
  (testing "handle-rotate-principal! fails closed on missing passphrase and corrupt existing keystore"
    (let [sa (atom {:epoch 10 :subnet-id "devnet.bitecho.org"})
          out1 (volatile! nil)
          out2 (volatile! nil)]
      (ln-shared/handle-rotate-principal!
       {} sa {:pubkey-hex "pk"} nil {}
       {:resolve-passphrase! (constantly {:passphrase nil :diagnostics []})
        :format-error (fn [detail] {"ok" false "error" "keystore-unlock-failed" "detail" detail})}
       #(vreset! out1 %))
      (is (false? (:ok? @out1)))
      (is (= "missing-passphrase" (get-in @out1 [:response "detail"])))
      (ln-shared/handle-rotate-principal!
       {"passphrase" "secret"} sa {:pubkey-hex "pk"} nil {}
       {:resolve-passphrase! (constantly {:passphrase "secret" :diagnostics []})
        :ensure-enc-file! (constantly "/tmp/keystore.enc.edn")
        :file-exists? (constantly true)
        :read-utf8! (constantly "{:corrupt true}")
        :format-error (fn [detail] {"ok" false "error" "keystore-unlock-failed" "detail" detail})}
       #(vreset! out2 %))
      (is (false? (:ok? @out2)))
      (is (= "existing-keystore-unlock-failed" (get-in @out2 [:response "detail"])))))

  (testing "handle-provision-or-rotate-kem-keys! fails closed on missing keystore, missing passphrase, and bad kem-seq"
    (let [sa (atom {:epoch 10})
          o1 (volatile! nil)
          o2 (volatile! nil)
          o3 (volatile! nil)]
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase "pw" :diagnostics []})
        :enc-file-path (constantly "/tmp/no-ks.edn")
        :file-exists? (constantly false)}
       #(vreset! o1 %))
      (is (= "encrypted-keystore-required" (get-in @o1 [:response "error"])))
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase nil :diagnostics []})
        :enc-file-path (constantly "/tmp/ks.edn")
        :file-exists? (constantly true)}
       #(vreset! o2 %))
      (is (= "keystore-unlock-failed" (get-in @o2 [:response "error"])))
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {"kem_seq" "not-a-num"} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase "pw" :diagnostics []})
        :enc-file-path (constantly "/tmp/ks.edn")
        :file-exists? (constantly true)
        :read-utf8! (constantly "{}")}
       #(vreset! o3 %))
      (is (= "invalid-kem-seq" (get-in @o3 [:response "error"]))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

(def ^:private gen-safe-token
  (gen/fmap (fn [s] (str "id-" s))
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-clj-expr
  (gen/let [a (gen/choose 1 1000)
            b (gen/choose 1 1000)]
    (str "(+ " a " " b ")")))

(defspec ^{:doc "BUG-CLI-REPL-EXPR-FLAG-INVENTORY: ctl repl/rpc/rpc-policy flags (--expr, --allow, --tier, --ttl-ms) validate cleanly and parse exact domain command maps, while typos still fail closed."}
  prop-ctl-repl-rpc-flags-validate-and-parse 50
  (prop/for-all [sid gen-safe-token
                 peer gen-safe-token
                 expr gen-clj-expr
                 req-id gen-safe-token
                 tier (gen/elements ["read" "eval" "admin"])
                 ttl-ms (gen/choose 1000 600000)]
                (let [repl-toks ["--session-id" sid "--peer" peer "--expr" expr "--req-id" req-id]
                      rpc-toks ["--session-id" sid "--op" "sci-eval" "--expr" expr "--req-id" req-id]
                      pol-toks ["--peer" peer "--allow" "sci-eval,status" "--tier" tier "--ttl-ms" (str ttl-ms)]
                      bad-toks ["--session-id" sid "--exprr" expr]
                      v-repl (cli/validate-ctl-flags "repl" repl-toks)
                      v-rpc (cli/validate-ctl-flags "rpc" rpc-toks)
                      v-pol (cli/validate-ctl-flags "rpc-policy" pol-toks)
                      v-bad (cli/validate-ctl-flags "repl" bad-toks)
                      m-repl (cli/build-cmd-map "repl" repl-toks)
                      m-rpc (cli/build-cmd-map "rpc" rpc-toks)
                      m-pol (cli/build-cmd-map "rpc-policy" pol-toks)]
                  (and (:ok? v-repl)
                       (:ok? v-rpc)
                       (:ok? v-pol)
                       (not (:ok? v-bad))
                       (= "repl" (get m-repl "cmd"))
                       (= sid (get m-repl "session_id"))
                       (= peer (get m-repl "peer"))
                       (= expr (get m-repl "expr"))
                       (= req-id (get m-repl "req_id"))
                       (= "rpc" (get m-rpc "cmd"))
                       (= expr (get m-rpc "expr"))
                       (= "rpc-policy" (get m-pol "cmd"))
                       (= "sci-eval,status" (get m-pol "allow"))
                       (= tier (get m-pol "tier"))
                       (= (str ttl-ms) (get m-pol "ttl_ms"))))))

(deftest public-help-repl-rpc-catalog-test
  (testing "Rule 6: public-help-payload exposes --allow, --expr, --tier, --ttl-ms and per-verb help for repl, rpc, rpc-policy"
    (let [root-help (cli/public-help-payload)
          flag-set (set (get root-help "flags"))
          h-repl (cli/public-help-payload "repl")
          h-rpc (cli/public-help-payload "rpc")
          h-pol (cli/public-help-payload "rpc-policy")]
      (doseq [f ["--allow" "--expr" "--tier" "--ttl-ms"]]
        (is (contains? flag-set f) (str "Missing flag in public-help-payload: " f))
        (is (contains? cli/ctl-allowed-flags-set f) (str "Missing flag in ctl-allowed-flags-set: " f)))
      (is (true? (get h-repl "ok")))
      (is (some #(= "--expr" %) (get h-repl "key_flags")))
      (is (true? (get h-rpc "ok")))
      (is (some #(= "--expr" %) (get h-rpc "key_flags")))
      (is (true? (get h-pol "ok")))
      (is (every? (set (get h-pol "key_flags")) ["--allow" "--tier" "--ttl-ms"])))))

(defn- make-oversized-bytes
  [n]
  #?(:clj (byte-array n (byte 1))
     :cljs (let [u (js/Uint8Array. n)] (.fill u 1) u)))

(defspec ^{:doc "Risk 10: valid payloads roundtrip through bounded hub-common/thaw-payload-detailed, while oversized/malformed frames fail closed with counted :diagnose."}
  prop-bounded-thaw-payload-roundtrip-and-bounds 25
  (prop/for-all [k (gen/such-that seq gen/string-alphanumeric)
                 n (gen/large-integer* {:min 0 :max 100000})]
                (let [payload {:type :ping :key k :seq n}
                      wire (hub-common/freeze-payload payload)
                      ok-res (hub-common/thaw-payload-detailed wire)
                      bad-res (hub-common/thaw-payload-detailed (make-oversized-bytes 70000))]
                  (and (true? (:ok? ok-res))
                       (= payload (:value ok-res))
                       (false? (:ok? bad-res))
                       (keyword? (:error bad-res))
                       (= :fx/diagnose (get-in bad-res [:diagnose :fx/type]))))))
