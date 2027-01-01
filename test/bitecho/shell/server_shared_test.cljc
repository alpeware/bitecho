(ns bitecho.shell.server-shared-test
  "Gate G-D3 (Rule 1 Strict TDD): Generative `clojure.test.check` & unit tests for
   cross-platform pure helpers lifted into `bitecho.shell.server-shared` and
   `bitecho.light-node.runtime` during mechanical shell collapse."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.browser-cli :as browser-cli]
            #?(:cljs [bitecho.browser-main :as browser-main])
            [bitecho.browser-ui :as browser-ui]
            [bitecho.cache.core :as cache]
            [bitecho.config.flags :as flags]
            #?(:cljs [bitecho.core.bootstrap-codec :as boot-codec])
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.smtp :as smtp]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            #?(:cljs [bitecho.full-node-main :as full-node-main])
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as light-rt]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.net.relay-pool :as relay-pool]
            #?(:cljs [bitecho.node-main :as node-main])
            [bitecho.observability.core :as obs]
            [bitecho.ops.incident :as incident]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.server-ctx :as rpc-server-ctx]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.driver :as kernel-exec]
            #?(:clj [bitecho.shell.identity :as shell-identity])
            #?(:clj [bitecho.shell.infra :as shell-infra])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.shell.sim :as sim]
            [bitecho.sieve.core :as sieve]
            [bitecho.snapshot.core :as snap]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-rel]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as rpc]
            [bitecho.util.registry :as ureg]
            [bitecho.util.window :as uwin]
            #?(:clj [clojure.data.json :as json])
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            #?(:clj [clojure.java.io :as io])
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.api :as api])
  #?(:clj (:import [java.io File PrintWriter StringWriter]
                   [java.nio.file Files StandardCopyOption]
                   [java.nio.file.attribute FileAttribute])))

;; =============================================================================
;; 1. BIP-081 W2: IShell Host-Handle Registry (Single-Owner Lifecycle)
;; =============================================================================

(def ^:private gen-host-handle-op
  (gen/one-of [(gen/tuple (gen/return :register) (gen/elements [:h1 :h2 :h3 :h4]) gen/small-integer (gen/elements [false true]))
               (gen/tuple (gen/return :remove) (gen/elements [:h1 :h2 :h3 :h4]))
               (gen/tuple (gen/return :close-all))]))

(defspec ^{:fast true :doc "BIP-081 W2: IShell host-handle registry register/get/remove/close-all matches pure model and isolates closer errors."}
  prop-ishell-host-handle-registry-matches-model 50
  (prop/for-all [ops (gen/vector gen-host-handle-op 1 25)]
                (let [sh (sim/create-sim-shell {}) model (atom {})]
                  (every?
                   (fn [[op k val throw?]]
                     (case op
                       :register
                       (do (kernel-exec/register-host-handle! sh k val #(when throw? (throw (ex-info "boom" {:k %}))))
                           (swap! model assoc k val)
                           (and (= val (kernel-exec/get-host-handle sh k))
                                (= (set (keys @model)) (kernel-exec/host-handle-keys sh))))
                       :remove
                       (let [had? (contains? @model k) r (kernel-exec/remove-host-handle! sh k)]
                         (swap! model dissoc k)
                         (and (nil? (kernel-exec/get-host-handle sh k)) (= had? (:removed? r))))
                       :close-all
                       (let [n (count @model) r (kernel-exec/close-all-host-handles! sh)]
                         (reset! model {})
                         (and (= n (+ (:closed r) (count (:errors r)))) (empty? (kernel-exec/host-handle-keys sh))))))
                   ops))))

(deftest ^:fast ishell-host-handle-registry-contract-test
  (let [sh (sim/create-sim-shell {}) closed (atom []) root (atom {:a 1 :b {:c 2}})
        cur (kernel-exec/make-atom-cursor root [:b :c])]
    (kernel-exec/register-host-handle! sh :srv :v1 #(swap! closed conj %))
    (kernel-exec/register-host-handle! sh :srv :v2 #(swap! closed conj %))
    (kernel-exec/register-host-handle! sh :bad :v3 (fn [_] (throw (ex-info "err" {}))))
    (is (and (= [:v1] @closed)
             (= {:closed 1 :errors 1 :keys #{}}
                (let [r (kernel-exec/close-all-host-handles! sh)]
                  {:closed (:closed r) :errors (count (:errors r)) :keys (kernel-exec/host-handle-keys sh)}))
             (= 5 (swap! cur + 3))
             (= {:a 1 :b {:c 5}} @root)))))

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
    (is (and (nil? (server-shared/parse-config-pointer-body "" nil))
             (nil? (server-shared/parse-config-pointer-body "   " nil))
             (= {:seq 7 :config-hash "abc"}
                (server-shared/parse-config-pointer-body
                 "{\"pointer\":{\"seq\":7,\"config-hash\":\"abc\"}}"
                 (fn [_] {:pointer {:seq 7 :config-hash "abc"}})))
             (= {:status 403 :body {:ok false :error "bad-sig"}}
                (server-shared/build-config-stage-response {:ok? false :error :bad-sig}))
             (= {:status 200
                 :body {:ok true :staged true :idempotent false
                        :config_hash "h1" :seq 3 :activate_at_epoch 99}}
                (server-shared/build-config-stage-response
                 {:ok? true :idempotent? false
                  :pointer {:config-hash "h1" :seq 3 :activate-at-epoch 99}})))))
  (testing "build-public-status-snapshot reports healthy/degraded relays deterministically"
    (let [snap (server-shared/build-public-status-snapshot
                {:leader-election {:healthy-nodes #{:ns1}}
                 :data {:pointers {["bitecho.org/infra" "web/app/release"] {:pointer/seq 42}}}}
                {:cluster {:nodes {:ns1 {:http-url "https://ns1.bitecho.org"}
                                   :ns2 {}}}}
                120
                1700000000000)]
      (is (and (= 120 (:finalized_epoch snap))
               (= 42 (:release_seq snap))
               (= 2 (count (:relays snap))))))))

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
      (is (and (= raw (:envelope r-bin))
               (false? (:async-rpc? r-bin))
               (= "aa" (:envelope r-json))))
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
      (is (and (= :relay-poll (:type pev))
               (= 10 (:poll-epoch pev))
               (= 11 (:current-epoch pev))
               (= ["s/a"] (:subnets pev))
               (= :relay-ack (:type aev))
               (not (contains? aev :poll-epoch))
               (not (contains? aev :current-epoch))))
      (is (not (contains? aev :ack-broadcast-seq)))))
  (testing "build-relay-chain-state-response supports both keyword and string keys"
    (let [kw-r (server-shared/build-relay-chain-state-response
                {:pubkey "pk" :snapshots [] :epoch 5 :min-signaling-burn 100 :bootstrap "bitecho.org"})
          str-r (server-shared/build-relay-chain-state-response
                 {:pubkey "pk" :snapshots [] :epoch 5 :min-signaling-burn 100 :bootstrap "bitecho.org"
                  :include-runtime-tip? true :tip-seq 9 :root "r0" :string-keys? true})]
      (is (and (= true (:ok kw-r))
               (= 5 (:epoch kw-r))
               (= true (get str-r "ok"))
               (= 9 (get str-r "tip_seq"))))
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
    (is (and (= :validator (server-shared/resolve-server-node-role {:validator-node {}} {}))
             (= :validator (server-shared/resolve-server-node-role {} {:role :validator}))
             (= :relay (server-shared/resolve-server-node-role {} {}))))
    (let [cfg (server-shared/build-effective-rpc-config
               {} {:paid-reads-enabled? true :datalog-require-paid? true} nil true)]
      (is (and (true? (:paid-reads-enabled? cfg))
               (true? (:datalog-require-paid? cfg))
               (contains? (set (:trusted-dac-anchors cfg)) core-infra/k-node1-validator-pubkey)))))
  (testing "sign-telemetry-artifact-blob-and-pointer signs valid self pointer"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          res (server-shared/sign-telemetry-artifact-blob-and-pointer
               {:auth-pub pk :auth-priv (:private kp)
                :subnet-id "bitecho.org/infra"
                :path "telemetry/ns1/digest.edn"
                :edn-bytes (fressian/utf8->bytes "{:ok true}")
                :seq 123})]
      (is (and (:ok? res)
               (= 123 (get-in res [:pointer :pointer/seq]))
               (= (get-in res [:blob :blob/cid]) (get-in res [:pointer :pointer/target]))))))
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
      (is (and (= 10 (:head-epoch vm))
               (= 3 (:peers-connected ((:service-counters-fn vm) {:failed 1 :verr 0})))
               (= 9 (:finalized-epoch im))))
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
      (is (and (true? (:ok p))
               (= "nodejs" (:runtime p))
               (= 55 (:finalized_epoch p))
               (map? (:security_flags p))
               (map? (:diagnostics p))))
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
      (is (and (= "backup-put" (get ok-jvm "cmd"))
               (= "https://ns1.bitecho.org" (get ok-jvm "relay_url"))
               (= "rpc" (get ok-jvm "transport"))
               (= "bitecho.org/infra" (get ok-node "subnet_id"))
               (not (contains? ok-node "cmd"))
               (= "backup-not-found" (get err-f "error"))))
      (is (= "backup-restore" (get ok-r "cmd")))))
  (testing "apply-startup-diagnostics-to-state folds diagnostics and sets corrupt auto-restore flag"
    (let [{:keys [state all-diags]}
          (light-rt/apply-startup-diagnostics-to-state
           {:diagnostics {}}
           {:keystore-security-tier :encrypted-keystore-0600
            :diagnostics [{:reason :keystore-loaded}]}
           [{:reason :local-state-corrupt-fallback :detail "bad-crc"}])]
      (is (and (= 2 (count all-diags))
               (= 1 (get-in state [:diagnostics :keystore-loaded]))
               (= 1 (get-in state [:diagnostics :local-state-corrupt-fallback]))
               (= :encrypted-keystore-0600 (:keystore-security-tier state))))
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
                      out (app-rel/build-updater-init-config-from-opts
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
      (is (and (:ok? ok-res)
               (= ["a.txt" "sub/b.txt"] (mapv :path (:entries ok-res)))
               (false? (:ok? cap-res))
               (= :vcs-checkout-too-large (:error cap-res))
               (false? (:ok? sym-res))))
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
          conns (atom (into {} (map (fn [i] [(str "pk" i) {:phase :open :node i}]) (range 256))))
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
    (let [a (atom {:sub {:n 1} :pwds {"u1" "p1" [:owner "u1"] "pk1" :order ["u1" "u2"]}})
          effs (kernel-exec/step-atom-in! a [:sub] (fn [s] [(update s :n inc) [:did-inc]]))]
      (is (= [:did-inc] effs))
      (is (= 2 (get-in @a [:sub :n])))
      (swap! a update :pwds kernel-exec/dissoc-peer-ice-pwd "u1")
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
      (is (and (= {:a 1 :b 2} (frequencies (map :code d-fx)))
               (not (contains? san :privkey-bytes))
               (not (contains? (hub-common/fx-reply san) :private-key))))))
  (testing "hub-common/format-service-wire and format-quote-response-wire produce canonical wire maps"
    (let [sw (hub-common/format-service-wire
              {:service-id "echo" :version "1.0" :manifest-cid "c1" :ops [:plugin.echo/ping]
               :pricing-model :flat :price-ech 5 :settlement-mode :burn :recipient-principal "p1"
               :descriptor-hash "h1" :advertise? false :provider "prov1"})
          qw (hub-common/format-quote-response-wire
              {:ok? true :quote-hash "qh1" :peer "prov1"
               :quote {:schema :bitecho.rpc.quote/v1 :service-id "echo" :op :plugin.echo/ping
                       :manifest-cid "c1" :descriptor-hash "h1" :pricing-model :flat
                       :max-price-ech 5 :settlement-mode :burn :recipient-principal "p1"
                       :quoted-epoch 10 :quote-expires-epoch 12}}
              "echo")]
      (is (and (= "echo" (get sw "service_id"))
               (= ["plugin.echo/ping"] (get sw "ops"))
               (= "prov1" (get sw "provider"))
               (true? (get qw "ok"))))
      (is (= "bitecho.rpc.quote/v1" (get-in qw ["quote" "schema"])))))
  (testing "server-shared/acquire-serve-lock! & release-serve-lock! acquire, reject duplicate, and release"
    (let [fs (atom {})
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
          r1 (kernel-exec/acquire-serve-lock! "/tmp/s" {:current-pid 101 :token "t1" :pid-alive-fn #{101} :timestamp-ms 1000} io-map)
          r2 (kernel-exec/acquire-serve-lock! "/tmp/s" {:current-pid 202 :token "t2" :pid-alive-fn #{101} :timestamp-ms 1001} io-map)]
      (is (and (true? (:ok? r1))
               (false? (:ok? r2))
               (= "duplicate-instance" (:error r2))
               (true? (kernel-exec/release-serve-lock! "/tmp/s" 101 "t1" io-map))))
      (is (empty? @fs))))
  (testing "ln-shared/make-serve-rpc-reply-fn updates state, sends envelopes, and saves asynchronously"
    (let [st-a (atom {:n 0})
          conn-a (atom {:send-fn :mock-send})
          sent (volatile! nil)
          saved (volatile! nil)
          reply! (ln-shared/make-serve-rpc-reply-fn
                  {:state-atom st-a :conn-atom conn-a :identity {:privkey-bytes :sk}
                   :state-file "/tmp/st" :opts {}
                   :handle-cmd-fn (fn [st cmd _ _] {:state (assoc st :last cmd) :net-envelopes [:env1]})
                   :build-cmd-opts-fn (fn [_ _ _] {})
                   :step-atom-pair! kernel-exec/swap-transition!
                   :send-routed! (fn [envs sf _ _ _ _] (vreset! sent [envs sf]))
                   :save-state-async! (fn [sf st] (vreset! saved [sf st]))})]
      (reply! {"cmd" "rpc-respond"})
      (is (and (= {"cmd" "rpc-respond"} (:last @st-a))
               (= [[:env1] :mock-send] @sent)
               (= ["/tmp/st" {:n 0 :last {"cmd" "rpc-respond"}}] @saved)))))
  (testing "M1/L1: build-updater-init-config-from-opts strips nil keys and preserves explicit false; extract-stage-c-backup-opts preserves default-relay precedence"
    (let [cfg1 (app-rel/build-updater-init-config-from-opts
                {:auto-update-pointer "https://ns1.bitecho.org/ptr.edn"
                 :pointer-url nil
                 :auto-update-interval-ms 60000
                 :poll-interval-ms nil}
                {:node-id "n1" :artifact-role :light-node :current-version "0.1.0"})
          opts-false {:prefer-manifest-first? false :auto-update-pointer "https://ns1.bitecho.org/ptr.edn"}
          cfg2 (app-rel/build-updater-init-config-from-opts
                opts-false
                (cond-> {:node-id "n1" :artifact-role :light-node :current-version "0.1.0"}
                  (not (contains? opts-false :prefer-manifest-first?))
                  (assoc :prefer-manifest-first? true)))
          b1 (light-rt/extract-stage-c-backup-opts {} {:relay-url "https://opt.example"} "https://default.example" "s1")
          b2 (light-rt/extract-stage-c-backup-opts {} {:relay-url "https://opt.example"} nil "s1")
          b3 (light-rt/extract-stage-c-backup-opts {"relay_url" "https://cmd.example"} {:relay-url "https://opt.example"} "https://default.example" "s1")]
      (is (and (= "https://ns1.bitecho.org/ptr.edn" (:pointer-url cfg1))
               (= 60000 (:poll-interval-ms cfg1))
               (false? (:prefer-manifest-first? cfg2))
               (= "https://default.example" (:relay-url b1))
               (= "https://opt.example" (:relay-url b2))))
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
                                   v2-opts {:verify-v2-fn #(env2/decode-envelope-v2-wire % {:net-uri env2/default-net-uri})}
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
      (is (and (false? (:authenticated? res-deep))
               (= :unauthenticated-ingress (:traffic-class res-deep))
               (= ip (:source-id res-deep))
               (nil? (:source-pubkey res-deep))
               (false? (:authenticated? res-big))
               (= :unauthenticated-ingress (:traffic-class res-big))
               (= ip (:source-id res-big))))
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
      (is (and (true? (:authenticated? res-ok))
               (= :zero-burn-relay-authenticated (:traffic-class res-ok))
               (= "principal:echp1exampleprincipal" (:source-id res-ok))
               (= "echp1exampleprincipal" (:source-pubkey res-ok))
               (false? (:authenticated? res-bad))
               (= :unauthenticated-ingress (:traffic-class res-bad))))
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
        (is (and (= :allow (:action dec-a))
                 (= :zero-burn-relay-authenticated (:traffic-class dec-a))
                 (= :allow (:action dec-b))))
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
      (is (and (true? (:ok? def-res))
               (true? (:envelope-v2-read? def-res))
               (true? (:envelope-v2-emit? def-res))
               (true? (:envelope-v2-pin-enforce? def-res))
               (true? (:ok? live-ovr))
               (true? (:envelope-v2-emit? live-ovr))
               (true? (:ok? cli-wins))
               (false? (:envelope-v2-emit? cli-wins))))
      ;; Fail-closed on invalid pin-without-emit override
      (is (and (false? (:ok? bad-ovr))
               (true? (:envelope-v2-emit? bad-ovr))
               (true? (:envelope-v2-pin-enforce? bad-ovr)))))))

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
                                   (kernel-exec/swap-transition!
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
      (is (and (= 18 (server-shared/find-header-end-idx buf))
               (= 18 (server-shared/find-header-end-idx buf 18))
               (nil? (server-shared/find-header-end-idx buf 17))))))
  (testing "make-atom-cursor provides isolated IDeref/IAtom lens into a single root atom"
    (let [root (atom {:a {:x 1} :b []})
          ca (kernel-exec/make-atom-cursor root [:a])
          cb (kernel-exec/make-atom-cursor root [:b])]
      (is (= {:x 1} @ca))
      (swap! ca update :x inc)
      (swap! cb conj :ok)
      (is (and (= {:x 2} @ca)
               (= [:ok] @cb)
               (= {:a {:x 2} :b [:ok]} @root)))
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
      (is (and (= 2 (count plan))
               (= :put-blob (:type (first plan)))
               (= "aabbcc" (:sender (first plan)))
               (= 42000 (:now-ms (first plan)))
               (= :publish-pointer (:type (second plan)))))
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
      (is (and (map? res)
               (= "/tmp/gw-test" (:state-dir res))
               (map? (:gw-st res))))
      (is (true? (get-in res [:policy :enabled?])))))
  (testing "format-service-gateway-wal-payload filters wal-append-fsync and validates state-dir"
    (is (nil? (server-shared/format-service-gateway-wal-payload "/tmp/x" [{:fx/type :other}])))
    (is (thrown-with-msg?
         #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
         #"state-dir"
         (server-shared/format-service-gateway-wal-payload "" [{:fx/type :fx/persist :op :barrier :record {:a 1}}])))
    (let [s (server-shared/format-service-gateway-wal-payload
             "/tmp/x"
             [{:fx/type :fx/persist :op :barrier :record {:a 1}}
              {:fx/type :noop}
              {:fx/type :fx/persist :op :barrier :record {:b 2}}])]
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
      (is (and (nil? (server-shared/load-pointers-snapshot nil {:read-bytes! (fn [_] nil)}))
               (nil? (server-shared/load-pointers-snapshot "/tmp/x" {:read-bytes! (fn [_] nil)}))
               (nil? (server-shared/load-pointers-snapshot
                      "/tmp/x"
                      {:read-bytes! (fn [_] (throw (ex-info "corrupt-snapshot" {})))
                       :on-error! #(vswap! errs conj %)}))
               (= 1 (count @errs))))))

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
      (is (and (= 1 (count @sent))
               (empty? @invalid)
               (empty? @limited)))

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
      (let [decoded (fressian/decode-wire payload)]
        (is (and (= 2 (:v decoded))
                 (= :chain/consensus (:t decoded))
                 (= {:type :peer-chain-state-query :target-pubkey "pk1" :nonce "n1"}
                    (get-in decoded [:body :payload])))))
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
      (is (empty? @replays))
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
                       (> s (schema/long0 prev-on-chain))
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
      (is (and (= "telemetry/ns1/digest.edn" (:path pub))
               (fressian/bytes? (:edn-bytes pub))
               (= 60000 (get-in pub [:digest :uptime-ms])))))))

(deftest artifact-http-shared-helpers-test
  (testing "evaluate-artifact-blob-pre-enforcement defers only when replicated with non-blank auth header"
    (let [deferred (server-shared/evaluate-artifact-blob-pre-enforcement
                    {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                     :replicated? true :peer-auth-hdr "deadbeef"})
          rejected (server-shared/evaluate-artifact-blob-pre-enforcement
                    {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                     :replicated? false :peer-auth-hdr nil})]
      (is (and (true? (:defer-peer-pressure? deferred))
               (true? (get-in deferred [:gate :admitted?]))
               (false? (:defer-peer-pressure? rejected))))
      (is (false? (get-in rejected [:gate :admitted?])))))

  (testing "classify-blob-put-error-status maps all rejection reasons consistently"
    (is (and (= 413 (server-shared/classify-blob-put-error-status :payload-too-large))
             (= 429 (server-shared/classify-blob-put-error-status :self-path-owner-blob-rate-limited))
             (= 507 (server-shared/classify-blob-put-error-status :chunk-store-quota-exceeded))
             (= 403 (server-shared/classify-blob-put-error-status :not-in-allowlist))
             (= 403 (server-shared/classify-blob-put-error-status :invalid-blob-cid))
             (= 503 (server-shared/classify-blob-put-error-status :unknown-transient))))
    (is (= 403 (server-shared/classify-blob-put-error-status :unknown-gate {:default-status 403}))))

  (testing "build-artifact-gate-rejection formats enforcement and pressure responses identically"
    (let [enf (server-shared/build-artifact-gate-rejection
               :enforcement {:status 403 :error :http-storage-write-disabled :mode :enforce :diagnose {:reason :r1}})
          prs (server-shared/build-artifact-gate-rejection
               :pressure {:status 503 :error "node-under-pressure" :retry-after-sec 5 :retry-after-ms 5000 :diagnose {:reason :r2}})]
      (is (and (= 403 (:status enf))
               (= {"ok" false "error" "http-storage-write-disabled" "mode" "enforce"} (:body enf))
               (= 503 (:status prs))
               (= {"Retry-After" "5"} (:headers prs))))
      (is (= {"ok" false "error" "node-under-pressure" "retry_after_ms" 5000} (:body prs)))))

  (testing "build-pointer-get-response handles found (with target header) and 404"
    (let [miss (server-shared/build-pointer-get-response {:ptr nil :subnet "s1" :path "p1"})
          hit (server-shared/build-pointer-get-response
               {:ptr {:pointer/subnet "s1" :pointer/path "p1" :pointer/target "cid99" :pointer/seq 7 :pointer/authority "auth1"}
                :subnet "s1" :path "p1"})]
      (is (and (= 404 (:status miss))
               (= {"ok" false "error" "pointer-not-found" "subnet" "s1" "path" "p1"} (:body-json miss))
               (= 200 (:status hit))
               (= "cid99" (get (:headers hit) "X-Bitecho-Blob-Cid"))))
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
    (is (and (= 413 (server-shared/classify-relay-send-error-status :payload-too-large))
             (= 413 (server-shared/classify-relay-send-error-status :lobby-payload-too-large))
             (= 402 (server-shared/classify-relay-send-error-status :insufficient-balance-at-relay))
             (= 429 (server-shared/classify-relay-send-error-status :unsolicited-p2p-rate-limited))
             (= 403 (server-shared/classify-relay-send-error-status :invalid-signature))
             (= 403 (server-shared/classify-relay-send-error-status :subnet-speak-denied))
             (= 403 (server-shared/classify-relay-send-error-status :cleartext-rejected-on-encrypted-subnet))
             (= 403 (server-shared/classify-relay-send-error-status :encrypted-broadcast-epoch-revoked))))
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
      (is (and (= 200 (:status ok-r))
               (= {"ok" true "req_id" "r1" "rpc_res_hex" "aabb"} (:body ok-r))
               (= 402 (:status err-r))))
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
      (is (and (true? (:ok? res))
               (string? (:auth-pub res))
               (some? (get-in res [:blob :blob/cid]))
               (= 1 (get-in res [:pointer :pointer/seq]))))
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
      (is (and (= 400 (:status c-err))
               (= "bad-nonce" (get (:body c-err) "error"))
               (= 200 (:status c-ok))
               (= {:amount 100} (get (:body c-ok) "signed_transfer"))
               (= 403 (:status sd-dis))
               (= 200 (:status sd-ok))))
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
  (is (and (nil? (server-shared/parse-dist-request {:raw-path "/dist/"}))
           (nil? (server-shared/parse-dist-request {:raw-path "/dist"}))
           (nil? (server-shared/parse-dist-request {:raw-path "/dist/../secret.edn"}))))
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
  (let [cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        cid2 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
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
        (is (and (= :serve-sha256 (:action d))
                 (= (str cid "  bitecho-light-node.cjs\n") (:body d))
                 (= "pk-auth" (get-in d [:headers "X-Bitecho-Pointer-Pubkey"]))
                 (= "42" (get-in d [:headers "X-Bitecho-Pointer-Seq"]))
                 (= "sig-hex" (get-in d [:headers "X-Bitecho-Pointer-Signature"]))))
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
        (is (and (= :serve-blob (:action d-match))
                 (= 7 (get-in d-match [:resolved :pointer :pointer/seq]))
                 (= :serve-blob (:action d-old))))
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
    (is (and (= {:ok? true :data {:subnet_id "s1" :path "a/1" :pointer {:pointer/seq 1 :pointer/target "c1"}}}
                (server-shared/rpc-pointer-get {:subnet_id "s1" :path "a/1"} inst "global"))
             (= {:ok? false :error :not-found}
                (server-shared/rpc-pointer-get {:path "missing"} inst "s1"))
             (= {:ok? true
                 :data {:subnet_id "s1"
                        :pointers [{:path "a/1" :pointer_seq 1 :pointer_target "c1"}]}}
                (server-shared/rpc-pointer-list {:prefix "a/"} inst "s1"))
             (= {:ok? true
                 :data {:capability_id "cap-x" :subnet_id "s1" :pointer {:pointer/seq 3 :pointer/target "cx"}}}
                (server-shared/rpc-capability-invoke {:capability_id "cap-x"} inst "s1"))
             (= {:ok? false :error :missing-capability-id}
                (server-shared/rpc-capability-invoke {:capability_id "  "} inst "s1"))
             (= {:ok? false :error :capability-not-found}
                (server-shared/rpc-capability-invoke {:capability_id "nope"} inst "s1"))))))

(deftest build-rpc-relay-event-test
  (let [env {:type :sealed-message :payload "x"}
        send-ev (server-shared/build-rpc-relay-event :relay-send {:envelope env} {:current-epoch 100 :now-ms 5000})
        poll-ev (server-shared/build-rpc-relay-event :relay-poll {:pubkey "pk" :subnet_id "s1" :since_seq 7} {:now-ms 5000})
        ack-ev (server-shared/build-rpc-relay-event :relay-ack {:pubkey "pk" :up_to_seq 9 :poll_epoch 100} {:current-epoch 100 :now-ms 5000})]
    (is (and (= {:ok? true :event {:type :relay-submit :envelope env :current-epoch 100 :now-ms 5000}} send-ev)
             (= {:ok? false :error :relay-unavailable}
                (server-shared/build-rpc-relay-event :relay-send {:envelope nil} {:now-ms 5000}))
             (and (= :relay-poll (get-in poll-ev [:event :type]))
                  (= 7 (get-in poll-ev [:event :since-seq]))
                  (= "s1" (get-in poll-ev [:event :subnet-id]))
                  (:ok? ack-ev)
                  (= 9 (:ack-seq ack-ev)))
             (= {:type :relay-ack :pubkey "pk" :ack-seq 9 :up-to-seq 9
                 :current-epoch 100 :poll-epoch 100 :now-ms 5000}
                (select-keys (:event ack-ev)
                             [:type :pubkey :ack-seq :up-to-seq :current-epoch :poll-epoch :now-ms]))
             (= {:ok? false :error :unsupported-relay-op}
                (server-shared/build-rpc-relay-event :bogus {} {:now-ms 5000}))))))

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
    (is (and (:ok? res)
             (= "bitecho.org/alice-w28" (:uri res))
             (= "dir/bitecho.org/alice-w28" (:ptr-path res))
             (= "alice-w28" (:nickname res))
             (map? (:blob res))
             (map? (:pointer res))))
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
                      exp-loc (if (schema/non-blank-str? q) (str "/app/?" q) "/app/")]
                  (and (map? r)
                       (= (if (= path "/app") 301 302) (:status r))
                       (= exp-loc (get-in r [:headers "Location"]))
                       (str/includes? (:body r) exp-loc)))))

(deftest resolve-incident-and-sandbox-and-sunset-helpers-test
  (let [sub {:subnet-id "bitecho.org/infra"
             :data {:pointers {["bitecho.org/infra" "incidents/INC-1.md"] {:pointer/target "cid-md"}
                               ["bitecho.org/infra" "incidents/index.edn"] {:pointer/target "cid-edn"}}}}]
    (is (and (= {:ok? true :cid "cid-md" :content-type "text/markdown; charset=utf-8"}
                (server-shared/resolve-incident-request "/incidents/INC-1.md" sub))
             (= {:ok? true :cid "cid-edn" :content-type "application/edn; charset=utf-8"}
                (server-shared/resolve-incident-request "/infra/incidents/index.edn" sub))
             (= {:ok? false :status 400 :body "Invalid incident path"}
                (server-shared/resolve-incident-request "/incidents/../etc/passwd" sub))
             (= {:ok? false :status 404 :body "Not Found"}
                (server-shared/resolve-incident-request "/incidents/missing.json" sub)))))
  (is (and (= 200 (:status (server-shared/build-sandbox-frame-response "GET")))
           (= 200 (:status (server-shared/build-sandbox-frame-response :HEAD)))
           (nil? (:body (server-shared/build-sandbox-frame-response :HEAD)))
           (= 405 (:status (server-shared/build-sandbox-frame-response "POST")))
           (= "Forbidden\n" (server-shared/http-status-text 403))
           (= "Service Unavailable\n" (server-shared/http-status-text 503))
           (= "Not Found\n" (server-shared/http-status-text 404))))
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
    (let [cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          ptr-str (pr-str {:pointer/subnet "bitecho.org/dev"
                           :pointer/path "docs/a.md"
                           :pointer/authority "pk1"
                           :pointer/seq 1
                           :pointer/target cid
                           :pointer/sig "sig1"})
          ok-ptr (server-shared/parse-artifact-pointer-payload {:body-str ptr-str})]
      (is (and (= "docs/a.md" (:pointer/path ok-ptr))
               (= cid (:pointer/target ok-ptr))
               (nil? (server-shared/parse-artifact-pointer-payload {:body-str "not-valid-pointer"})))))))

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
    (is (and (= "old-cid" (server-shared/resolve-anchor-prev-target
                           inst {:pointer/subnet "bitecho.org/infra" :pointer/path "anchor/sub1" :pointer/target "new-cid"} false))
             (nil? (server-shared/resolve-anchor-prev-target
                    inst {:pointer/subnet "bitecho.org/infra" :pointer/path "anchor/sub1" :pointer/target "old-cid"} false))
             (nil? (server-shared/resolve-anchor-prev-target
                    inst {:pointer/subnet "bitecho.org/infra" :pointer/path "witness/w1" :pointer/target "new-wit"} false))
             (= "old-wit" (server-shared/resolve-anchor-prev-target
                           inst {:pointer/subnet "bitecho.org/infra" :pointer/path "witness/w1" :pointer/target "new-wit"} true)))))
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
  (let [cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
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
      (is (and (:ok? open-res)
               (not (:ok? strict-res))
               (map? (:defense-state @def-atom))))))
  (testing "evaluate-validator-epoch-quorum fails closed with counted :diagnose on empty snapshots"
    (let [res (server-shared/evaluate-validator-epoch-quorum
               {:bootstrap {} :rt-mirror {} :snaps [] :pubkey "pk" :nonce "n1" :trusted #{"v1"} :cur-ep 10})]
      (is (and (false? (:ok? res))
               (= :validator-epoch-quorum-failed (:error res))
               (= :validator-epoch-quorum-failed (get-in res [:diagnose :reason]))))))
  (testing "parse-directory-post-payload handles JSON and Fressian wrappers cleanly"
    (let [raw-bs #?(:clj (.getBytes "{\"pop\":{\"k\":\"v\"},\"rotation_record\":{\"seq\":2}}" "UTF-8")
                    :cljs (.from js/Buffer "{\"pop\":{\"k\":\"v\"},\"rotation_record\":{\"seq\":2}}" "utf8"))
          j-res (server-shared/parse-directory-post-payload
                 {:content-type "application/json" :body-bytes raw-bs
                  :parse-json-fn (constantly {"pop" {"k" "v"} "rotation_record" {"seq" 2}})})
          f-bs (fressian/encode-canonical {:pop {:k "vf"} :rotation-record {:seq 3}})
          f-res (server-shared/parse-directory-post-payload
                 {:content-type "application/fressian" :body-bytes f-bs :parse-json-fn (constantly nil)})]
      (is (and (false? (:fressian? j-res))
               (= {"k" "v"} (:pop-map j-res))
               (= {"seq" 2} (:rotation-record j-res))
               (true? (:fressian? f-res))
               (= {:k "vf"} (:pop-map f-res))))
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
            res (env2/decode-envelope-v2-wire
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
            res (env2/decode-envelope-v2-wire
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
              res (env2/decode-envelope-v2-wire
                   wire-bytes
                   {:envelope-v2-read? true
                    :expected-net env2/default-net-uri
                    :enforce-dtls-attestation? true
                    :dtls-attestation att-bad})]
          (is (nil? (:term att-bad)) (str "Expected nil :term for bad-term " (pr-str bad-term)))
          (is (false? (:ok? res)))
          (is (= :env2-consensus-unverified (:error res))))))))

(defspec ^{:doc "Lexicographic [leader-term seq] ordering handles term 0 cleanly across generative sequences"}
  wave32a-leader-term-0-pointer-fencing-generative-test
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
     (= ord expected))))

(deftest wave33-p2-idempotent-same-seq-vs-equivocation-and-regression-test
  (testing "P2: steady-state 60s re-poll (same :seq + identical :domains :envelope-v2) is an idempotent 0-diag no-op"
    (let [sa (atom {})
          ptr-empty {:seq 1798044679 :domains {}}
          ptr-on {:seq 1798045000 :domains {:envelope-v2 {:envelope-v2-emit? true}}}]
      ;; Initial empty domains pointer + 3 steady-state 60s re-polls -> 0 stale diagnostics
      (dotimes [_ 4]
        (ln-shared/apply-config-pointer-env2-override! sa ptr-empty))
      (is (and (= 1798044679 (:config-pointer-env2-seq @sa))
               (nil? (:config-pointer-env2-override @sa))
               (= 0 (schema/long0 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))))

      ;; Flip pointer (higher :seq) + 3 steady-state 60s re-polls -> override active, 0 stale diagnostics
      (dotimes [_ 4]
        (ln-shared/apply-config-pointer-env2-override! sa ptr-on))
      (is (and (= 1798045000 (:config-pointer-env2-seq @sa))
               (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa))
               (= 0 (schema/long0 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))))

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
                                       (schema/long0 (get-in final-st [:diagnostics :config-pointer-env2-stale-seq])))))))]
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
                      legacy-sig (fressian/bytes->hex
                                  (crypto/sign (:private kp)
                                               (fressian/utf8->bytes
                                                (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid))))
                      canon-sig (:sig (principal/prove (:private kp)
                                                       (:bytes (principal/signing-bytes "bitecho-p2p-link-bind-v1"
                                                                                        {:sender norm-sender :session-id sid}))))
                      tampered-sid (assoc env :session-id (str sid "-x"))
                      tampered-type (assoc env :type :other :bitecho/type :other)
                      tampered-sig (assoc env :signature (str (if (str/starts-with? (:signature env) "a") "b" "a")
                                                              (subs (:signature env) 1)))]
                  (and (= :p2p-link-bind (:type env))
                       (= :p2p-link-bind (:bitecho/type env))
                       (= norm-sender (:sender env))
                       (= sid (:session-id env))
                       (= canon-sig (:signature env))
                       (true? (hub-msg/verify-p2p-link-bind env))
                       (true? (hub-msg/verify-p2p-link-bind (assoc env :signature legacy-sig)))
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
                              (ln-shared/put-peer-entry!
                               peers-atom pid entry max-peers :shell/p2p-peers st-atom)
                              (ln-shared/put-peer-entry!
                               peers-atom pid entry {:max-peers max-peers
                                                     :registry-name :shell/p2p-peers
                                                     :state-atom st-atom}))))
                      expected-evictions (max 0 (- n-peers max-peers))
                      actual-evictions (schema/long0 (get-in @st-atom [:diagnostics :peer-registry-cap-evicted]))
                      ;; execute-conn-effects!
                      closed-nodes (atom [])
                      diag-log (atom [])
                      _ (kernel-exec/exec-conn-effects!
                         [{:fx/type :fx/stream :op :close :node :n1}
                          {:fx/type :fx/diagnose :reason :test-diag}]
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
                      nf-res (light-rt/classify-pointer-get-rpc-res
                              {:ok? false :error :pointer-not-found :transport :http}
                              "bitecho.org/dev" "plans/a.edn")
                      rej-res (light-rt/classify-pointer-get-rpc-res
                               {:ok? false :status 403 :error :read-denied}
                               "bitecho.org/dev" "plans/a.edn")
                      retry-res (light-rt/classify-pointer-get-rpc-res
                                 {:ok? false :status 503 :error :timeout}
                                 "bitecho.org/dev" "plans/a.edn")
                      cls-ok? (and (true? (light-rt/pointer-not-found-rpc-res? {:error :not-found}))
                                   (true? (light-rt/pointer-seq-rpc-semantic-rejection? {:status 402}))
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
      (is (and (true? (:ok? res))
               (= :lkg-reset (:action res))
               (= [:save :save-called :unlink :unlink-called] @order))))))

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
      ;; CPS reconnect fails -> fail-closed diagnostic + event (single-authority conn-atom, Rule 4)
      (ln-shared/dispatch-auto-reply!
       ["e3"] (atom nil) sa ca #(swap! events conj %)
       (fn [cb] (cb {:ok? false :error "dial-err"})) {} (assoc io-opts :reconnect-mode :cps))
      (is (and (false? (:ok? @ca))
               (= "dial-err" (:error @ca))
               (= "connection-failed" (get (first @events) "event"))))))

  (testing "check-fd-pressure! supports both root telemetry atom (Node) and nested [:telemetry] (JVM)"
    (let [node-tm (atom {})
          jvm-tm (atom {:telemetry {}})
          sa (atom {})
          evs (atom [])
          high-fd {:open_fds 900 :fd_limit_soft 1000 :fd_utilization_pct 90.0}]
      (is (and (= high-fd (ln-shared/check-fd-pressure! node-tm [] sa #(swap! evs conj %) high-fd))
               (= 1 (get-in @node-tm [:diagnostics :fd-pressure-high]))
               (= 1 (get-in @sa [:diagnostics :fd-pressure-high]))
               (= 1 (count @evs))
               (= high-fd (ln-shared/check-fd-pressure! jvm-tm [:telemetry] sa #(swap! evs conj %) high-fd))
               (= 1 (get-in @jvm-tm [:telemetry :diagnostics :fd-pressure-high]))
               (= 2 (get-in @sa [:diagnostics :fd-pressure-high]))))
      (is (= 2 (count @evs)))))

  (testing "parse-cmd-file-chunk parses newline-terminated + balanced trailing JSON cleanly"
    (let [txt "{\"cmd\":\"status\"}\n{\"cmd\":\"get\"}{\"cmd\":\"partial"
          res (light-rt/parse-cmd-file-chunk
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
      (is (and (= 1 @err-cnt)
               (= 1 (get-in @sa [:diagnostics :events-out-write-failed]))
               (= 1 (get-in @sa [:diagnostics :dropped]))))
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
      (is (and (false? @daemon-running?)
               (empty? (:serve-conn-atoms @serve-map))
               (some #{:updater-stopped} @events)
               (some #{:ctrl-stopped} @events)
               (some #{:mdns-stopped} @events)
               (some #{:ingress-stopped} @events)
               (some #{:lock-released} @events)))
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

(defspec ^{:doc "light-args resolve-proxy-url and resolve-relay-url prefer non-blank explicit args over env."}
  prop-resolve-proxy-and-relay-url-parity
  40
  (prop/for-all [explicit (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])
                 env-val (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])]
                (let [getenv-fn (fn [_k] env-val)
                      p (light-args/resolve-proxy-url explicit getenv-fn)
                      r (light-args/resolve-relay-url explicit getenv-fn)]
                  (and (if (seq explicit) (= explicit p) (or (nil? p) (= env-val p)))
                       (or (nil? r) (string? r))))))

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
      (is (and (false? @posted?)
               (nil? @res1)
               (nil? @res2)))))

  (testing "returns decorated status map on HTTP 200 ok response and nil on non-200 or error"
    (let [ok-res (volatile! nil)
          bad-status-res (volatile! :unset)
          err-res (volatile! :unset)]
      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"port" 5555 "token" "tok" "pid" 999})
        :post-ctl-http! (fn [port token cmd-map timeout-ms cb]
                          (is (and (= 5555 port)
                                   (= "tok" token)
                                   (= {"cmd" "get"} cmd-map)
                                   (= 2000 timeout-ms)))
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
      (is (and (= 2 @calls)
               (true? (:ok? @done))
               (= 5 (get @emitted "seq")))))))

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
      (is (and (true? (:ok? @res-wire))
               (= :wire (:transport @res-wire))
               (= {:epoch 100} (:statusz @res-wire))))

      (ln-shared/query-statusz-with-validator!
       st
       {:identity {:pubkey "pk"} :node {:id "n1"} :relay-url "https://ns1.bitecho.org"}
       {:query-validator-statusz! (fn [_id _node _req _opts cb] (cb nil))
        :http-get-json! (fn [url _timeout cb]
                          (is (= "https://ns1.bitecho.org/statusz" url))
                          (cb {:ok? true :data {"epoch" 101}}))}
       #(vreset! res-fallback %))
      (is (and (true? (:ok? @res-fallback))
               (= :http (:transport @res-fallback))
               (true? (:fallback? @res-fallback))))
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
      (is (and (= [2 3] @submitted)
               (true? @done)
               (= 1 (get-in @st [:diagnostics :relay-mirror-failed]))))))

  (testing "extract-unlocked-kem-member-keys prefers live-kem-keys-atom and trusted-root-boot-error-payload formats cleanly"
    (let [live (atom {:kem-member-keys {:k 2}})]
      (is (and (= {:k 2} (ln-shared/extract-unlocked-kem-member-keys {:live-kem-keys-atom live :kem-member-keys {:k 1}}))
               (= {:k 1} (ln-shared/extract-unlocked-kem-member-keys {:kem-member-keys {:k 1}}))
               (= {"ok" false
                   "event" "diagnose"
                   "reason" "trusted-root-manifest-unavailable"
                   "lkg_recovery_action" "fail-closed"
                   "lkg_available" false}
                  (ln-shared/trusted-root-boot-error-payload :trusted-root-manifest-unavailable {}))))))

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
                  (kernel-exec/release-serve-lock!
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
      (is (and (= {:ok? true :epoch 9} @res-tcp)
               (some #{:start-tcp} @events)
               (some #{[:close :n1]} @events)
               (some #{[:clear :tid-1]} @events)))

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
      (is (and (true? (:ok? ok-res))
               (= valid-cid (:cid ok-res))
               (false? (:ok? bad-res))))))

  (testing "build-base-storage-telemetry produces canonical :storage, :latency, :os, and :binary-sha256"
    (let [ctx (light-rt/build-base-storage-telemetry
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
      (is (and (= 1234 (get-in ctx [:storage :state-bytes]))
               (= 88 (get-in ctx [:storage :cache-index-bytes]))
               (= 99999 (get-in ctx [:storage :host-free-disk-bytes]))
               (= [1 2] (get-in ctx [:latency :state-save-ms]))
               (= {:fd-high false} (get-in ctx [:os :thresholds]))))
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
                      parsed (light-rt/parse-ctl-wait-request cmd)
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
      (is (and (= 7 (:since-mseq res))
               (= 19 (:since-bseq res))
               (= 0 @ingested)))))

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
      (is (and (= 5011 (:tcp-port res))
               (= 5012 (:udp-port res))
               (some? (:listener res))
               (nil? (:udp-listener res))
               (= ["udp-bind-busy"] @udp-errs)))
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
      (is (and (= 9 (:epoch ok-st))
               (not (contains? ok-st :migration-deferred?))
               (true? (:migration-deferred? def-st))))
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
      (is (= "missing-file" (get (hub-common/fx-reply @out1) "error")))
      (ln-shared/handle-artifact-put-chunked!
       {"file" "/tmp/a.bin"} sa {} nil
       {:file-info (constantly {:exists? true :total-bytes 4 :basename "a.bin"})}
       #(vreset! out2 %))
      (is (= "no-relay-configured" (get (hub-common/fx-reply @out2) "error")))))

  (testing "handle-artifact-get-chunked! rejects missing relay, conflicting targets, and missing targets"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          o1 (volatile! nil)
          o2 (volatile! nil)
          o3 (volatile! nil)]
      (ln-shared/handle-artifact-get-chunked!
       {"cid" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} sa {} nil {} #(vreset! o1 %))
      (is (= "no-relay-configured" (get (hub-common/fx-reply @o1) "error")))
      (ln-shared/handle-artifact-get-chunked!
       {"cid" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "path" "x/y"} sa {} "https://ns1.bitecho.org/relay/v1" {} #(vreset! o2 %))
      (is (= "conflicting-artifact-targets" (get (hub-common/fx-reply @o2) "error")))
      (ln-shared/handle-artifact-get-chunked!
       {} sa {} "https://ns1.bitecho.org/relay/v1" {} #(vreset! o3 %))
      (is (= "missing-cid-or-path" (get (hub-common/fx-reply @o3) "error"))))))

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
      (is (and (true? (:ok? @out))
               (= :publish-pointer (:stage @out))
               (= 1 (get-in @state-atom [:diagnostics :capability-publish-legacy-http-fallback])))))))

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
      (is (= "missing-passphrase" (get (hub-common/fx-reply @out1) "detail")))
      (ln-shared/handle-rotate-principal!
       {"passphrase" "secret"} sa {:pubkey-hex "pk"} nil {}
       {:resolve-passphrase! (constantly {:passphrase "secret" :diagnostics []})
        :ensure-enc-file! (constantly "/tmp/keystore.enc.edn")
        :file-exists? (constantly true)
        :read-utf8! (constantly "{:corrupt true}")
        :format-error (fn [detail] {"ok" false "error" "keystore-unlock-failed" "detail" detail})}
       #(vreset! out2 %))
      (is (false? (:ok? @out2)))
      (is (= "existing-keystore-unlock-failed" (get (hub-common/fx-reply @out2) "detail")))))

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
      (is (= "encrypted-keystore-required" (get (hub-common/fx-reply @o1) "error")))
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase nil :diagnostics []})
        :enc-file-path (constantly "/tmp/ks.edn")
        :file-exists? (constantly true)}
       #(vreset! o2 %))
      (is (= "keystore-unlock-failed" (get (hub-common/fx-reply @o2) "error")))
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {"kem_seq" "not-a-num"} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase "pw" :diagnostics []})
        :enc-file-path (constantly "/tmp/ks.edn")
        :file-exists? (constantly true)
        :read-utf8! (constantly "{}")}
       #(vreset! o3 %))
      (is (= "invalid-kem-seq" (get (hub-common/fx-reply @o3) "error"))))))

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
        (is (contains? schema/ctl-allowed-flags-set f) (str "Missing flag in ctl-allowed-flags-set: " f)))
      (is (and (true? (get h-repl "ok"))
               (some #(= "--expr" %) (get h-repl "key_flags"))
               (true? (get h-rpc "ok"))
               (some #(= "--expr" %) (get h-rpc "key_flags"))
               (true? (get h-pol "ok"))))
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

;; =============================================================================
;; Graduated from BIP-028 Phases 1-3, BIP-030 Phase 2, Faucet Config,
;; Mesh Fetch Ceiling & Chunked Artifact Put/Get (Wave 9B)
;; =============================================================================

(defspec ^{:doc "BIP-028 §2.3: Registered persistence sanitizer strips ALL :shell/* keys and rejects/strips forbidden runtime liveness & secret keys."}
  prop-state-root-sanitizer-strips-shell-and-forbidden-keys 60
  (prop/for-all [epoch (gen/choose 1 100000)
                 waiters-n (gen/choose 0 20)
                 extra-shell-k (gen/elements [:shell/custom :shell/sockets :shell/buffers])]
                (let [r0 (status-core/init-state-root {:node-id "ns1"})
                      r1 (-> r0
                             (assoc-in [:core/validator :epoch] epoch)
                             (assoc-in [:core/validator :connected?] true)
                             (assoc-in [:core/validator :connection-error] "stale")
                             (assoc-in [:core/subnet :node-privkey] "secret-key")
                             (assoc-in [:shell/http :waiters] (into {} (map (fn [i] [i {:socket :raw}]) (range waiters-n))))
                             (assoc extra-shell-k {:handle :native}))
                      sanitized (kernel/sanitize-state-root-for-persistence r1)]
                  (and (not-any? #(= "shell" (namespace %)) (keys sanitized))
                       (= epoch (get-in sanitized [:core/validator :epoch]))
                       (not (contains? (:core/validator sanitized) :connected?))
                       (not (contains? (:core/validator sanitized) :connection-error))
                       (not (contains? (:core/subnet sanitized) :node-privkey))))))

(defspec ^{:doc "BIP-028 §4: register-resource-registry accepts valid {:bound :reaper :destroy!} specs and rejects incomplete specs with counted :diagnose."}
  prop-resource-registry-contract-enforces-three-questions 60
  (prop/for-all [max-entries (gen/choose 1 1024)
                 interval-ms (gen/choose 1000 60000)
                 drop-field (gen/elements [:none :registry/bound :registry/reaper :registry/destroy!])]
                (let [r0 (status-core/init-state-root {:node-id "ns1"})
                      base-spec {:registry/name :shell/test-reg
                                 :registry/bound {:max-entries max-entries :max-bytes nil :eviction :oldest-idle}
                                 :registry/reaper {:interval-ms interval-ms}
                                 :registry/destroy! :close-fn}
                      spec (if (= drop-field :none) base-spec (dissoc base-spec drop-field))
                      [r1 effs] (status-core/register-resource-registry r0 spec)]
                  (if (= drop-field :none)
                    (and (empty? effs)
                         (contains? (:shell/registries r1) :shell/test-reg)
                         (status-core/valid-registry-spec? (get-in r1 [:shell/registries :shell/test-reg])))
                    (and (seq effs)
                         (every? #(= :invalid-registry-spec (:reason %)) effs)
                         (not (contains? (:shell/registries r1) :shell/test-reg)))))))

(defspec ^{:doc "BIP-028 §3.3: compute-memory-accounting produces exact unattributed_array_buffers_bytes & unattributed_rss_bytes_heuristic."}
  prop-memory-accounting-delta-and-heuristic 60
  (prop/for-all [ab (gen/choose 1000 50000000)
                 hot (gen/choose 0 500000)
                 relay (gen/choose 0 500000)
                 dc-q (gen/choose 0 500000)
                 heap-tot (gen/choose 1000000 50000000)
                 ext (gen/choose 1000000 50000000)
                 rss-extra (gen/choose 0 50000000)]
                (let [rss (+ heap-tot ext rss-extra)
                      res (status-core/compute-memory-accounting
                           {:rss-bytes rss
                            :heap-total-bytes heap-tot
                            :external-bytes ext
                            :array-buffers-bytes ab}
                           {:hot-blob-cache-bytes hot
                            :relay-queue-bytes relay
                            :datachannel-queue-bytes dc-q})
                      expected-unattr-ab (max 0 (- ab (+ hot relay dc-q)))
                      expected-unattr-rss (- rss (+ heap-tot ext))]
                  (and (= expected-unattr-ab (:unattributed-array-buffers-bytes res))
                       (= expected-unattr-rss (:unattributed-rss-bytes-heuristic res))
                       (empty? (:missing-sources res))))))

(defspec ^{:doc "BIP-028 Phase 1: admit-bounded-waiter enforces both global max-waiters and per-pubkey caps with counted :diagnose."}
  prop-bounded-http-waiters-cap 60
  (prop/for-all [n (gen/choose 1 40)
                 max-global (gen/choose 2 15)
                 max-per-pk (gen/choose 1 5)]
                (let [res (reduce (fn [{:keys [waiters rejected]} i]
                                    (let [pk (str "pk-" (mod i 4))
                                          [w' ok? effs] (ureg/put-grouped
                                                         waiters pk (str "w-" i) {:req i}
                                                         {:max-waiters max-global
                                                          :max-per-pubkey max-per-pk})]
                                      {:waiters w'
                                       :rejected (+ rejected (if ok? 0 (count effs)))}))
                                  {:waiters {} :rejected 0}
                                  (range n))
                      total-count (reduce + 0 (map count (vals (:waiters res))))]
                  (and (<= total-count max-global)
                       (every? #(<= (count %) max-per-pk) (vals (:waiters res)))))))

(defspec ^{:doc "BIP-028 Phase 1: check-smtp-line-buffer-bound enforces hard max-bytes cap with counted :diagnose."}
  prop-bounded-smtp-line-buffer 60
  (prop/for-all [cur-len (gen/choose 0 70000)
                 add-len (gen/choose 0 10000)
                 cap (gen/choose 1024 65536)]
                (let [res (smtp/check-smtp-line-buffer-bound cur-len add-len cap)]
                  (if (> (+ cur-len add-len) cap)
                    (and (false? (:ok? res))
                         (= :smtp-line-buffer-overflow (:reason (first (:effects res)))))
                    (and (true? (:ok? res))
                         (empty? (:effects res)))))))

(defspec ^{:doc "BIP-028 Phase 2 / BIP-081 W1: util/registry enforces max-entries cap and emits counted :fx/diagnose with :evicted-entry on every overwrite or eviction."}
  prop-admit-bounded-peer-enforces-cap-and-close-on-overwrite 60
  (prop/for-all [ops (gen/vector
                      (gen/tuple
                       (gen/elements [:admit :remove])
                       (gen/elements ["p1" "p2" "p3" "p4" "p5" "p6" "p7"])
                       (gen/choose 1 1000))
                      1 40)
                 max-peers (gen/choose 1 5)]
                (let [final
                      (reduce
                       (fn [{:keys [reg ok?]} [idx [op pid gen-id]]]
                         (case op
                           :admit
                           (let [existed? (ureg/contains-key? reg pid)
                                 was-full? (and (not existed?)
                                                (>= (ureg/entry-count reg) max-peers))
                                 entry {:peer-id pid :generation gen-id :ts idx}
                                 [reg' effs] (ureg/put reg pid entry idx
                                                       {:refresh-order-on-overwrite? true
                                                        :emit-overwrite-diag? true})
                                 diag-effs (filter #(= :fx/diagnose (:fx/type %)) effs)
                                 step-ok? (and (<= (ureg/entry-count reg') max-peers)
                                               (= (count (:order reg')) (ureg/entry-count reg'))
                                               (= entry (ureg/get-entry reg' pid))
                                               (if existed?
                                                 (and (= 1 (count diag-effs))
                                                      (= :registry-overwritten (:code (first diag-effs)))
                                                      (= pid (:key (first diag-effs)))
                                                      (some? (:evicted-entry (first diag-effs))))
                                                 true)
                                               (if was-full?
                                                 (and (= 1 (count diag-effs))
                                                      (= :registry-evicted (:code (first diag-effs)))
                                                      (some? (:evicted-entry (first diag-effs))))
                                                 true))]
                             {:reg reg' :ok? (and ok? step-ok?)})

                           :remove
                           (let [[reg' _] (ureg/remove-entry reg pid)]
                             {:reg reg'
                              :ok? (and ok?
                                        (not (ureg/contains-key? reg' pid))
                                        (= (count (:order reg')) (ureg/entry-count reg')))})))
                       {:reg (ureg/create-registry {:max-entries max-peers :policy :fifo :name :test/peers}) :ok? true}
                       (map-indexed vector ops))]
                  (:ok? final))))

(defspec ^{:doc "BIP-028 Phase 2: sanitize-state-root-for-persistence handles string-keyed sorted-maps safely and strips all forbidden keys."}
  prop-sanitize-legacy-and-root-maps-sorted-map-safe 40
  (prop/for-all [pet-k gen/string-alphanumeric
                 pet-v gen/string-alphanumeric]
                (let [petnames (if (seq pet-k)
                                 (sorted-map pet-k {:name pet-v :connected? true})
                                 (sorted-map "alice" {:name "a" :connected? true}))
                      state {:core/validator {:epoch 10 :petnames petnames :socket :bad}
                             :shell/http {:conn :live}
                             :connected? true
                             :connection-error "err"}
                      cleaned (kernel/sanitize-state-root-for-persistence state)]
                  (and (not (contains? cleaned :shell/http))
                       (not (contains? cleaned :connected?))
                       (not (contains? cleaned :connection-error))
                       (not (contains? (:core/validator cleaned) :socket))
                       (every? (fn [[_ v]] (not (contains? v :connected?)))
                               (get-in cleaned [:core/validator :petnames]))))))

(defspec ^{:doc "BIP-028 Phase 3: 60s CAS-retry sliding window maintains monotonic totals, prunes stale >60s samples, and emits :cas-retry-high-contention."}
  prop-cas-retry-60s-window-invariants 50
  (prop/for-all [steps (gen/vector (gen/tuple (gen/choose 0 15000) (gen/choose 1 12)) 1 40)
                 threshold (gen/choose 2 20)]
                (loop [w (uwin/init-cas-retry-window {:high-contention-threshold threshold})
                       now-ms 100000
                       expected-total 0
                       remaining steps]
                  (if (empty? remaining)
                    (let [stats (uwin/cas-retry-stats w now-ms)]
                      (and (= expected-total (:total-retries stats))
                           (>= (:retries-60s stats) 0)
                           (<= (:retries-60s stats) expected-total)))
                    (let [[dt attempts] (first remaining)
                          next-now (+ now-ms dt)
                          retries (max 0 (dec attempts))
                          [w' effs] (uwin/record-cas-retry w next-now attempts :state/test)
                          stats (uwin/cas-retry-stats w' next-now)
                          next-total (+ expected-total retries)
                          expected-diag? (and (pos? retries)
                                              (>= (:retries-60s stats) threshold))]
                      (if (and (= next-total (:total-retries stats))
                               (<= (:retries-60s stats) next-total)
                               (every? #(>= (:ts %) (- next-now uwin/default-cas-retry-window-ms))
                                       (:events w'))
                               (= expected-diag?
                                  (boolean (some #(= :cas-retry-high-contention (:reason %)) effs))))
                        (recur w' next-now next-total (rest remaining))
                        false))))))

(defspec ^{:doc "Single-authority full-node runtime-metrics reducer preserves monotonic counters, sticky shutdown, write-once sha256, and bounded AB baseline."}
  prop-full-node-runtime-metrics-shell-diet-invariants 60
  (prop/for-all
   [events (gen/vector
            (gen/one-of
             [(gen/return {:type :poll-inc})
              (gen/return {:type :validator-event-error})
              (gen/return {:type :mark-shutting-down})
              (gen/fmap (fn [s] {:type :cache-bundle-sha256 :sha256 s})
                        (gen/elements ["aaa111" "bbb222" "unknown"]))
              (gen/fmap (fn [[ms heap]] {:type :poll-sample :now-ms ms :heap-used heap})
                        (gen/tuple (gen/choose 1000 500000) (gen/choose 0 100000000)))
              (gen/fmap (fn [[j ms]] {:type :cache-status-snapshot :json j :updated-at-ms ms})
                        (gen/tuple (gen/elements ["{\"ok\":true}" "{\"ok\":false}"])
                                   (gen/choose 1000 500000)))
              (gen/fmap (fn [h] {:type :set-attr-gap-hysteresis :high? h}) gen/boolean)
              (gen/fmap (fn [[ab attr ms]] {:type :post-gc-anchor-reset :ab ab :attr attr :now-ms ms})
                        (gen/tuple (gen/choose 0 2000000) (gen/choose 0 2000000) (gen/choose 1000 500000)))
              (gen/fmap (fn [[ab attr]] {:type :post-gc-anchor-snap-down :ab ab :attr attr})
                        (gen/tuple (gen/choose 0 2000000) (gen/choose 0 2000000)))
              (gen/fmap (fn [[cur-ab app-b ms pgc?]]
                          {:type :sample-runtime-baseline-ab
                           :current-ab cur-ab
                           :app-buckets-bytes app-b
                           :now-ms ms
                           :post-gc? pgc?})
                        (gen/tuple (gen/choose 0 2000000)
                                   (gen/choose 0 500000)
                                   (gen/choose 1000 200000)
                                   gen/boolean))])
            1 60)]
   (loop [st (status-core/init-full-node-runtime-metrics {})
          exp-polls 0
          exp-verrs 0
          seen-shutdown? false
          first-sha nil
          remaining events]
     (if (empty? remaining)
       (let [base-bytes (schema/long0 (get-in st [:runtime-baseline-ab :bytes]))]
         (and (= exp-polls (long (get-in st [:poll-telemetry :poll-count] 0)))
              (= exp-verrs (long (:validator-event-error-count st 0)))
              (= seen-shutdown? (boolean (:shutting-down? st)))
              (= first-sha (:running-bundle-sha256 st))
              (<= 0 base-bytes 524288)))
       (let [ev (first remaining)
             st' (status-core/transition-full-node-runtime-metrics st ev)
             polls' (if (= :poll-inc (:type ev)) (inc exp-polls) exp-polls)
             verrs' (if (= :validator-event-error (:type ev)) (inc exp-verrs) exp-verrs)
             shut' (or seen-shutdown? (= :mark-shutting-down (:type ev)))
             sha' (if (and (nil? first-sha)
                           (= :cache-bundle-sha256 (:type ev))
                           (some? (:sha256 ev)))
                    (:sha256 ev)
                    first-sha)]
         (if (and (or (not seen-shutdown?) (true? (:shutting-down? st')))
                  (<= (schema/long0 (get-in st' [:runtime-baseline-ab :bytes])) 524288))
           (recur st' polls' verrs' shut' sha' (rest remaining))
           false))))))

(defspec ^{:doc "BIP-030 Phase 2: stateless pre-auth cookies bind to IP + time bucket, accept current & previous bucket, reject expired/wrong-IP."}
  prop-pre-auth-cookie-binding-and-expiry 100
  (prop/for-all [ip (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
                              (gen/tuple (gen/choose 1 254) (gen/choose 0 255) (gen/choose 0 255) (gen/choose 1 254)))
                 other-ip (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
                                    (gen/tuple (gen/choose 1 254) (gen/choose 0 255) (gen/choose 0 255) (gen/choose 1 254)))
                 secret (gen/not-empty gen/string-alphanumeric)
                 now-ms (gen/choose 100000 1000000000)]
                (let [win 30000
                      c1 (defense/compute-pre-auth-cookie secret ip now-ms win)
                      c2 (defense/compute-pre-auth-cookie secret ip now-ms win)
                      ok-same? (defense/verify-pre-auth-cookie secret ip c1 now-ms win)
                      ok-prev-bucket? (defense/verify-pre-auth-cookie secret ip c1 (+ now-ms win) win)
                      expired? (defense/verify-pre-auth-cookie secret ip c1 (+ now-ms (* 2 win) 1) win)
                      wrong-ip? (if (= ip other-ip)
                                  false
                                  (defense/verify-pre-auth-cookie secret other-ip c1 now-ms win))]
                  (and (= c1 c2)
                       (= 32 (count c1))
                       (true? ok-same?)
                       (true? ok-prev-bucket?)
                       (false? expired?)
                       (false? wrong-ip?)
                       (false? (defense/verify-pre-auth-cookie secret ip nil now-ms win))
                       (false? (defense/verify-pre-auth-cookie secret ip "deadbeef" now-ms win))))))

(defspec ^{:doc "BIP-030 Phase 2: adaptive backpressure escalates on spikes, holds during hysteresis window, steps down after hold-ms."}
  prop-adaptive-backpressure-hysteresis 100
  (prop/for-all [max-legs (gen/choose 10 200)
                 now-ms (gen/choose 100000 1000000)]
                (let [st0 (defense/init-defense-state {:enabled? true
                                                       :max-concurrent-relay-legs max-legs
                                                       :pressure-hold-ms 10000})
                      [st1 p1 e1] (defense/update-adaptive-pressure st0 {:relay-legs-active 0 :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms now-ms})
                      [st2 p2 e2] (defense/update-adaptive-pressure st1 {:relay-legs-active max-legs :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms (+ now-ms 1000)})
                      [st3 p3 _] (defense/update-adaptive-pressure st2 {:relay-legs-active 0 :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms (+ now-ms 5000)})
                      [st4 p4 e4] (defense/update-adaptive-pressure st3 {:relay-legs-active 0 :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms (+ now-ms 12000)})]
                  (and (= :nominal (:pressure-state p1))
                       (= 0 (:backoff-ms p1))
                       (false? (:cookie-required? p1))
                       (empty? e1)
                       (= :shedding (:pressure-state p2))
                       (pos? (:backoff-ms p2))
                       (true? (:cookie-required? p2))
                       (some #(= :defense-pressure-transition (:reason %)) e2)
                       (= :shedding (:pressure-state p3))
                       (= :nominal (:pressure-state p4))
                       (some #(= :defense-pressure-transition (:reason %)) e4)
                       (= 2 (get-in st4 [:counters :pressure-transitions]))))))

(defspec ^{:doc "Canonical faucet invite config entry never leaks plaintext and round-trips through init-faucet-state."}
  prop-faucet-invite-config-entry-roundtrip 100
  (prop/for-all [code (gen/fmap (fn [s] (str "bitecho-alpha-" s))
                                (gen/not-empty gen/string-alphanumeric))
                 exp (gen/one-of [(gen/return nil) (gen/choose 1000 500000)])
                 cap (gen/one-of [(gen/return nil) (gen/choose 1000 10000000)])
                 bps (gen/one-of [(gen/return nil) (gen/choose 1 10000)])]
                (let [r (faucet/build-faucet-invite-config-entry
                         {:invite-code code
                          :expires-epoch exp
                          :max-cap-ech cap
                          :max-per-epoch-bps bps})
                      expected-hash (faucet/hash-faucet-invite code)
                      edn-str (pr-str (:edn-pair r))
                      [k v] (edn/read-string edn-str)
                      st (faucet/init-faucet-state {:invites {k v}})]
                  (and (:ok? r)
                       (= expected-hash (:invite-hash r))
                       (= expected-hash k)
                       (= expected-hash (:invite-hash v))
                       (false? (:revoked? v))
                       (false? (:claimed? v))
                       (not (str/includes? edn-str code))
                       (= v (get-in st [:invites expected-hash]))))))

(defspec ^{:doc "app-rel/compute-mesh-fetch-ceiling-ms is monotonic non-decreasing and clamped to [30000, 120000]."}
  prop-mesh-fetch-ceiling-monotonic-and-clamped 100
  (prop/for-all [a (gen/choose 0 (* 32 1024 1024))
                 b (gen/choose 0 (* 32 1024 1024))]
                (let [lo (min a b)
                      hi (max a b)
                      c-lo (app-rel/compute-mesh-fetch-ceiling-ms lo)
                      c-hi (app-rel/compute-mesh-fetch-ceiling-ms hi)]
                  (and (>= c-lo 30000)
                       (<= c-hi 120000)
                       (<= c-lo c-hi)))))

(defspec ^{:doc "Chunked artifact plan-chunk-slices produces exact contiguous slices summing to total-bytes."}
  prop-plan-chunk-slices-contiguous-and-clamped 100
  (prop/for-all [total-bytes (gen/choose 1 (* 100 1024 1024))
                 req-chunk (gen/elements [nil
                                          chunk-const/min-chunk-bytes
                                          262144
                                          chunk-const/default-chunk-bytes
                                          chunk-const/max-chunk-bytes
                                          (* 8 1024 1024)])]
                (let [plan (chunk-const/plan-chunk-slices total-bytes req-chunk)]
                  (and (:ok? plan)
                       (let [slices (:slices plan)
                             eff-cs (:chunk-size plan)
                             sum-sz (reduce + 0 (map :size slices))
                             contiguous? (every? true?
                                                 (map-indexed
                                                  (fn [idx {:keys [index offset size]}]
                                                    (and (= idx index)
                                                         (= (* idx eff-cs) offset)
                                                         (pos? size)
                                                         (<= size eff-cs)))
                                                  slices))
                             clamped-expected? (boolean (and req-chunk (> req-chunk chunk-const/max-chunk-bytes)))]
                         (and (= total-bytes sum-sz)
                              contiguous?
                              (<= (count slices) chunk-const/max-chunks-per-manifest)
                              (if clamped-expected?
                                (and (= eff-cs chunk-const/max-chunk-bytes)
                                     (some #(= :cap-ceiling-clamped (:kind %)) (:effects plan)))
                                (empty? (:effects plan)))))))))

(defspec ^{:doc "Chunked artifact build-chunk-manifest always passes validate-manifest with deterministic JCS + blob-cid + manifest-cid."}
  prop-build-chunk-manifest-validates-deterministically 50
  (prop/for-all [chunk-count (gen/choose 1 12)
                 last-size (gen/choose 1 chunk-const/default-chunk-bytes)
                 cids (gen/vector (gen/fmap #(apply str %)
                                            (gen/vector (gen/elements (vec "0123456789abcdef")) 64))
                                  12)
                 total-sha (gen/fmap #(apply str %)
                                     (gen/vector (gen/elements (vec "0123456789abcdef")) 64))
                 grace (gen/choose chunk-const/min-grace-epochs 64)]
                (let [cs chunk-const/default-chunk-bytes
                      chunks (vec
                              (for [i (range chunk-count)]
                                {"index" i
                                 "cid" (nth cids i)
                                 "size" (if (= i (dec chunk-count)) last-size cs)}))
                      total-bytes (reduce + 0 (map #(get % "size") chunks))
                      built (chunk-const/build-chunk-manifest
                             {:artifact-name "episode.mp3"
                              :content-type "application/octet-stream"
                              :chunk-size cs
                              :total-bytes total-bytes
                              :total-sha256 total-sha
                              :state-owner "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                              :grace-epochs grace
                              :chunks chunks})
                      validated (when (:ok? built)
                                  (chunk-const/validate-manifest (:manifest built)))
                      expected-blob-cid (when (:ok? built)
                                          (fressian/bytes->hex
                                           (crypto/sha256 (fressian/utf8->bytes (:jcs-json built)))))]
                  (and (:ok? built)
                       (:ok? validated)
                       (= (:manifest-cid built) (:manifest-cid validated))
                       (= (:blob-cid built) expected-blob-cid)))))

(defspec ^{:doc "resolve-chunked-pointer-seq defaults to (inc prev-seq) across all sources and rejects stale explicit --seq."}
  prop-resolve-chunked-pointer-seq-monotonic 100
  (prop/for-all [min-s (gen/choose 0 50)
                 ptr-s (gen/choose 0 50)
                 tomb-s (gen/choose 0 50)
                 rem-s (gen/choose 0 50)
                 delta (gen/choose 1 10)]
                (let [sub "bitecho.org/dev"
                      p "storage/abc/ep.mp3"
                      st {:artifact-min-seqs {[sub p] min-s}
                          :artifact-pointers {[sub p] {:pointer/seq ptr-s}}
                          :artifact-tombstones {[sub p] {:pointer/seq tomb-s}}}
                      expected-prev (max min-s ptr-s tomb-s rem-s)
                      auto-res (chunk-const/resolve-chunked-pointer-seq st sub (str "/" p) nil rem-s)
                      explicit-ok (chunk-const/resolve-chunked-pointer-seq st sub p (+ expected-prev delta) rem-s)
                      stale-res (when (pos? expected-prev)
                                  (chunk-const/resolve-chunked-pointer-seq st sub p expected-prev rem-s))]
                  (and (:ok? auto-res)
                       (= (inc expected-prev) (:seq auto-res))
                       (= p (:path auto-res))
                       (:ok? explicit-ok)
                       (= (+ expected-prev delta) (:seq explicit-ok))
                       (if stale-res
                         (and (false? (:ok? stale-res))
                              (= :stale-pointer-seq (:error stale-res))
                              (some #(= :stale-pointer-seq (:kind %)) (:effects stale-res)))
                         true)))))

(deftest bip028-state-root-and-telemetry-contracts-test
  (testing "When array-buffers-bytes or rss-bytes is nil, unattributed fields MUST be nil (never 0) with missing-sources recorded"
    (let [res (status-core/compute-memory-accounting
               {:rss-bytes nil :heap-total-bytes 1000 :external-bytes 500 :array-buffers-bytes nil}
               {:hot-blob-cache-bytes 100 :relay-queue-bytes 50})]
      (is (and (nil? (:unattributed-array-buffers-bytes res))
               (nil? (:unattributed-rss-bytes-heuristic res))
               (seq (:missing-sources res))))))

  (testing "external dissoc leaving stale IDs at front of :order still evicts a live peer and enforces max-entries"
    (let [reg (assoc (ureg/create-registry {:max-entries 2 :policy :fifo :name :test/peers})
                     :entries {"p2" {:close-fn :c2} "p3" {:close-fn :c3}}
                     :order ["p1-dead" "p2" "p3"])
          [reg' effs] (ureg/put reg "p4" {:close-fn :c4} 0)
          ev-eff (first (filter #(= :registry-evicted (:code %)) effs))]
      (is (and (= 2 (ureg/entry-count reg'))
               (= #{"p3" "p4"} (set (keys (:entries reg'))))
               (= ["p3" "p4"] (:order reg'))
               (= "p2" (:key ev-eff))))
      (is (= {:close-fn :c2} (:evicted-entry ev-eff)))))

  (testing "utf8-byte-length counts true UTF-8 bytes rather than UTF-16 code units"
    (is (and (= 0 (status-core/utf8-byte-length ""))
             (= 5 (status-core/utf8-byte-length "hello"))
             (= 2 (status-core/utf8-byte-length "é"))
             (= 3 (status-core/utf8-byte-length "€"))
             (= 4 (status-core/utf8-byte-length "😀"))))
    (is (= 10 (status-core/utf8-byte-length "aé€😀"))))

  (testing "merge-full-node-statusz-contract preserves Layer 2 heap_spaces and jvm_buffer_pools"
    (let [heap-spaces [{:space_name "old_space" :space_size 33554432 :space_used_size 16777216 :space_available_size 16777216 :physical_space_size 33554432}]
          jvm-pools [{:name "direct" :count 12 :memory_used_bytes 65536 :total_capacity_bytes 65536}]
          kw-res (status-core/merge-full-node-statusz-contract
                  {:memory {:array_buffers_bytes 1024 :external_bytes 2048 :heap_spaces heap-spaces :jvm_buffer_pools jvm-pools}}
                  {:off-heap-attribution {:array-buffers-bytes 1024 :external-bytes 2048 :unattributed-rss-bytes-heuristic 4096}})
          str-res (status-core/merge-full-node-statusz-contract
                   {"memory" {"array_buffers_bytes" 1024 "external_bytes" 2048 "heap_spaces" heap-spaces "jvm_buffer_pools" jvm-pools}}
                   {:off-heap-attribution {:array-buffers-bytes 1024 :external-bytes 2048 :unattributed-rss-bytes-heuristic 4096}})]
      (is (and (= heap-spaces (get-in kw-res [:memory :heap_spaces]))
               (= jvm-pools (get-in kw-res [:memory :jvm_buffer_pools]))
               (= 4096 (get-in kw-res [:off_heap_attribution "unattributed_rss_bytes_heuristic"]))
               (= heap-spaces (get-in str-res ["memory" "heap_spaces"]))
               (= jvm-pools (get-in str-res ["memory" "jvm_buffer_pools"]))))
      (is (= 4096 (get-in str-res ["off_heap_attribution" "unattributed_rss_bytes_heuristic"])))))

  (testing "kernel-exec/swap-transition! and status-core/sanitize-log-payload contracts"
    (let [a (atom {:n 1})
          res (kernel-exec/swap-transition! a (fn [st] [(update st :n inc) {:prev (:n st)}]))
          raw #?(:clj (byte-array [1 2 3 4]) :cljs (js/Uint8Array. #js [1 2 3 4]))
          blob {:blob/cid "cid-1" :blob/media-type "text/plain" :blob/bytes raw}
          kw-san (status-core/sanitize-log-payload [{:blob blob :raw raw}])
          str-san (status-core/sanitize-log-payload {:blob blob :extra raw}
                                                    {:size-key "size_bytes" :cid-key "cid" :media-type-key "media_type"})]
      (is (and (= {:n 2} @a)
               (= {:prev 1} res)
               (= [{:blob {:size_bytes 4 :cid "cid-1" :media_type "text/plain"} :raw {:size_bytes 4}}] kw-san)))
      (is (= {:blob {"size_bytes" 4 "cid" "cid-1" "media_type" "text/plain"} :extra {"size_bytes" 4}} str-san)))))

#?(:cljs
   (deftest bip028-cljs-registry-and-rpc-ctx-contracts-test
     (testing "registering pair cleanup fns in a registry atom outside let bindings cleans up all closed pairs"
       (let [reg (atom {:next-id 0 :active-pairs {}})
             make-pair! (fn [pair-id payload-bytes]
                          (let [buf (js/Uint8Array. payload-bytes)
                                cleanup! (fn []
                                           (swap! reg update :active-pairs dissoc pair-id)
                                           (.-byteLength buf))]
                            (swap! reg assoc-in [:active-pairs pair-id] cleanup!)
                            cleanup!))
             close-0! (make-pair! "pt-0" 1024)]
         (dotimes [i 100]
           (let [c! (make-pair! (str "pt-" (inc i)) 65536)]
             (c!)))
         (is (= 1 (count (:active-pairs @reg))))
         (is (contains? (:active-pairs @reg) "pt-0"))
         (close-0!)
         (is (empty? (:active-pairs @reg)))))

     (testing "build-full-node-rpc-ctx on empty rt returns non-nil :voucher-ledger-atom cursor and :statusz handler succeeds"
       (let [ctx (full-node-main/build-full-node-rpc-ctx {} nil nil)
             v-atom (:voucher-ledger-atom ctx)
             st-res ((get-in ctx [:handlers :statusz]) {})]
         (is (some? v-atom))
         (is (map? @v-atom))
         (let [orig @v-atom]
           (try
             (is (= (assoc orig :probe true) (reset! v-atom (assoc orig :probe true))))
             (is (true? (:probe @v-atom)))
             (finally
               (reset! v-atom orig))))
         (is (true? (:ok? st-res)))
         (is (map? (get-in st-res [:data :storage_rpc_metering])))))))

(deftest dtls-pre-auth-cookie-faucet-and-chunked-contracts-test
  (testing "BIP-030 Phase 2 shadow, enforce, and fail-closed missing-cookie-secret modes"
    (let [now 500000
          ip "203.0.113.42"
          st0 (defense/init-defense-state {:enabled? true :cookie-secret "test-secret-phase2" :max-concurrent-relay-legs 10})
          [st1 _ _] (defense/update-adaptive-pressure st0 {:relay-legs-active 8 :now-ms (+ now 100)})
          [st2 d-sh e-sh] (defense/evaluate-dtls-pre-auth-cookie st1 {:transport-ip ip :now-ms (+ now 200)})
          st-enf0 (defense/init-defense-state {:enabled? true :pre-auth-cookie-enforce? true :cookie-secret "test-secret-phase2" :max-concurrent-relay-legs 10})
          [st-enf1 d-nom e-nom] (defense/evaluate-dtls-pre-auth-cookie st-enf0 {:transport-ip ip :now-ms now})
          [st-enf2 _ _] (defense/update-adaptive-pressure st-enf1 {:relay-legs-active 8 :now-ms (+ now 100)})
          [st-enf3 d-ch e-ch] (defense/evaluate-dtls-pre-auth-cookie st-enf2 {:transport-ip ip :now-ms (+ now 200)})
          fresh-cookie (:cookie d-ch)
          [st-enf4 d-bad e-bad] (defense/evaluate-dtls-pre-auth-cookie st-enf3 {:transport-ip ip :cookie "00000000000000000000000000000000" :now-ms (+ now 250)})
          [st-enf5 d-ok e-ok] (defense/evaluate-dtls-pre-auth-cookie st-enf4 {:transport-ip ip :cookie fresh-cookie :now-ms (+ now 300)})
          summary (defense/defense-status-summary st-enf5 {:relay-legs-active 8 :now-ms (+ now 300)})
          wire (status-core/merge-full-node-statusz-contract {"ok" true} {:defense summary})
          st-nosec0 (defense/init-defense-state {:enabled? true :pre-auth-cookie-enforce? true :max-concurrent-relay-legs 10})
          [st-nosec1 _ _] (defense/update-adaptive-pressure st-nosec0 {:relay-legs-active 9 :now-ms now})
          [_ dec-nosec effs-nosec] (defense/evaluate-dtls-pre-auth-cookie st-nosec1 {:transport-ip "203.0.113.1" :now-ms (+ now 100)})]
      (is (and (= :allow (:action d-sh))
               (true? (:shadow-challenge? d-sh))
               (some #(= :dtls-pre-auth-cookie-shadow-challenged (:reason %)) e-sh)
               (= 1 (get-in st2 [:counters :pre-auth-challenged]))
               (= :allow (:action d-nom))
               (empty? e-nom)
               (= :challenge (:action d-ch))
               (some #(= :dtls-pre-auth-cookie-challenged (:reason %)) e-ch)
               (= :challenge (:action d-bad))
               (some #(= :dtls-pre-auth-cookie-rejected (:reason %)) e-bad)
               (= :allow (:action d-ok))
               (empty? e-ok)
               (= 1 (get-in wire ["defense" "phase2" "pre_auth_verified"]))
               (= :drop (:action dec-nosec))
               (= :missing-cookie-secret (:reason dec-nosec))))
      (is (some #(= :missing-cookie-secret (:reason %)) effs-nosec))))

  (testing "faucet standalone defaults & blank invite code fail-closed"
    (let [r (faucet/build-faucet-invite-config-entry {:invite-code "   "})
          cfg (faucet/default-standalone-faucet-config)
          st (faucet/init-faucet-state cfg)]
      (is (and (false? (:ok? r))
               (= :invalid-invite-code (:error r))
               (some #(= :invalid-invite-code (:reason %)) (:effects r))
               (true? (:enabled? cfg))
               (true? (:spend-dac-endpoint-enabled? cfg))
               (= 15000 (:epoch-sync-interval-ms cfg))
               (= 3 (count (:validator-urls cfg)))
               (= 1000000 (:spend-dac-max-cap-ech st))))
      (is (= 500 (:spend-dac-max-per-epoch-bps st)))))

  (testing "mesh fetch ceiling & :register-home-set restart skew exemption"
    (is (and (>= (app-rel/compute-mesh-fetch-ceiling-ms 2275478) 40000)
             (>= (app-rel/compute-mesh-fetch-ceiling-ms 0) 30000)
             (<= (app-rel/compute-mesh-fetch-ceiling-ms (* 50 1024 1024)) 120000)))
    (let [local-kp (crypto/generate-keypair)
          peer-kp (crypto/generate-keypair)
          local-pub (basalt/bytes->hex (:public-key local-kp))
          peer-pub (basalt/bytes->hex (:public-key peer-kp))
          st (-> (hub-pers/init-light-state local-pub nil)
                 (assoc :epoch 223525 :epoch-initialized? true :max-epoch-skew 15))
          env {:type :register-home-set :sender peer-pub :epoch 223507 :price 10 :nodes ["ns1" "ns2" "ns3"]}
          res (hub-dispatch/handle-wire-payload st env (:private-key local-kp))]
      (is (zero? (long (get-in res [:state :diagnostics :epoch-skew-dropped] 0))))
      (is (not-any? #(= "epoch-skew-dropped" (get % "reason")) (hub-common/fx-stdout-events res)))))

  (testing "chunked artifact plan/manifest fail-closed, CLI --seq parsing, and runtime classification"
    (doseq [r [(chunk-const/plan-chunk-slices 0 chunk-const/default-chunk-bytes)
               (chunk-const/plan-chunk-slices -42 chunk-const/default-chunk-bytes)
               (chunk-const/plan-chunk-slices 100000 1024)
               (chunk-const/plan-chunk-slices (* (inc chunk-const/max-chunks-per-manifest) chunk-const/min-chunk-bytes)
                                              chunk-const/min-chunk-bytes)]]
      (is (false? (:ok? r)))
      (is (seq (:effects r))))
    (let [bad (chunk-const/build-chunk-manifest
               {:artifact-name "bad.bin" :content-type "application/octet-stream"
                :chunk-size chunk-const/default-chunk-bytes :total-bytes 999
                :total-sha256 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                :state-owner "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                :grace-epochs 4 :chunks [{"index" 0 "cid" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "size" 500}]})
          parsed (:cmd-map (cli/parse-cli-command ["artifact-put-chunked" "--subnet-id" "bitecho.org/dev"
                                                   "--path" "storage/abc/ep.mp3" "--file" "/tmp/ep.mp3"
                                                   "--chunk-size" "1048576" "--concurrency" "3" "--seq" "7"]))
          put-cls (light-rt/classify-command-execution "artifact-put-chunked" {"cmd" "artifact-put-chunked"} {} "https://ns1.bitecho.org")
          get-cls (light-rt/classify-command-execution "artifact-get-chunked" {"cmd" "artifact-get-chunked"} {} "https://ns1.bitecho.org")]
      (is (and (false? (:ok? bad))
               (= :storage-accounting-mismatch (:error bad))
               (= 7 (get parsed "seq"))
               (true? (:chunked-artifact-put-verb? put-cls))))
      (is (true? (:chunked-artifact-get-verb? get-cls))))))

;; Graduated from test/bitecho/wave39_gate1_pin_parity_and_fresh_probe_test.cljc (Wave 9B)

(def ^:private gen-peer-id
  (gen/elements ["302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                 "302a300506032b6570032100cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                 "302a300506032b6570032100dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"]))

(def ^:private gen-obs
  (gen/hash-map
   :peer-id gen-peer-id
   :wire-version (gen/elements [:v1 :v2])
   :authenticated? gen/boolean))

(defspec ^{:fast true
           :doc "Gate G-A: server-shared/record-server-env2-metric unconditionally rejects :rx-v1 with :env2-v1-wire-retired and counts :rx-v2."}
  prop-server-env2-v2-only-metrics 50
  (prop/for-all [obs-seq (gen/vector gen-obs 1 20)
                 ep (gen/choose 350000 370000)]
                (let [expected-v2 (count (filter #(= :v2 (:wire-version %)) obs-seq))
                      expected-v1 (count (filter #(= :v1 (:wire-version %)) obs-seq))
                      m-final (reduce (fn [acc {:keys [peer-id wire-version authenticated?]}]
                                        (let [res (server-shared/record-server-env2-metric-detailed
                                                   acc
                                                   {:type (if (= :v2 wire-version) :rx-v2 :rx-v1)
                                                    :peer-id peer-id
                                                    :authenticated? authenticated?}
                                                   {:epoch ep})]
                                          (:metrics res)))
                                      (server-shared/init-server-env2-metrics)
                                      obs-seq)
                      sz (server-shared/server-env2-metrics->statusz-map m-final)]
                  (and (= expected-v2 (get sz "env2_rx_count"))
                       (= expected-v1 (get sz "env2_rejected_count"))
                       (= expected-v1 (get sz "env2_v1_wire_retired_count"))))))

(defspec ^{:fast true
           :doc "Gate G-A: Fresh node probes relay cap when emit=true and unconditionally selects :v2 outbound."}
  prop-fresh-node-relay-cap-probe-and-unconditional-v2 40
  (prop/for-all [relay-v2-read? gen/boolean
                 rurl (gen/elements ["https://ns1.bitecho.org/relay/v1"
                                     "https://ns2.bitecho.org/relay/v1"
                                     "https://bitecho.org/relay/v1"])]
                (let [st-atom (atom {:envelope-v2-emit? true
                                     :envelope-v2-read? true
                                     :epoch 360000})
                      cli-opts {:envelope-v2-emit? true :relay-url rurl}
                      probe-calls (atom 0)
                      probe-fn (fn [url cb]
                                 (swap! probe-calls inc)
                                 (let [statusz {:ok? true
                                                :security-flags {:env2-read? relay-v2-read?}}]
                                   (when relay-v2-read?
                                     (ln-shared/record-peer-env2-capability! st-atom url true))
                                   (cb statusz)))
                      fired? (ln-shared/maybe-probe-relay-env2-cap! st-atom cli-opts rurl 1000000 probe-fn)
                      fired2? (ln-shared/maybe-probe-relay-env2-cap! st-atom cli-opts rurl 1005000 probe-fn)]
                  (and fired?
                       (not fired2?)
                       (= 1 @probe-calls)))))

(deftest ^:fast unwrap-server-agent-event-rejects-v1-retired-test
  (testing "Gate G-A: unwrap-server-agent-event-and-track rejects :v 1 agent wire frames with :env2-v1-wire-retired"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          v1-bytes (fressian/encode-canonical
                    {:agent-pubkey pub-hex
                     :event {:type :receive-gossip :subnet-id "bitecho.org/welcome-01" :text "retired-v1" :seq 1}
                     :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")})
          u-res (server-shared/unwrap-server-agent-event-and-track v1-bytes {})]
      (is (and (nil? (:event u-res))
               (= :v1 (:wire-version u-res))
               (= :env2-v1-wire-retired (:error u-res))))
      (is (= :rejected-v2 (get-in u-res [:metric-event :type]))))))

(deftest ^:fast handle-serve-line-relay-cap-probe-without-io-now-ms-test
  (testing "Wave 39a hotfix: handle-serve-line! with :probe-relay-env2-cap! non-nil and production io map (NO :now-ms key) never crashes on status or non-status verbs without now_ms"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          identity {:pubkey-hex pub-hex :pubkey pub-hex :privkey-bytes (:private kp)}
          relay-url "https://bitecho.org/relay/v1"
          probe-calls (atom [])
          make-io (fn [resp-box]
                    {:emit! (fn [_] nil)
                     :on-done (fn [r] (reset! resp-box r))
                     :resolve-relay-url (fn [_ _] relay-url)
                     :enrich-artifact-cmd-map (fn [_ m _] m)
                     :build-runtime-ctx (fn [] {})
                     :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                     :connection-live? (fn [_ _] true)
                     :sync-conn-diagnostics! (fn [_ _] nil)
                     :save-state-async! (fn [_ _] nil)})
          base-state {:pubkey pub-hex
                      :epoch 358900
                      :envelope-v2-emit? true
                      :env2-state {}
                      :diagnostics {}}]
      (let [st-atom (atom base-state)
            resp-box (atom nil)
            ctx {:state-atom st-atom
                 :identity identity
                 :bootstrap {}
                 :conn-opts {:envelope-v2-emit? true
                             :probe-relay-env2-cap! (fn [url cb]
                                                      (swap! probe-calls conj url)
                                                      (cb {:ok? true :envelope-v2-read? true}))}}]
        (ln-shared/handle-serve-line! {"cmd" "status"} ctx (make-io resp-box))
        (is (true? (get @resp-box "ok"))
            (str "ctl status must succeed without crashing; got: " @resp-box))
        (is (empty? @probe-calls)
            "local-only ctl status must not trigger an outbound relay cap probe"))
      (let [st-atom (atom base-state)
            resp-box (atom nil)
            ctx {:state-atom st-atom
                 :identity identity
                 :bootstrap {}
                 :conn-opts {:envelope-v2-emit? true
                             :probe-relay-env2-cap! (fn [url cb]
                                                      (swap! probe-calls conj url)
                                                      (ln-shared/record-peer-env2-capability! st-atom url true)
                                                      (cb {:ok? true :security-flags {:env2-read? true}}))}}]
        (ln-shared/handle-serve-line! {"cmd" "inbox"} ctx (make-io resp-box))
        (is (true? (get @resp-box "ok"))
            (str "ctl inbox must succeed without crashing; got: " @resp-box))
        (is (= 1 (count @probe-calls))
            "non-status verb must trigger relay cap probe via lexical (now-ms)")
        (is (= {:min-v 1 :max-v 2}
               (get-in @st-atom [:env2-state :peer-caps (ln-shared/normalize-env2-peer-key relay-url)]))
            "relay cap probe callback must populate :peer-caps and survive handle-command state reset"))
      (let [st-atom (atom base-state)
            resp-box (atom nil)
            clock-called (atom 0)
            ctx {:state-atom st-atom
                 :identity identity
                 :bootstrap {}
                 :conn-opts {:envelope-v2-emit? true
                             :now-ms-fn (fn [] (swap! clock-called inc) 1798179000000)
                             :probe-relay-env2-cap! (fn [url cb]
                                                      (swap! probe-calls conj url)
                                                      (ln-shared/record-peer-env2-capability! st-atom url true)
                                                      (cb {:ok? true :security-flags {:env2-read? true}}))}}]
        (ln-shared/handle-serve-line! {"cmd" "inbox"} ctx (make-io resp-box))
        (is (true? (get @resp-box "ok")))
        (is (= 1 @clock-called)
            "optional (:now-ms-fn conn-opts) must be consulted when cmd-map omits now_ms")
        (is (= 1798179000000 (get-in @st-atom [:env2-state :peer-probe-ms (ln-shared/normalize-env2-peer-key relay-url)])))))))

;; Graduated from test/bitecho/wave43_wire_ingress_parity_and_hygiene_test.cljc (Wave 9B)

(defn- make-test-seat
  [seed-str]
  (let [ed-kp (crypto/generate-keypair)
        ed-pk-hex (basalt/bytes->hex (:public-key ed-kp))
        ed-sk (:private-key ed-kp)
        dsa-prov (pqc/default-mldsa65-provider)
        dsa-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pid-res (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))
        pid (:principal-id pid-res)
        rot-reg {:aliases {ed-pk-hex pid}}]
    {:ed-pk-hex ed-pk-hex
     :ed-sk ed-sk
     :principal-id pid
     :mldsa-signer {:signer-alg :mldsa65
                    :principal-id pid
                    :signer-pk (:public-key dsa-kp)
                    :signer-sk (:private-key dsa-kp)
                    :dsa-provider dsa-prov}
     :rot-reg rot-reg}))

(defn- make-gossip-event
  [seat seq-n]
  (let [inner {:type :broadcast
               :subnet-id "chat/simon-nexus-axiom"
               :ciphertext "aabb"
               :nonce "ccdd"
               :key-epoch 2
               :suite-id "suite-v2-x25519-mlkem768-chacha20poly1305"
               :seq seq-n}
        payload-bs (fressian/encode-canonical inner)
        sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)]
    {:type :receive-gossip
     :subnet-id "chat/simon-nexus-axiom"
     :message (assoc sieve-msg :message-id (basalt/bytes->hex (crypto/sha256 payload-bs)))}))

(defn- make-v1-wire
  [seat seq-n]
  (let [env {:agent-pubkey (:ed-pk-hex seat)
             :event {:type :receive-offer-header :session-id (str "s-w43-" seq-n) :seq seq-n}
             :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")}]
    {:envelope env
     :bytes (fressian/encode-canonical env)}))

(defn- make-v2-wire
  [seat seq-n]
  (let [w (core-mesh/wrap-agent-event-detailed
           (make-gossip-event seat seq-n) (:ed-pk-hex seat) (:ed-sk seat) nil
           {:envelope-v2-emit? true
            :mldsa65-signer (:mldsa-signer seat)
            :epoch (+ 360600 seq-n)})]
    (core-mesh/encode-agent-envelope-wire (:envelope w))))

(deftest d1-wire-ingress-v2-admit-and-v1-retired-parity-test
  (let [seat-a (make-test-seat "w43-seat-a")
        seat-b (make-test-seat "w43-seat-b")
        base-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                 :epoch 360600
                 :subscribed-subnets #{"chat/simon-nexus-axiom"}
                 :rotation-registry {:aliases (merge (:aliases (:rot-reg seat-a))
                                                     (:aliases (:rot-reg seat-b)))}}]
    (testing "Gate G-A: signed :v 2 increments :env2-rx-count; all :v 1 agent frames increment :env2-rejected-count & :env2-v1-wire-retired"
      (let [v1-a (make-v1-wire seat-a 1)
            st1 (first (hub-wire/handle-wire-payload base-st (:bytes v1-a) 1798196001000))
            st2 (first (hub-wire/handle-wire-payload st1 (make-v2-wire seat-b 2) 1798196003000))
            v1-b (make-v1-wire seat-b 3)
            st3 (first (hub-wire/handle-wire-payload st2 (:bytes v1-b) 1798196004000))
            e2-status (get (:payload (first (second (hub-ops/exec-status st3 1798196005000)))) "envelope_v2")]
        (is (and (= 1 (long (get-in st1 [:diagnostics :env2-rejected-count] 0)))
                 (= 1 (long (get-in st1 [:diagnostics :env2-v1-wire-retired] 0)))
                 (= 1 (long (get-in st2 [:diagnostics :env2-rx-count] 0)))
                 (= 2 (get e2-status "env2_rejected_count"))
                 (= 2 (get e2-status "env2_v1_wire_retired_count"))))
        (is (= 1 (get e2-status "env2_rx_count")))))))

(defspec ^{:doc "Generative invariant: :v2 admissions and :v1 retired rejections conserve exact counts across wire-ingress & exec-status."}
  prop-wire-ingress-v2-and-v1-retired-partition 20
  (let [seat-a (make-test-seat "w43-prop-a")
        seat-b (make-test-seat "w43-prop-b")
        v1-a (:bytes (make-v1-wire seat-a 1))
        v2-b (make-v2-wire seat-b 3)
        v1-b (:bytes (make-v1-wire seat-b 4))]
    (prop/for-all [ops (gen/vector (gen/elements [:v1-a :v2-b :v1-b]) 1 12)]
                  (let [init-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                                 :epoch 360600
                                 :subscribed-subnets #{"chat/simon-nexus-axiom"}
                                 :rotation-registry {:aliases (merge (:aliases (:rot-reg seat-a))
                                                                     (:aliases (:rot-reg seat-b)))}}
                        {:keys [st exp-ret exp-rx]}
                        (reduce
                         (fn [{:keys [st exp-ret exp-rx ts]} op]
                           (case op
                             :v1-a {:st (first (hub-wire/handle-wire-payload st v1-a ts))
                                    :exp-ret (inc exp-ret) :exp-rx exp-rx :ts (+ ts 100)}
                             :v2-b {:st (first (hub-wire/handle-wire-payload st v2-b ts))
                                    :exp-ret exp-ret :exp-rx (inc exp-rx) :ts (+ ts 100)}
                             :v1-b {:st (first (hub-wire/handle-wire-payload st v1-b ts))
                                    :exp-ret (inc exp-ret) :exp-rx exp-rx :ts (+ ts 100)}))
                         {:st init-st :exp-ret 0 :exp-rx 0 :ts 1798196100000}
                         ops)
                        e2 (get (:payload (first (second (hub-ops/exec-status st 1798196200000)))) "envelope_v2")]
                    (and (= exp-rx (get e2 "env2_rx_count"))
                         (= exp-ret (get e2 "env2_rejected_count"))
                         (= exp-ret (get e2 "env2_v1_wire_retired_count")))))))

;; Graduated from test/bitecho/wave45_gate2_live_subprocess_test.clj (Wave 9B)

(deftest g2-live-1-server-env2-v2-only-and-shadow-pin-deleted-test
  (testing "Gate G-A: server-shared counts :rx-v2 and unconditionally rejects :rx-v1 with :env2-v1-wire-retired"
    (let [p1 "echp1livepeer1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          p2 "echp1livepeer2bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          m0 (-> (server-shared/init-server-env2-metrics)
                 (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id p1 :authenticated? true} {:epoch 1000})
                 (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id p2 :authenticated? true} {:epoch 1000}))
          r1 (server-shared/record-server-env2-metric-detailed
              m0 {:type :rx-v1 :peer-id p1 :authenticated? true} {:epoch 1001})
          sz (server-shared/server-env2-metrics->statusz-map (:metrics r1))]
      (is (and (true? (:downgrade-rejected? r1))
               (= :env2-v1-wire-retired (get-in r1 [:downgrade-diag :reason]))
               (= 2 (get sz "env2_rx_count"))
               (= 1 (get sz "env2_rejected_count"))))
      (is (= 1 (get sz "env2_v1_wire_retired_count"))))))

;; Graduated from test/bitecho/wave46_gate3_pin_enforce_wiring_test.cljc (Wave 9B)

(def ^:private gen-hex-64
  (gen/fmap (fn [v] (apply str v))
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(def ^:private gen-ed25519-spki-hex
  (gen/fmap #(str "302a300506032b6570032100" %) gen-hex-64))

(def ^:private gen-echp1-id
  (gen/fmap (fn [cs] (str "echp1" (apply str cs)))
            (gen/vector (gen/elements (seq "qpzry9x8gf2tvdw0s3jn54khce6mua7l")) 58)))

(def ^:private gen-epoch
  (gen/choose 100 500000))

(deftest prop-wave46-flags-policy-pin-enforce-wiring
  (testing "Rule 6 flag registry advertises --envelope-v2-pin-enforce as wired"
    (is (empty? flags/unwired-envelope-v2-pin-flags))
    (is (some #{"--envelope-v2-pin-enforce"} (flags/active-cli-flag-names))))
  (testing "Generative policy resolution & wire formatting for Gate 3 pin enforcement"
    (let [res (tc/quick-check
               20
               (prop/for-all [emit? gen/boolean
                              pin-enforce? gen/boolean
                              via-ptr? gen/boolean]
                             (let [cli (if via-ptr?
                                         {}
                                         {:envelope-v2-emit? emit?
                                          :envelope-v2-pin-enforce? pin-enforce?})
                                   opts (if via-ptr?
                                          {:explicit-cli-keys #{}
                                           :config-pointer-override {:envelope-v2-emit? emit?
                                                                     :envelope-v2-pin-enforce? pin-enforce?}}
                                          {:explicit-cli-keys #{:envelope-v2-emit?
                                                                :envelope-v2-pin-enforce?}})
                                   pol (flags/resolve-effective-envelope-v2-policy cli opts)]
                               (cond
                                 (and pin-enforce? (not emit?))
                                 (and (false? (:ok? pol))
                                      (= :envelope-v2-pin-requires-emit (:error pol))
                                      (false? (:envelope-v2-pin-enforce? pol))
                                      (= :disabled (:pin-status pol)))

                                 pin-enforce?
                                 (let [echo (flags/build-security-flags-echo pol)
                                       wire (flags/security-flags->wire echo)]
                                   (and (true? (:ok? pol))
                                        (true? (:envelope-v2-pin-enforce? pol))
                                        (= :enforcing (:pin-status pol))
                                        (true? (:envelope-v2-pin-enforce? echo))
                                        (= :enforcing (:envelope-v2-pin-status echo))
                                        (true? (get wire "env2_pin_enforce"))
                                        (= "enforcing" (get wire "env2_pin_status"))))

                                 :else
                                 (let [echo (flags/build-security-flags-echo pol)
                                       wire (flags/security-flags->wire echo)]
                                   (and (true? (:ok? pol))
                                        (false? (:envelope-v2-pin-enforce? pol))
                                        (= :disabled (:pin-status pol))
                                        (false? (get wire "env2_pin_enforce"))
                                        (= "disabled" (get wire "env2_pin_status"))))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(defspec ^{:doc "Gate G-A: server-shared unconditionally rejects all :rx-v1 frames with :env2-v1-wire-retired and counts :rx-v2"}
  prop-wave46-server-enforce-rejects-pinned-unicast-allows-unpinned-and-mixed-gossip
  20
  (prop/for-all [legacy-pk gen-ed25519-spki-hex
                 pqc-pid gen-echp1-id
                 unpinned-pk gen-ed25519-spki-hex
                 ep gen-epoch]
                (if (= legacy-pk unpinned-pk)
                  true
                  (let [enf-pol {:epoch ep}
                        m0 (server-shared/init-server-env2-metrics)
                        r-v2 (server-shared/record-server-env2-metric-detailed
                              m0 {:type :rx-v2 :peer-id pqc-pid :authenticated? true} enf-pol)
                        m1 (:metrics r-v2)
                        r-enf (server-shared/record-server-env2-metric-detailed
                               m1 {:type :rx-v1 :peer-id legacy-pk :authenticated? true :event-type :sealed-message} enf-pol)
                        r-gossip (server-shared/record-server-env2-metric-detailed
                                  m1 {:type :rx-v1 :peer-id legacy-pk :authenticated? true
                                      :event-type :receive-gossip} enf-pol)
                        r-unp (server-shared/record-server-env2-metric-detailed
                               m1 {:type :rx-v1 :peer-id unpinned-pk :authenticated? true :event-type :sealed-message} enf-pol)]
                    (and (false? (:downgrade-rejected? r-v2))
                         (true? (:downgrade-rejected? r-enf))
                         (= 1 (:env2-rejected-count (:metrics r-enf)))
                         (= :env2-v1-wire-retired (get-in r-enf [:downgrade-diag :reason]))
                         (true? (:downgrade-rejected? r-gossip))
                         (= 1 (:env2-rejected-count (:metrics r-gossip)))
                         (true? (:downgrade-rejected? r-unp))
                         (= 1 (:env2-rejected-count (:metrics r-unp))))))))

(deftest prop-wave46-light-node-wire-ingress-enforces-pinned-unicast-downgrade
  (testing "Gate G-A: Light-node hub/wire-ingress unconditionally drops ALL :v 1 agent wire frames with :env2-v1-wire-retired"
    (let [kp-pinned (crypto/generate-keypair)
          pk-pinned (basalt/bytes->hex (:public-key kp-pinned))
          kp-unp (crypto/generate-keypair)
          pk-unp (basalt/bytes->hex (:public-key kp-unp))
          v1-pinned-env {:agent-pubkey pk-pinned
                         :event {:type :register-home-set :nodes []}
                         :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")}
          v1-unp-env {:agent-pubkey pk-unp
                      :event {:type :register-home-set :nodes []}
                      :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")}
          v1-gossip-env {:agent-pubkey pk-pinned
                         :event {:type :receive-gossip :subnet-id "chat/simon-nexus-axiom"
                                 :message {:payload {:type :p2p-broadcast :subnet-id "chat/simon-nexus-axiom" :seq 1}}}
                         :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")}
          base-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000000"
                   :epoch 501
                   :finalized-epoch 501
                   :diagnostics {}
                   :sessions {}}
          cbs {:check-wire-version-fn (fn [_] {:ok? true})
               :check-wire-format-fn (fn [_] {:ok? true})
               :effective-subscribed-subnets-fn (fn [_] #{"chat/simon-nexus-axiom"})
               :effective-skew-limit-fn (fn [_] 100)
               :enqueue-events-fn (fn [s _] s)
               :handle-peer-rpc-frame-fn (fn [s _ _] {:state s :net-envelopes [] :stdout-events []})
               :bump-peer-rpc-generation-fn (fn [s _] s)
               :retransmit-fn (fn [s _] {:state s :net-envelopes [] :stdout-events []})
               :dispatch-wire-payload-fn nil}
          [st-pinned fx-pinned] (hub-wire/handle-wire-payload base-st v1-pinned-env nil {:transport :relay} cbs)
          [st-unp fx-unp] (hub-wire/handle-wire-payload base-st v1-unp-env nil {:transport :relay} cbs)
          [st-gossip fx-gossip] (hub-wire/handle-wire-payload base-st v1-gossip-env nil {:transport :relay} cbs)]
      (is (and (= 1 (get-in st-pinned [:diagnostics :env2-rejected-count]))
               (= "env2-v1-wire-retired" (get (first (hub-common/fx-stdout-events fx-pinned)) "reason"))
               (= 1 (schema/long0 (get-in st-unp [:diagnostics :env2-rejected-count])))
               (= "env2-v1-wire-retired" (get (first (hub-common/fx-stdout-events fx-unp)) "reason"))
               (= 1 (schema/long0 (get-in st-gossip [:diagnostics :env2-rejected-count])))))
      (is (= "env2-v1-wire-retired" (get (first (hub-common/fx-stdout-events fx-gossip)) "reason"))))))

(deftest wave46-browser-policy-alignment-test
  (testing "Gate G-A: Browser policy defaults unconditionally to enforcing at t=0 and fails closed to enforcing on invalid emit=false + enforce=true"
    (let [def-pol (browser/resolve-browser-env2-policy {:light-state {}})
          enf-pol (browser/resolve-browser-env2-policy
                   {:light-state {:envelope-v2-emit? true
                                  :envelope-v2-pin-enforce? true}
                    :explicit-env2-keys #{:envelope-v2-emit? :envelope-v2-pin-enforce?}})
          bad-pol (browser/resolve-browser-env2-policy
                   {:light-state {:envelope-v2-emit? false
                                  :envelope-v2-pin-enforce? true}
                    :explicit-env2-keys #{:envelope-v2-emit? :envelope-v2-pin-enforce?}})
          cnt (browser/build-browser-env2-counters {})]
      (is (and (true? (:envelope-v2-emit? def-pol))
               (true? (:envelope-v2-pin-enforce? def-pol))
               (= "enforcing" (:env2-pin-status def-pol))
               (true? (:envelope-v2-pin-enforce? enf-pol))
               (= "enforcing" (:env2-pin-status enf-pol))
               (true? (:envelope-v2-pin-enforce? bad-pol))
               (= :envelope-v2-pin-requires-emit (:policy-error bad-pol))))
      (is (= "enforcing" (get cnt "env2_pin_status"))))))

;; Graduated from test/bitecho/wave47_gate4_pre_auth_cookie_test.cljc (Wave 9B)

(def ^:private gen-hex-16
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 16)))

(def ^:private gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 223) (gen/choose 0 255) (gen/choose 0 255) (gen/choose 1 254))))

(defspec ^{:doc "compute/verify-pre-auth-cookie bind optional ch1-hash-hex, preserve backward compat, and fail closed on mismatch"}
  pre-auth-cookie-ch1-hash-binding-generative-test
  50
  (prop/for-all [secret gen-hex-16
                 ip gen-ipv4
                 other-ip gen-ipv4
                 ch1-a gen-hex-16
                 ch1-b gen-hex-16
                 now-ms (gen/choose 100000 900000000)]
                (let [win 30000
                      c-legacy (defense/compute-pre-auth-cookie secret ip now-ms win)
                      c-nil (defense/compute-pre-auth-cookie secret ip now-ms win nil)
                      c-a (defense/compute-pre-auth-cookie secret ip now-ms win ch1-a)]
                  (and (= 32 (count c-legacy))
                       (= c-legacy c-nil)
                       (defense/verify-pre-auth-cookie secret ip c-legacy now-ms win)
                       (defense/verify-pre-auth-cookie secret ip c-a now-ms win ch1-a)
                        ;; Graceful bucket boundary rotation (+1 bucket still valid)
                       (defense/verify-pre-auth-cookie secret ip c-a (+ now-ms win) win ch1-a)
                        ;; Expired (+2 buckets) fails closed
                       (not (defense/verify-pre-auth-cookie secret ip c-a (+ now-ms (* 2 win)) win ch1-a))
                        ;; Binding ch1-hash-hex diverges from unbound legacy cookie
                       (not= c-legacy c-a)
                       (not (defense/verify-pre-auth-cookie secret ip c-legacy now-ms win ch1-a))
                        ;; Different ch1-hash-hex fails closed
                       (or (= ch1-a ch1-b)
                           (not (defense/verify-pre-auth-cookie secret ip c-a now-ms win ch1-b)))
                        ;; Different IP fails closed
                       (or (= ip other-ip)
                           (not (defense/verify-pre-auth-cookie secret other-ip c-a now-ms win ch1-a)))))))

(deftest evaluate-dtls-pre-auth-cookie-ch1-hash-and-shadow-enforce-test
  (testing "evaluate-dtls-pre-auth-cookie binds :ch1-hash-hex in enforce mode and stays non-blocking in shadow mode"
    (let [secret "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
          ch1 "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
          ip "198.51.100.42"
          now 1798256000000
          shadow-st (-> (defense/init-defense-state {:cookie-secret secret
                                                     :pre-auth-cookie-enforce? false})
                        (assoc :pressure-state :elevated))
          [s1 d1 _] (defense/evaluate-dtls-pre-auth-cookie
                     shadow-st {:transport-ip ip :ch1-hash-hex ch1 :now-ms now})
          enf-st (-> (defense/init-defense-state {:cookie-secret secret
                                                  :pre-auth-cookie-enforce? true})
                     (assoc :pressure-state :elevated))
          [e1 ed1 _] (defense/evaluate-dtls-pre-auth-cookie
                      enf-st {:transport-ip ip :ch1-hash-hex ch1 :now-ms now})
          [e2 ed2 _] (defense/evaluate-dtls-pre-auth-cookie
                      e1 {:transport-ip ip :cookie (:cookie ed1) :ch1-hash-hex ch1 :now-ms (+ now 500)})
          [e3 ed3 _] (defense/evaluate-dtls-pre-auth-cookie
                      e2 {:transport-ip ip :cookie (:cookie ed1)
                          :ch1-hash-hex "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                          :now-ms (+ now 500)})]
      ;; Shadow mode never blocks
      (is (and (= :allow (:action d1))
               (true? (:shadow-challenge? d1))
               (= 1 (get-in s1 [:counters :pre-auth-challenged]))))
      ;; Enforce mode challenges with ch1-bound cookie, then verifies matching ch1, rejects mismatched ch1
      (is (and (= :challenge (:action ed1))
               (= 32 (count (:cookie ed1)))
               (= :allow (:action ed2))
               (true? (:cookie-verified? ed2))
               (= 1 (get-in e2 [:counters :pre-auth-verified]))
               (= :challenge (:action ed3))))
      (is (= 1 (get-in e3 [:counters :pre-auth-rejected]))))))

(deftest pre-auth-cookie-flags-precedence-and-wire-echo-test
  (testing "Wave 47 flags parse, resolve CLI > :domains :defense > default-OFF, fail closed without secret, and echo on wire"
    (let [reg-flags (set (map :flag flags/flag-registry))
          p-def (flags/parse-pre-auth-cookie-flags ["infra-node" "cfg.edn"])
          p-enf (flags/parse-pre-auth-cookie-flags ["infra-node" "--pre-auth-cookie-enforce=true"])
          p-frc (flags/parse-pre-auth-cookie-flags ["infra-node" "--pre-auth-cookie-force"])
          p-bad (flags/parse-pre-auth-cookie-flags ["infra-node" "--pre-auth-cookie-enforce=maybe"])
          res-def (flags/resolve-effective-pre-auth-cookie-policy {} {:cookie-secret "sec123"})
          res-ovr (flags/resolve-effective-pre-auth-cookie-policy
                   {} {:config-pointer-override {:pre-auth-cookie-enforce? true}
                       :cookie-secret "sec123"})
          res-cli-wins (flags/resolve-effective-pre-auth-cookie-policy
                        {:pre-auth-cookie-enforce? false}
                        {:explicit-cli-keys #{:pre-auth-cookie-enforce?}
                         :config-pointer-override {:pre-auth-cookie-enforce? true}
                         :cookie-secret "sec123"})
          res-no-secret (flags/resolve-effective-pre-auth-cookie-policy
                         {:pre-auth-cookie-enforce? true}
                         {:explicit-cli-keys #{:pre-auth-cookie-enforce?}
                          :cookie-secret nil})
          wire-sh (flags/security-flags->wire {:pre-auth-cookie-enforce? false :pre-auth-cookie-force? false})
          wire-en (flags/security-flags->wire {:pre-auth-cookie-enforce? true :pre-auth-cookie-force? false})
          wire-fc (flags/security-flags->wire {:pre-auth-cookie-enforce? false :pre-auth-cookie-force? true})]
      (is (and (contains? reg-flags "--pre-auth-cookie-enforce")
               (contains? reg-flags "--pre-auth-cookie-force")
               (true? (:ok? p-def))
               (false? (:pre-auth-cookie-enforce? p-def))
               (false? (:pre-auth-cookie-force? p-def))
               (true? (:pre-auth-cookie-enforce? p-enf))
               (true? (:pre-auth-cookie-force? p-frc))
               (false? (:ok? p-bad))
               (true? (:ok? res-def))
               (= :shadow (:pre-auth-cookie-status res-def))
               (true? (:ok? res-ovr))
               (true? (:pre-auth-cookie-enforce? res-ovr))
               (= :enforcing (:pre-auth-cookie-status res-ovr))
               (true? (:ok? res-cli-wins))
               (false? (:pre-auth-cookie-enforce? res-cli-wins))
               (= :shadow (:pre-auth-cookie-status res-cli-wins))
               (false? (:ok? res-no-secret))
               (= :missing-cookie-secret (:error res-no-secret))
               (= "shadow" (get wire-sh "pre_auth_cookie_status"))
               (= false (get wire-sh "pre_auth_cookie_enforce"))
               (= "enforcing" (get wire-en "pre_auth_cookie_status"))
               (= true (get wire-en "pre_auth_cookie_enforce"))
               (= "forced" (get wire-fc "pre_auth_cookie_status"))))
      (is (= true (get wire-fc "pre_auth_cookie_force"))))))

(deftest server-shared-pre-auth-cookie-bypass-and-callback-test
  (testing "TCP return-routable & already-verified UDP bypass re-check; callback bridges api/listen! cleanly"
    (is (and (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:transport :tcp}))
             (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:return-routable? true}))
             (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:pre-auth-verified? true}))
             (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:pre-auth-checked? true}))
             (false? (server-shared/should-bypass-agent-pre-auth-cookie? {:transport :udp}))
             (false? (server-shared/should-bypass-agent-pre-auth-cookie? {}))))
    (let [state-box (atom {:defense-state (defense/init-defense-state
                                           {:cookie-secret "abcdef0123456789abcdef0123456789"
                                            :pre-auth-cookie-force? true})})
          diags (atom [])
          cb (server-shared/make-pre-auth-cookie-callback
              {:defense-atom state-box
               :active-conns-fn (constantly 0)
               :on-diagnose! #(swap! diags conj %)})
          d1 (cb {:transport-ip "203.0.113.9" :ch1-hash-hex "11223344" :now-ms 1798256100000})
          d2 (cb {:transport-ip "203.0.113.9" :cookie (:cookie d1) :ch1-hash-hex "11223344" :now-ms 1798256100200})]
      (is (and (= :challenge (:action d1))
               (= 32 (count (:cookie d1)))
               (= :allow (:action d2))
               (true? (:cookie-verified? d2))))
      (is (= 1 (count @diags))))))

;; Graduated from test/bitecho/wave49_v1_wire_and_d5_deletion_test.cljc (Wave 9B)

(def ^:private wave49-gen-hex-char (gen/elements (vec "0123456789abcdef")))

(def ^:private gen-hex-32 (gen/fmap #(apply str %) (gen/vector wave49-gen-hex-char 32)))

(def ^:private wave49-gen-peer-id (gen/fmap #(str "echp1" %) gen-hex-32))

(defspec ^{:doc "Gate G-A: D5 mixed-subnet :v1 gossip exemption is deleted; :v1 gossip strictly rejects across server."}
  prop-wave49-d5-mixed-subnet-gossip-deleted-and-strictly-rejected 40
  (prop/for-all [pid wave49-gen-peer-id
                 ep (gen/choose 100 500000)]
                (let [srv0 (server-shared/record-server-env2-metric
                            (server-shared/init-server-env2-metrics)
                            {:type :rx-v2 :peer-id pid :authenticated? true}
                            {:epoch ep})
                      srv1 (server-shared/record-server-env2-metric-detailed
                            srv0
                            {:type :rx-v1 :peer-id pid :authenticated? true :v1-mixed-subnet-gossip? true :event-type :broadcast}
                            {:epoch (inc ep)})]
                  (and
                   (true? (:downgrade-rejected? srv1))
                   (= :env2-v1-wire-retired (get-in srv1 [:downgrade-diag :reason]))))))

(defspec ^{:doc "Gate G-A: ALL :v1 agent wire frames are unconditionally rejected with :env2-v1-wire-retired across core, server, and browser."}
  prop-wave49-pin-enforce-rejects-unpinned-v1-wire-retired 40
  (prop/for-all [pid wave49-gen-peer-id
                 ep (gen/choose 100 500000)]
                (let [dec-enf (env2/decode-envelope-v2-wire
                               {:type :broadcast :subnet-id "bitecho.org/dev" :from pid}
                               {:epoch ep})
                      srv-enf (server-shared/record-server-env2-metric-detailed
                               (server-shared/init-server-env2-metrics)
                               {:type :rx-v1 :peer-id pid :authenticated? true :event-type :rpc-req}
                               {:epoch ep})
                      br-node {:light-state {:finalized-epoch ep :diagnostics {}}}
                      br-enf (browser/record-browser-inbound-env2-event
                              br-node {:type :broadcast :sender pid} :v1 nil {:authenticated? true})]
                  (and
                   (false? (:ok? dec-enf))
                   (= :env2-v1-wire-retired (:error dec-enf))
                   (true? (:downgrade-rejected? srv-enf))
                   (= :env2-v1-wire-retired (get-in srv-enf [:downgrade-diag :reason]))
                   (true? (:last-env2-downgrade-rejected? br-enf))
                   (= :env2-v1-wire-retired (:last-env2-downgrade-reason br-enf))
                   (= 1 (long (get-in br-enf [:light-state :diagnostics :env2-rejected-count] 0)))))))

(deftest wave49-m1-unpinned-v1-peer-hash-not-misattributed-after-downgrade-test
  (testing "Lumen M1 + Gate G-A: each rejected :v1 peer reports its own distinct peer-hash"
    (let [pol {:epoch 366200}
          p-pinned "echp1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          p-unpinned "echp1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          m0 (server-shared/init-server-env2-metrics)
          m1 (server-shared/record-server-env2-metric m0 {:type :rx-v2 :peer-id p-pinned :authenticated? true} pol)
          r-dg (server-shared/record-server-env2-metric-detailed m1 {:type :rx-v1 :peer-id p-pinned :authenticated? true} pol)
          r-unp (server-shared/record-server-env2-metric-detailed (:metrics r-dg) {:type :rx-v1 :peer-id p-unpinned :authenticated? true} pol)
          dg-hash (get-in r-dg [:downgrade-diag :peer-hash])
          unp-hash (get-in r-unp [:downgrade-diag :peer-hash])]
      (is (and (true? (:downgrade-rejected? r-dg))
               (= :env2-v1-wire-retired (get-in r-dg [:downgrade-diag :reason]))
               (true? (:downgrade-rejected? r-unp))
               (= :env2-v1-wire-retired (get-in r-unp [:downgrade-diag :reason]))
               (string? dg-hash)
               (string? unp-hash)))
      (is (not= dg-hash unp-hash)))))

(deftest wave49-wire-ingress-rejects-unpinned-v1-under-enforce-test
  (testing "hub/wire-ingress unconditionally rejects :v1 agent frames with :env2-v1-wire-retired"
    (let [ed-kp (crypto/generate-keypair)
          ed-spki (basalt/bytes->hex (:public ed-kp))
          v1-env {:agent-pubkey ed-spki
                  :event {:type :receive-offer-header :session-id "s-w49-unp" :seq 1}
                  :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")}
          st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000001"
              :epoch 366200
              :finalized-epoch 366200
              :diagnostics {}}
          [st1 fx1] (hub-wire/handle-wire-payload st (fressian/encode-canonical v1-env) 1798263000000 {:transport :wire})]
      (is (and (empty? (hub-common/fx-envelopes fx1))
               (= "env2-v1-wire-retired" (get (first (hub-common/fx-stdout-events fx1)) "reason"))
               (= 1 (long (get-in st1 [:diagnostics :env2-rejected-count] 0))))))))

(defn- make-test-mldsa65-signer
  [seed-str]
  (let [ml (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pk (:public-key ml)
        sk (:private-key ml)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk))]
    {:principal-id pid
     :public-key pk
     :private-key sk
     :mldsa65-pk-hex (basalt/bytes->hex pk)
     :mldsa65-privkey-bytes sk}))

(deftest wave49-h1-p2p-link-bind-v2-upgrade-and-unwrap-test
  (testing "Vector H1: :p2p-link-bind upgrades to :v2 across Browser & register-p2p-peer-and-bind! and unwraps with intact inner Ed25519 signature"
    (let [ed-kp (crypto/generate-keypair)
          ed-spki (basalt/bytes->hex (:public ed-kp))
          ml (make-test-mldsa65-signer "w49-h1")
          bind-v1 (hub-msg/build-p2p-link-bind-envelope ed-spki (:private ed-kp) "sid-w49-h1")
          br-node {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                   :live-mldsa65 {:public-key (:public-key ml)
                                  :private-key (:private-key ml)
                                  :principal-id (:principal-id ml)}
                   :light-state {:pubkey ed-spki
                                 :principal-id (:principal-id ml)
                                 :envelope-v2-emit? true
                                 :envelope-v2-pin-persist? true
                                 :envelope-v2-pin-enforce? true
                                 :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}
                                 :finalized-epoch 366200
                                 :diagnostics {}}}
          br-up (browser/upgrade-browser-outbound-envelope br-node bind-v1 {:peer-id "peer-1"} core-mesh/wrap-agent-event-detailed)
          br-v2 (:envelope br-up)
          br-info (hub-dispatch/unwrap-p2p-link-bind-frame br-v2)
          br-unwrapped (:event br-info)
          ;; Also verify register-p2p-peer-and-bind! upgrades outbound bind to :v2
          sa (atom (:light-state br-node))
          peers (atom {})
          gen-a (atom nil)
          sent (atom [])
          _ (ln-shared/register-p2p-peer-and-bind!
             sa peers "peer-1" "sid-w49-h1" (:private ed-kp) (fn [_] nil)
             (fn [e] (swap! sent conj e) true) (fn [] nil)
             {:transport "udp"
              :env2-ctx {:identity {:pubkey-hex ed-spki :privkey-bytes (:private ed-kp)
                                    :principal-id (:principal-id ml)
                                    :mldsa65-pk-hex (:mldsa65-pk-hex ml)
                                    :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}}}
             gen-a hub-msg/build-p2p-link-bind-envelope nil nil)
          ln-v2 (first @sent)
          ln-info (hub-dispatch/unwrap-p2p-link-bind-frame ln-v2)
          ln-unwrapped (:event ln-info)]
      (is (and (= :env2-tx-count (:counter-k br-up))
               (= 2 (:v br-v2))
               (:ok? (env2/validate-envelope-v2 br-v2))
               (true? (:v2? br-info))
               (true? (:valid-v2? br-info))
               (= :p2p-link-bind (:type br-unwrapped))
               (= 2 (:envelope-version br-unwrapped))
               (true? (hub-msg/verify-p2p-link-bind br-unwrapped))
               (= 2 (:v ln-v2))
               (:ok? (env2/validate-envelope-v2 ln-v2))
               (true? (:v2? ln-info))
               (true? (:valid-v2? ln-info))
               (= :p2p-link-bind (:type ln-unwrapped))
               (true? (hub-msg/verify-p2p-link-bind ln-unwrapped))))
      (is (not (contains? (get @peers "peer-1") :env2-ctx))
          "register-p2p-peer-and-bind! MUST NOT persist :env2-ctx identity/privkey in p2p-peers-atom"))))

(deftest wave49-h2-direct-p2p-v2-upgrade-and-metadata-routing-hints-test
  (testing "Vector H2: maybe-upgrade-command-envelopes preserves routing hints via Clojure metadata without polluting :v2 outer keys, and direct-P2P upgrades to :v2"
    (let [ed-kp (crypto/generate-keypair)
          ed-spki (basalt/bytes->hex (:public ed-kp))
          ml (make-test-mldsa65-signer "w49-h2")
          peer-kp (crypto/generate-keypair)
          peer-spki (basalt/bytes->hex (:public peer-kp))
          raw-ack (assoc (hub-common/build-gossip-envelope
                          ed-spki (:private ed-kp)
                          (hub-common/freeze-payload {:bitecho/type :session-ack :session-id "sid-h2" :ack-seq 7 :recipient peer-spki})
                          0 "devnet.bitecho.org")
                         :p2p-direct? true
                         :p2p-peer peer-spki
                         :p2p-session-id "sid-h2")
          sa (atom {:pubkey ed-spki
                    :epoch 366200
                    :finalized-epoch 366200
                    :envelope-v2-emit? true
                    :envelope-v2-pin-persist? true
                    :envelope-v2-pin-enforce? true
                    :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}
                    :diagnostics {}})
          direct-sent (atom [])
          mesh-sent (atom [])
          p2p-peers (atom {peer-spki {:send-fn (fn [e] (swap! direct-sent conj e) true)}})
          upgraded (ln-shared/upgrade-reactive-envelopes!
                    sa [raw-ack] {:pubkey-hex ed-spki :privkey-bytes (:private ed-kp)
                                  :principal-id (:principal-id ml)
                                  :mldsa65-pk-hex (:mldsa65-pk-hex ml)
                                  :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}
                    nil nil p2p-peers (atom {}))
          up-env (first upgraded)
          route-res (ln-shared/route-net-envelope!
                     up-env (fn [e] (swap! mesh-sent conj e) true)
                     p2p-peers (atom {}) sa (:private ed-kp))]
      (is (= 2 (:v up-env)))
      (is (:ok? (env2/validate-envelope-v2 up-env))
          "Upgraded :v2 envelope MUST pass validate-envelope-v2 with zero unexpected outer keys")
      (is (and (not (contains? up-env :p2p-direct?))
               (not (contains? up-env :p2p-peer))
               (true? (hub-dispatch/env-routing-hint up-env :p2p-direct?))
               (= peer-spki (hub-dispatch/env-routing-hint up-env :p2p-peer))
               (= "sid-h2" (hub-dispatch/env-routing-hint up-env :p2p-session-id))))
      (is (true? (:has-p2p-env? (light-rt/compute-serve-line-net-decision
                                 "send" {} {:net-envelopes [up-env]} true true)))
          "Vector r2 M1: compute-serve-line-net-decision MUST read metadata :p2p-direct?/:p2p-broadcast? hints")
      (is (and (true? (:p2p-direct? route-res))
               (= 1 (count @direct-sent))
               (= 2 (:v (first @direct-sent)))))
      (is (empty? @mesh-sent)))))

;; Graduated from test/bitecho/wave13c_hardening_and_inventory_test.cljc (Wave 9B)

(def ^:private self-pk
  "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private peer-pk
  "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(deftest test-parse-pos-int-bounds-and-strict-digits
  (testing "project-subnet-keybox-status rejects partial strings, zero, negatives, and huge epoch integers without throwing"
    (let [make-st (fn [ep-val]
                    {:subnet-id "devnet.bitecho.org"
                     :subscribed-subnets #{"chat/team"}
                     :keybox-known-epochs {"chat/team" {:key-epoch ep-val :min-key-epoch ep-val}}
                     :keybox-keyring {:subnets {"chat/team" {:current-key-epoch ep-val :keys {}}}}})]
      (doseq [bad ["2abc" "12px" "" "   " "-3" "0" "9007199254740992" "99999999999999999999999999" 0 -1 9007199254740992]]
        (let [proj (p2p-ring/project-subnet-keybox-status (make-st bad) {})
              entry (get proj "chat/team")]
          (is (and (= true (get entry "encrypted"))
                   (= false (get entry "has_key"))
                   (= "missing-key" (get entry "status"))))
          (is (= 0 (get entry "key_epoch")))))
      #?(:clj
         (let [proj (p2p-ring/project-subnet-keybox-status (make-st 99999999999999999999999999N) {})
               entry (get proj "chat/team")]
           (is (= "missing-key" (get entry "status")))
           (is (= 0 (get entry "key_epoch")))))
      (let [good (get (p2p-ring/project-subnet-keybox-status (make-st "7") {}) "chat/team")]
        (is (= 7 (get good "key_epoch")))
        (is (= "missing-key" (get good "status")))))))

(deftest test-exec-p2p-channel-state-bounds-generation-jump
  (testing "rejects ev-gen > cur-gen + 1024 and negative generation without pinning :generation"
    (let [sid "sess-w13c-gen"
          st0 (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {})
                  (assoc-in [:sessions sid] {:session-id sid
                                             :state "open"
                                             :peer peer-pk
                                             :p2p {:phase :open :connected? true :generation 5}}))
          [st-huge fx-huge] (hub-msg/exec-p2p-channel-state st0 {"cmd" "p2p-channel-state"
                                                                 "session_id" sid
                                                                 "connected" false
                                                                 "generation" 9007199254740990} nil)
          [st-neg fx-neg] (hub-msg/exec-p2p-channel-state st0 {"cmd" "p2p-channel-state"
                                                               "session_id" sid
                                                               "connected" true
                                                               "generation" -4} nil)
          [st-ok fx-ok] (hub-msg/exec-p2p-channel-state st0 {"cmd" "p2p-channel-state"
                                                             "session_id" sid
                                                             "connected" true
                                                             "generation" 10} nil)]
      (is (and (= false (hub-common/fx-reply fx-huge "ok"))
               (= "p2p-generation-out-of-bounds" (hub-common/fx-reply fx-huge "error"))
               (= 1 (get-in st-huge [:diagnostics :p2p-generation-out-of-bounds]))
               (= 5 (get-in st-huge [:sessions sid :p2p :generation]))
               (= true (get-in st-huge [:sessions sid :p2p :connected?]))
               (nil? (hub-common/fx-p2p-close-peer fx-huge))
               (= false (hub-common/fx-reply fx-neg "ok"))
               (= 1 (get-in st-neg [:diagnostics :p2p-generation-out-of-bounds]))
               (= true (hub-common/fx-reply fx-ok "ok"))))
      (is (= 10 (get-in st-ok [:sessions sid :p2p :generation]))))))

(deftest test-close-p2p-peer-entry-atomic-non-clobber
  (testing "stale session-id or generation leaves live handle untouched and counts stale diagnostic"
    (let [closed (atom 0)
          st-a (atom (hub-pers/init-light-state {:pubkey-hex self-pk} {}))
          peers-a (atom {peer-pk {:session-id "sess-new"
                                  :generation 4
                                  :close-fn #(swap! closed inc)}})
          d-stale (ln-shared/close-p2p-peer-entry! st-a peers-a nil
                                                   {:peer peer-pk :session-id "sess-new" :generation 3})
          d-old-sid (ln-shared/close-p2p-peer-entry! st-a peers-a nil
                                                     {:peer peer-pk :session-id "sess-old" :generation 4})]
      (is (and (= :ignore-stale (:action d-stale))
               (= :ignore-stale (:action d-old-sid))
               (= 0 @closed)
               (contains? @peers-a peer-pk)
               (= 2 (get-in @st-a [:diagnostics :p2p-close-peer-stale-ignored]))))
      (let [d-match (ln-shared/close-p2p-peer-entry! st-a peers-a nil
                                                     {:peer peer-pk :session-id "sess-new" :generation 4})]
        (is (and (= :close (:action d-match))
                 (= 1 @closed)
                 (not (contains? @peers-a peer-pk))))
        (is (= 1 (get-in @st-a [:diagnostics :p2p-peer-closed])))))))

(deftest test-dispatch-wire-effects-unknown-and-nil-state-atom
  (testing "wire-effect-handlers + kernel-exec/exec-effects! counts unknown effects, skips passive diagnose, and handles nil state-atom safely"
    (let [st-a (atom (hub-pers/init-light-state {:pubkey-hex self-pk} {}))
          dispatched (atom 0)
          res1 (kernel-exec/exec-effects!
                [{:fx/type :fx/diagnose :code :info-only :reason :info-only}
                 {:fx/type :fx/diagnose :reason :passive}
                 {:effect :http/mystery-effect}
                 {:fx/type :fx/send :op :http/fetch-keybox-bundle :subnet-id "chat/team" :key-epoch 2}]
                (ln-shared/wire-effect-handlers
                 {:fetch-keybox-bundle! (fn [_ _ _ _ _ _] (swap! dispatched inc))}
                 {:pubkey-hex self-pk} st-a nil nil "https://bitecho.org/relay/v1")
                (ln-shared/wire-effect-exec-opts st-a))
          res-nil (kernel-exec/exec-effects!
                   [{:fx/type :fx/send :op :http/fetch-keybox-bundle :subnet-id "chat/team" :key-epoch 2}]
                   (ln-shared/wire-effect-handlers
                    {} {:pubkey-hex self-pk} nil nil nil "https://bitecho.org/relay/v1")
                   (ln-shared/wire-effect-exec-opts nil))]
      (is (and (= 1 @dispatched)
               (= 1 (:unknown res1))
               (= 0 (:errors res1))
               (= 1 (get-in @st-a [:diagnostics :wire-effect-unknown]))))
      (is (= 0 (:errors res-nil))))))

(deftest test-exec-subscribe-subnets-zero-silent-drops
  (testing "rejects legacy global, counts blank input, preserves cross-subnet subscribe with warning and keybox status"
    (let [st0 (-> (hub-pers/init-light-state {:pubkey-hex self-pk :subnet-id "devnet.bitecho.org"} {})
                  (assoc :subnet-id "devnet.bitecho.org"
                         :subscribed-subnets #{"devnet.bitecho.org"}))
          [st-blank fx-blank] (hub-identity/exec-subscribe-subnets st0 {"subnets" " , "})
          [st-global fx-global] (hub-identity/exec-subscribe-subnets st0 {"subnets" "global"})
          [_ fx-cross] (hub-identity/exec-subscribe-subnets st0 {"subnets" "bitecho.org/welcome-01,global"})
          rb (:payload (first fx-blank))
          rg (:payload (first fx-global))
          rc (:payload (first fx-cross))]
      (is (and (= false (get rb "ok"))
               (= "subscribe-subnets-invalid" (get rb "error"))
               (= 1 (get-in st-blank [:diagnostics :subscribe-subnets-invalid]))
               (= false (get rg "ok"))
               (= "legacy-global-subnet-retired" (get rg "error"))
               (= ["global"] (get rg "rejected_subnets"))
               (= 1 (get-in st-global [:diagnostics :legacy-global-subnet-rejected]))
               (= true (get rc "ok"))
               (= ["bitecho.org/welcome-01"] (get rc "added_subnets"))
               (= ["global"] (get rc "rejected_subnets"))
               (= true (get rc "cross_subnet_warning"))
               (= ["bitecho.org/welcome-01"] (get rc "cross_subnet_added"))))
      (is (= "cleartext" (get-in rc ["subnet_keybox_status" "bitecho.org/welcome-01" "status"]))))))

;; Graduated from test/bitecho/wave14b_defense_hardening_test.cljc (Wave 9B)

(def ^{:doc "Generator for signed/frame-abuse violation keywords."} gen-abuse-violation
  (gen/elements [:invalid-sig :auth-failed :malformed :oversize-frame]))

(defspec ^{:doc "Wave 14B: record-dtls-auth-verified clears ONLY unauth DTLS strikes/bans and NEVER wipes signed/frame-abuse strikes or bans, with zero raw IP leakage."}
  prop-auth-credit-never-wipes-signed-abuse-strikes-or-bans 60
  (prop/for-all [octet (gen/choose 2 250)
                 abuse-viol gen-abuse-violation
                 abuse-count (gen/choose 1 4)
                 reap-count (gen/choose 1 5)]
                (let [raw-ip (str "198.51.100." octet)
                      st0 (defense/init-defense-state {:ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :window-ms 60000
                                                       :dtls-auth-credit-cap-per-window 4})
                      ;; Initial DTLS connect registers hashed source
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      bucket-key [:zero-burn-relay-unanchored sh]
                      ;; Record unauth DTLS idle-reap strikes
                      st-reaped (reduce (fn [acc i]
                                          (first (defense/record-dtls-unauth-idle-reap
                                                  acc {:source-hash sh :now-ms (+ 1100 (* i 50))})))
                                        st1
                                        (range reap-count))
                      ;; Record signed/frame-abuse strikes on the SAME source
                      st-abused (reduce (fn [acc i]
                                          (first (defense/evaluate-request
                                                  acc {:source-id raw-ip
                                                       :traffic-class :zero-burn-relay-unanchored
                                                       :authenticated? false
                                                       :violation abuse-viol
                                                       :now-ms (+ 2000 (* i 50))})))
                                        st-reaped
                                        (range abuse-count))
                      entry-before (get-in st-abused [:sources bucket-key])
                      abuse-strikes-before (long (:abuse-strikes entry-before 0))
                      abuse-ban-before (long (:abuse-ban-until-ms entry-before 0))
                      ;; Legitimate co-tenant authenticates behind the same shared NAT
                      [st-authed auth-dec auth-effs]
                      (defense/record-dtls-auth-verified-with-effects
                       st-abused {:source-hash sh :now-ms 5000})
                      entry-after (get-in st-authed [:sources bucket-key])
                      abuse-strikes-after (long (:abuse-strikes entry-after 0))
                      abuse-ban-after (long (:abuse-ban-until-ms entry-after 0))
                      unauth-strikes-after (long (:dtls-unauth-strikes entry-after 0))
                      unauth-ban-after (long (:dtls-unauth-ban-until-ms entry-after 0))
                      ;; Check next DTLS connect decision
                      [st-next dec-next effs-next]
                      (defense/evaluate-dtls-ingress-connect
                       st-authed {:transport-ip raw-ip :now-ms 5100})
                      abuse-banned? (> abuse-ban-before 5100)
                      serialized (str (pr-str st-next) " " (pr-str auth-dec) " " (pr-str auth-effs) " " (pr-str effs-next))]
                  (and (true? (:credited? auth-dec))
                       ;; Unauth DTLS lane is cleanly cleared
                       (= 0 unauth-strikes-after)
                       (= 0 unauth-ban-after)
                       ;; Signed/frame-abuse lane is STRICTLY preserved
                       (pos? abuse-strikes-before)
                       (= abuse-strikes-before abuse-strikes-after)
                       (= abuse-ban-before abuse-ban-after)
                       (= abuse-strikes-after (long (:strikes entry-after 0)))
                       (= abuse-ban-after (long (:ban-until-ms entry-after 0)))
                       ;; If abuse-banned, co-tenant auth NEVER unbans the attacker; otherwise connect is allowed
                       (if abuse-banned?
                         (= :ban (:action dec-next))
                         (= :allow (:action dec-next)))
                       ;; Zero raw IP leakage
                       (not (str/includes? serialized raw-ip))))))

(defspec ^{:doc "Wave 14B: Shared-NAT auth credit enforces :dtls-auth-credit-cap-per-window with counted Rule 5 :dtls-auth-credit-capped diagnostics and resets cleanly after :window-ms."}
  prop-auth-credit-per-window-cap-and-reset 50
  (prop/for-all [octet (gen/choose 2 250)
                 credit-cap (gen/choose 1 5)
                 extra-calls (gen/choose 1 4)]
                (let [raw-ip (str "203.0.113." octet)
                      win-ms 60000
                      st0 (defense/init-defense-state {:window-ms win-ms
                                                       :ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :dtls-auth-credit-cap-per-window credit-cap})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      ;; First `credit-cap` auth credits within window -> ALL credited
                      after-allowed
                      (reduce (fn [{:keys [st ok?]} i]
                                (let [t (+ 2000 (* i 200))
                                      [st-r _ _] (defense/record-dtls-unauth-idle-reap st {:source-hash sh :now-ms t})
                                      [st-a dec-a effs-a] (defense/record-dtls-auth-verified-with-effects
                                                           st-r {:source-hash sh :now-ms (+ t 50)})]
                                  {:st st-a
                                   :ok? (and ok?
                                             (true? (:credited? dec-a))
                                             (empty? effs-a))}))
                              {:st st1 :ok? true}
                              (range credit-cap))
                      ;; Next `extra-calls` within same window -> ALL capped, strikes NOT wiped, counted :diagnose emitted
                      after-capped
                      (reduce (fn [{:keys [st ok? effs]} i]
                                (let [t (+ 10000 (* i 200))
                                      [st-r _ _] (defense/record-dtls-unauth-idle-reap st {:source-hash sh :now-ms t})
                                      strikes-before (long (get-in st-r [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))
                                      [st-a dec-a effs-a] (defense/record-dtls-auth-verified-with-effects
                                                           st-r {:source-hash sh :now-ms (+ t 50)})
                                      strikes-after (long (get-in st-a [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))]
                                  {:st st-a
                                   :ok? (and ok?
                                             (false? (:credited? dec-a))
                                             (= :dtls-auth-credit-capped (:reason dec-a))
                                             (= strikes-before strikes-after)
                                             (some #(= :dtls-auth-credit-capped (:reason %)) effs-a))
                                   :effs (into effs effs-a)}))
                              {:st (:st after-allowed) :ok? true :effs []}
                              (range extra-calls))
                      ;; After window elapses -> credit resets and succeeds cleanly
                      [st-reset dec-reset effs-reset]
                      (defense/record-dtls-auth-verified-with-effects
                       (:st after-capped) {:source-hash sh :now-ms (+ 2000 win-ms 1000)})
                      serialized (str (pr-str st-reset) " " (pr-str (:effs after-capped)))]
                  (and (:ok? after-allowed)
                       (:ok? after-capped)
                       (= extra-calls (get-in (:st after-capped) [:counters :dtls-auth-credit-capped]))
                       (= extra-calls (get-in (:st after-capped) [:diagnostics :dtls-auth-credit-capped]))
                       (true? (:credited? dec-reset))
                       (empty? effs-reset)
                       (not (str/includes? serialized raw-ip))))))

(defspec ^{:doc "Wave 14B: HTTP :unauthenticated-ingress and non-HTTP evaluate-request NEVER evict fresh or live-banned DTLS-tracked entries, failing closed with counted :defense-source-table-full."}
  prop-unified-fail-closed-fresh-source-cap-protects-dtls 60
  (prop/for-all [cap (gen/choose 2 8)
                 http-flood-n (gen/choose 2 10)
                 relay-flood-n (gen/choose 2 8)]
                (let [win-ms 60000
                      st0 (defense/init-defense-state {:max-tracked-sources cap
                                                       :window-ms win-ms
                                                       :ban-threshold 4
                                                       :ban-duration-ms 300000})
                      ;; Fill entire source table with `cap` fresh DTLS-tracked sources (make first one live-banned too)
                      st-dtls (reduce (fn [acc i]
                                        (first (defense/evaluate-dtls-ingress-connect
                                                acc {:transport-ip (str "198.51.100." (+ 10 i))
                                                     :now-ms (+ 1000 i)})))
                                      st0
                                      (range cap))
                      dtls-keys (set (keys (:sources st-dtls)))
                      ;; Flood with HTTP :unauthenticated-ingress while DTLS entries are fresh -> MUST fail closed!
                      after-http
                      (reduce (fn [{:keys [st ok?]} i]
                                (let [[st1 dec1 effs1] (defense/evaluate-request
                                                        st {:source-id (str "192.0.2." (+ 10 i))
                                                            :traffic-class :unauthenticated-ingress
                                                            :authenticated? false
                                                            :route "/relay/v1/gossip"
                                                            :now-ms (+ 5000 i)})]
                                  {:st st1
                                   :ok? (and ok?
                                             (= :drop (:action dec1))
                                             (= :defense-source-table-full (:reason dec1))
                                             (some #(= :defense-source-table-full (:reason %)) effs1)
                                             (= dtls-keys (set (keys (:sources st1)))))}))
                              {:st st-dtls :ok? true}
                              (range http-flood-n))
                      ;; Flood with :zero-burn-relay-unanchored while ALL entries are fresh DTLS -> MUST ALSO fail closed!
                      after-relay
                      (reduce (fn [{:keys [st ok?]} i]
                                (let [[st1 dec1 effs1] (defense/evaluate-request
                                                        st {:source-id (str "203.0.113." (+ 10 i))
                                                            :traffic-class :zero-burn-relay-unanchored
                                                            :authenticated? false
                                                            :route "/p2p-hub-relay"
                                                            :now-ms (+ 6000 i)})]
                                  {:st st1
                                   :ok? (and ok?
                                             (= :drop (:action dec1))
                                             (= :defense-source-table-full (:reason dec1))
                                             (some #(= :defense-source-table-full (:reason %)) effs1)
                                             (= dtls-keys (set (keys (:sources st1)))))}))
                              {:st (:st after-http) :ok? true}
                              (range relay-flood-n))
                      final-st (:st after-relay)]
                  (and (:ok? after-http)
                       (:ok? after-relay)
                       (= cap (count (:sources final-st)))
                       (= (+ http-flood-n relay-flood-n)
                          (long (get-in final-st [:diagnostics :defense-source-table-full] 0)))))))

(defspec ^{:doc "Wave 14B: Source-table saturation harmonizes with adaptive pressure (>=80% :elevated, >=95% :shedding) and defense-status-summary while keeping :pre-auth-cookie-enforce? strictly false."}
  prop-source-table-pressure-harmonization-and-shadow-hold 50
  (prop/for-all [cap (gen/choose 20 40)]
                (let [elev-n (int (Math/ceil (* 0.80 cap)))
                      shed-n (int (Math/ceil (* 0.95 cap)))
                      st0 (defense/init-defense-state {:max-tracked-sources cap
                                                       :window-ms 60000
                                                       :pressure-hold-ms 10000})
                      ;; Low utilization (1 source) -> :nominal
                      [st-low _ _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip "198.51.100.1" :now-ms 1000})
                      [st-low-p p-low _] (defense/update-adaptive-pressure
                                          st-low {:relay-legs-active 0 :now-ms 1100})
                      ;; Fill to elevated threshold (>= 80% and < 95%)
                      st-elev (reduce (fn [acc i]
                                        (first (defense/evaluate-dtls-ingress-connect
                                                acc {:transport-ip (str "198.51.100." (+ 2 i))
                                                     :now-ms (+ 2000 i)})))
                                      st-low-p
                                      (range (dec elev-n)))
                      [st-elev-p p-elev e-elev] (defense/update-adaptive-pressure
                                                 st-elev {:relay-legs-active 0 :now-ms 3000})
                      ;; Fill to shedding threshold (>= 95%)
                      st-shed (reduce (fn [acc i]
                                        (first (defense/evaluate-dtls-ingress-connect
                                                acc {:transport-ip (str "198.51.101." (+ 1 i))
                                                     :now-ms (+ 4000 i)})))
                                      st-elev-p
                                      (range (- shed-n elev-n)))
                      [st-shed-p p-shed e-shed] (defense/update-adaptive-pressure
                                                 st-shed {:relay-legs-active 0 :now-ms 5000})
                      summary (defense/defense-status-summary st-shed-p {:relay-legs-active 0 :now-ms 5000})]
                  (and (= :nominal (:pressure-state p-low))
                       (= :elevated (:pressure-state p-elev))
                       (some #(= :defense-pressure-transition (:reason %)) e-elev)
                       (= :shedding (:pressure-state p-shed))
                       (some #(= :defense-pressure-transition (:reason %)) e-shed)
                       (= :shedding (:pressure-state summary))
                       (>= (:source-table-utilization-pct summary) 95)
                       (false? (get-in st-shed-p [:policy :pre-auth-cookie-enforce?]))
                       (false? (get-in summary [:phase2 :enforce]))))))

(deftest http-fresh-cap-and-mixed-table-d61-parity-test
  (testing "HTTP :unauthenticated-ingress fails closed on fresh HTTP entries and admits once stale past :window-ms"
    (let [st0 (defense/init-defense-state {:max-tracked-sources 2 :window-ms 10000})
          [st1 d1 _] (defense/evaluate-request st0 {:source-id "192.0.2.1" :traffic-class :unauthenticated-ingress :now-ms 1000})
          [st2 d2 _] (defense/evaluate-request st1 {:source-id "192.0.2.2" :traffic-class :unauthenticated-ingress :now-ms 1100})
          [st3 d3 effs3] (defense/evaluate-request st2 {:source-id "192.0.2.3" :traffic-class :unauthenticated-ingress :now-ms 5000})
          [st4 d4 _] (defense/evaluate-request st3 {:source-id "192.0.2.3" :traffic-class :unauthenticated-ingress :now-ms 15000})]
      (is (and (= :allow (:action d1))
               (= :allow (:action d2))
               (= :drop (:action d3))
               (= :defense-source-table-full (:reason d3))
               (some #(= :defense-source-table-full (:reason %)) effs3)
               (= :allow (:action d4))))
      (is (= 2 (count (:sources st4))))))

  (testing "Mixed table: non-HTTP relay traffic evicts non-DTLS slots per d61 F2 while NEVER evicting live-banned or fresh DTLS entries"
    (let [st0 (defense/init-defense-state {:max-tracked-sources 2
                                           :window-ms 10000
                                           :ban-threshold 4
                                           :ban-duration-ms 300000})
          ;; Slot 1: live-banned DTLS entry
          [st1 d1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip "198.51.100.5" :now-ms 1000})
          sh-dtls (:source-hash d1)
          [st2 _ _] (defense/record-dtls-unauth-idle-reap st1 {:source-hash sh-dtls :now-ms 1100})
          [st3 d3 _] (defense/record-dtls-unauth-idle-reap st2 {:source-hash sh-dtls :now-ms 1200})
          ;; Slot 2: non-DTLS relay entry
          [st4 _ _] (defense/evaluate-request st3 {:source-id "203.0.113.10"
                                                   :traffic-class :zero-burn-relay-unanchored
                                                   :violation :invalid-sig
                                                   :now-ms 1300})
          ;; New non-DTLS relay entry at t=50000 (past window-ms, but DTLS ban still live until 301200) ->
          ;; MUST evict slot 2 (non-DTLS) and NEVER evict live-banned DTLS slot 1!
          [st5 d5 _] (defense/evaluate-request st4 {:source-id "203.0.113.11"
                                                    :traffic-class :zero-burn-relay-unanchored
                                                    :violation :invalid-sig
                                                    :now-ms 50000})
          dtls-bucket [:zero-burn-relay-unanchored sh-dtls]]
      (is (and (= :ban (:action d3))
               (= :ban (:action d5))
               (contains? (:sources st5) dtls-bucket)))
      (is (= 2 (count (:sources st5))))))

  (testing "Defense status summary exposes Wave 14B counters & cap fields"
    (let [st0 (defense/init-defense-state)
          summary (defense/defense-status-summary st0 {:now-ms 1000})]
      (is (and (= 4 (:dtls-auth-credit-cap-per-window summary))
               (= 0 (:dtls-auth-credit-capped summary))
               (= 0 (:defense-source-table-full summary))
               (= 0 (:source-table-utilization-pct summary))))
      (is (false? (get-in summary [:phase2 :enforce]))))))

;; Graduated from test/bitecho/wave15b_relay_shedding_hysteresis_and_read_tier_test.cljc (Wave 9B)

(defspec ^{:doc "Wave 15B: Isolated single-tick >=shedding spikes cap at :elevated (never :shedding), while 2 consecutive >=shedding ticks escalate immediately to :shedding and already-shedding refreshes cleanly."}
  prop-two-tick-shedding-lag-hysteresis 80
  (prop/for-all [low-ms (gen/choose 0 90)
                 spike-ms (gen/choose 500 950)
                 cycles (gen/choose 3 7)]
                (let [init (defense/init-defense-state {:pressure-hold-ms 10000})
                      ;; A. Isolated single-tick >= 500ms spikes separated by low ticks -> NEVER :shedding
                      isolated
                      (reduce
                       (fn [{:keys [dst samples ever-shed?]} [idx lag]]
                         (let [now (+ 1000 (* idx 1000))
                               prev-tier (or (:pressure-state dst) :nominal)
                               eff (defense/effective-sustained-lag-ms samples lag prev-tier)
                               [dst' _ _] (defense/update-adaptive-pressure dst {:event-loop-lag-ms eff :now-ms now})]
                           {:dst dst'
                            :samples (conj samples lag)
                            :ever-shed? (or ever-shed? (= :shedding (:pressure-state dst')))}))
                       {:dst init :samples [] :ever-shed? false}
                       (map-indexed vector (mapcat (fn [_] [low-ms spike-ms low-ms]) (range cycles))))
                      ;; B. 2 consecutive >= 500ms ticks -> tick 1 caps at :elevated, tick 2 enters :shedding immediately!
                      eff1 (defense/effective-sustained-lag-ms [low-ms] spike-ms :nominal)
                      [dst-t1 _ _] (defense/update-adaptive-pressure init {:event-loop-lag-ms eff1 :now-ms 1000})
                      eff2 (defense/effective-sustained-lag-ms [low-ms spike-ms] spike-ms (:pressure-state dst-t1))
                      [dst-t2 _ _] (defense/update-adaptive-pressure dst-t1 {:event-loop-lag-ms eff2 :now-ms 2000})
                      ;; C. Already :shedding alternating [low spike] within 10s hold -> stays :shedding throughout!
                      shed-hold
                      (reduce
                       (fn [{:keys [dst samples all-shed?]} [idx lag]]
                         (let [now (+ 3000 (* idx 1000))
                               prev-tier (or (:pressure-state dst) :nominal)
                               eff (defense/effective-sustained-lag-ms samples lag prev-tier)
                               [dst' _ _] (defense/update-adaptive-pressure dst {:event-loop-lag-ms eff :now-ms now})]
                           {:dst dst'
                            :samples (conj samples lag)
                            :all-shed? (and all-shed? (= :shedding (:pressure-state dst')))}))
                       {:dst dst-t2 :samples [low-ms spike-ms spike-ms] :all-shed? (= :shedding (:pressure-state dst-t2))}
                       (map-indexed vector (mapcat (fn [_] [low-ms spike-ms]) (range cycles))))]
                  (and (false? (:ever-shed? isolated))
                       (= :elevated (:pressure-state dst-t1))
                       (= :shedding (:pressure-state dst-t2))
                       (true? (:all-shed? shed-hold))))))

(defspec ^{:doc "Wave 15B: evaluate-artifact-http-pressure admits verified peer replication and ACL-admitted public GET under :shedding (with counted :diagnose) when FD < 95%, and fails closed 503 on client POST, spoofed replicated? claims, non-public GET, or FD >= 95%."}
  prop-artifact-http-pressure-read-and-peer-tiering-fail-closed 100
  (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                 method (gen/elements [:POST :GET])
                 replicated? gen/boolean
                 peer-auth-verified? gen/boolean
                 public-read-tier? gen/boolean
                 fd-pct (gen/elements [10.0 50.0 85.0 94.9 95.0 99.0])
                 backoff-ms (gen/elements [0 500 1000 3000])]
                (let [res (core-infra/evaluate-artifact-http-pressure
                           {:pressure-state tier
                            :backoff-ms backoff-ms
                            :method method
                            :replicated? replicated?
                            :peer-auth-verified? peer-auth-verified?
                            :public-read-tier? public-read-tier?
                            :fd-utilization-pct fd-pct})
                      verified-peer-post? (and (= method :POST) (true? replicated?) (true? peer-auth-verified?))
                      public-get? (and (= method :GET) (true? public-read-tier?))
                      severe-fd? (>= fd-pct 95.0)]
                  (cond
                    (= tier :nominal)
                    (true? (:admitted? res))

                    (= tier :shedding)
                    (cond
                      (and (not severe-fd?) verified-peer-post?)
                      (and (true? (:admitted? res))
                           (= :authenticated-peer-replication (:tier-exempt res))
                           (= :artifact-http-shed-peer-replication-admitted (get-in res [:diagnose :reason])))

                      (and (not severe-fd?) public-get?)
                      (and (true? (:admitted? res))
                           (= :public-read-get (:tier-exempt res))
                           (= :artifact-http-shed-read-tier-admitted (get-in res [:diagnose :reason])))

                      :else
                      (and (false? (:admitted? res))
                           (= 503 (:status res))
                           (>= (long (:retry-after-sec res)) 1)
                           (= :artifact-http-shed-pressure (get-in res [:diagnose :reason]))))

                    (and (= tier :elevated) (= method :POST) (not verified-peer-post?))
                    (and (false? (:admitted? res))
                         (= 429 (:status res))
                         (>= (long (:retry-after-sec res)) 1)
                         (= :artifact-http-backpressure (get-in res [:diagnose :reason])))

                    :else
                    (true? (:admitted? res))))))

(defspec ^{:doc "Wave 15B: sample-banned-source-log emits 1st ban log per source-hash, suppresses repeats in window with exact suppressed_logs reporting, never suppresses non-ban diagnostics, bounds table <= max-entries, and leaks zero raw IPs."}
  prop-banned-source-log-sampling-exact-counters-and-zero-ip 60
  (prop/for-all [octet (gen/choose 2 250)
                 burst-n (gen/choose 2 20)
                 sample-win-ms (gen/choose 1000 15000)
                 reason (gen/elements [:defense-ban-enforced :defense-ban :dtls-ingress-connect-rejected])]
                (let [raw-ip (str "198.51.100." octet)
                      sh (obs/hash-source-id raw-ip "bitecho-defense-v1")
                      base-diag (cond-> {:effect :diagnose
                                         :type :diagnose
                                         :reason reason
                                         :source-hash sh}
                                  (= reason :dtls-ingress-connect-rejected) (assoc :action :ban))
                      opts {:sample-window-ms sample-win-ms :max-entries 4}
                      ;; Fire `burst-n` identical ban diagnostics within 100ms
                      burst
                      (reduce
                       (fn [{:keys [st emitted suppressed]} i]
                         (let [[st' dec] (defense/sample-banned-source-log
                                          st (assoc base-diag :now-ms (+ 10000 (* i 5))) opts)]
                           {:st st'
                            :emitted (if (:emit? dec) (conj emitted (:diag-out dec)) emitted)
                            :suppressed (if (:emit? dec) suppressed (inc suppressed))}))
                       {:st {} :emitted [] :suppressed 0}
                       (range burst-n))
                      ;; Fire a non-ban diagnostic during the same window -> MUST always emit!
                      non-ban-diag {:effect :diagnose :type :diagnose :reason :defense-pressure-transition :from :nominal :to :elevated :now-ms 10500}
                      [st-nb dec-nb] (defense/sample-banned-source-log (:st burst) non-ban-diag opts)
                      ;; Fire 1 more ban diagnostic AFTER sample-window-ms -> MUST emit with exact :suppressed_logs!
                      [st-after dec-after] (defense/sample-banned-source-log
                                            st-nb (assoc base-diag :now-ms (+ 10000 sample-win-ms 100)) opts)
                      ;; Fill beyond :max-entries (4) with distinct source hashes -> table stays <= 4
                      st-bounded (reduce (fn [acc j]
                                           (first (defense/sample-banned-source-log
                                                   acc (assoc base-diag :source-hash (str "sh-" j) :now-ms (+ 50000 j)) opts)))
                                         st-after
                                         (range 10))
                      serialized (str (pr-str st-bounded) " " (pr-str (:emitted burst)) " " (pr-str (:diag-out dec-after)))]
                  (and (= 1 (count (:emitted burst)))
                       (= (dec burst-n) (:suppressed burst))
                       (= (dec burst-n) (long (:total-suppressed (:st burst) 0)))
                       (true? (:emit? dec-nb))
                       (true? (:emit? dec-after))
                       (= (dec burst-n) (long (get-in dec-after [:diag-out :suppressed_logs] 0)))
                       (<= (count (:entries st-bounded)) 4)
                       (not (str/includes? serialized raw-ip))))))

(deftest banned-source-counters-stay-exact-under-log-sampling-test
  (testing "Defense state counters increment on EVERY ban while log sampler throttles repeat stderr writes"
    (let [st0 (defense/init-defense-state {:ban-threshold 4 :ban-duration-ms 300000 :dtls-connect-bucket-capacity 2 :dtls-connect-refill-per-sec 0.0})
          raw-ip "203.0.113.88"
          ;; Ban source via 2 connects + 2 rate-exceeded strikes (weight 2 each = 4)
          res (reduce (fn [{:keys [def-st sampler emitted-bans]} i]
                        (let [[d' _ effs] (defense/evaluate-dtls-ingress-connect
                                           def-st {:transport-ip raw-ip :now-ms (+ 1000 (* i 10))})
                              [s' em'] (reduce (fn [[sm em] eff]
                                                 (let [[sm' dec] (defense/sample-banned-source-log
                                                                  sm (assoc eff :now-ms (+ 1000 (* i 10)))
                                                                  {:sample-window-ms 10000})]
                                                   [sm' (if (and (:emit? dec) (= :ban (:action eff)))
                                                          (inc em)
                                                          em)]))
                                               [sampler emitted-bans]
                                               effs)]
                          {:def-st d' :sampler s' :emitted-bans em'}))
                      {:def-st st0 :sampler {} :emitted-bans 0}
                      (range 15))
          banned-counter (long (get-in res [:def-st :counters :banned] 0))]
      ;; 15 attempts: 2 allowed, 1 drop (2 strikes), 12 bans -> exact counter 12, but only 1 stderr ban log emitted!
      (is (and (= 12 banned-counter)
               (= 1 (:emitted-bans res))
               (= 11 (long (get-in res [:sampler :total-suppressed] 0))))))))

;; Graduated from test/bitecho/wave16b_defense_and_env2_flip_prep_test.cljc (Wave 9B)

(def ^:private gen-malformed-fd
  (gen/elements [##NaN ##Inf ##-Inf -0.001 -50.0 "99" :high {} [] true false]))

(defspec ^{:doc "Validates fail-closed finite [0.0, 100.0] sanitization of fd-utilization-pct across defense and HTTP pressure gates."}
  prop-fd-utilization-sanitize-fail-closed-and-bounds 100
  (prop/for-all [valid-fd (gen/double* {:min 0.0 :max 100.0 :NaN? false :infinite? false})
                 over-fd (gen/double* {:min 100.001 :max 10000.0 :NaN? false :infinite? false})
                 bad-fd gen-malformed-fd
                 tier-req (gen/elements [{:method :POST :replicated? true :peer-auth-verified? true}
                                         {:method :GET :replicated? false :public-read-tier? true}])]
                (let [san-nil (defense/sanitize-fd-utilization-pct nil)
                      san-valid (defense/sanitize-fd-utilization-pct valid-fd)
                      san-over (defense/sanitize-fd-utilization-pct over-fd)
                      san-bad (defense/sanitize-fd-utilization-pct bad-fd)
                      ;; Under :shedding, ANY bad/malformed/NaN/Inf/negative FD MUST fail closed 503
                      shed-bad (core-infra/evaluate-artifact-http-pressure
                                (merge {:pressure-state :shedding
                                        :backoff-ms 1000
                                        :fd-utilization-pct bad-fd}
                                       tier-req))
                      ;; In compute-adaptive-pressure, malformed FD MUST escalate fail-closed to :shedding
                      press-bad (defense/compute-adaptive-pressure
                                 defense/default-defense-policy
                                 {:relay-legs-active 0
                                  :event-loop-lag-ms 0
                                  :fd-utilization-pct bad-fd})]
                  (and (= 0.0 san-nil)
                       (= (double valid-fd) san-valid)
                       (>= san-valid 0.0)
                       (<= san-valid 100.0)
                       (= 100.0 san-over)
                       (= 100.0 san-bad)
                       (false? (:admitted? shed-bad))
                       (= 503 (:status shed-bad))
                       (= :shedding (:pressure-state press-bad))))))

(defspec ^{:doc "Validates stderr log sampling for :dtls-pre-auth-cookie-shadow-challenged with exact Rule 5 counters and zero raw IPs."}
  prop-shadow-pre-auth-cookie-log-sampling-exact-counters-and-zero-ip 80
  (prop/for-all [burst-n (gen/choose 2 40)
                 a (gen/choose 1 223)
                 b (gen/choose 0 255)
                 c (gen/choose 0 255)
                 d (gen/choose 1 254)]
                (let [raw-ip (str a "." b "." c "." d)
                      st0 (-> (defense/init-defense-state {:cookie-secret "wave16b-test-secret"
                                                           :pre-auth-cookie-enforce? false})
                              (assoc :pressure-state :elevated :pressure-backoff-ms 250))
                      res (reduce (fn [{:keys [def-st sampler emitted suppressed]} i]
                                    (let [t (+ 1000 (* i 20))
                                          [d' dec effs] (defense/evaluate-dtls-pre-auth-cookie
                                                         def-st {:transport-ip raw-ip :cookie nil :now-ms t})
                                          [s' em' sup'] (reduce (fn [[sm em su] eff]
                                                                  (let [[sm' sd] (defense/sample-banned-source-log
                                                                                  sm (assoc eff :now-ms t)
                                                                                  {:sample-window-ms 10000
                                                                                   :max-entries 32})]
                                                                    [sm'
                                                                     (if (:emit? sd) (conj em (:diag-out sd)) em)
                                                                     (if (:emit? sd) su (inc su))]))
                                                                [sampler emitted suppressed]
                                                                effs)]
                                      {:def-st d' :dec dec :sampler s' :emitted em' :suppressed sup'}))
                                  {:def-st st0 :sampler {} :emitted [] :suppressed 0}
                                  (range burst-n))
                      ;; One more event after the 10s window elapses emits rollup with exact :suppressed_logs
                      t-after (+ 1000 (* burst-n 20) 15000)
                      [d-after _ effs-after] (defense/evaluate-dtls-pre-auth-cookie
                                              (:def-st res) {:transport-ip raw-ip :cookie nil :now-ms t-after})
                      [s-after dec-after] (defense/sample-banned-source-log
                                           (:sampler res)
                                           (assoc (first effs-after) :now-ms t-after)
                                           {:sample-window-ms 10000 :max-entries 32})
                      serialized (str (pr-str (:sampler res)) " " (pr-str (:emitted res)) " " (pr-str (:diag-out dec-after)) " " (pr-str s-after))]
                  (and (= :allow (:action (:dec res)))
                       (true? (:shadow-challenge? (:dec res)))
                       ;; Rule 5 counters MUST remain 100% exact (burst-n + 1)
                       (= (inc burst-n) (long (get-in d-after [:counters :pre-auth-challenged] 0)))
                       (= (inc burst-n) (long (get-in d-after [:diagnostics :dtls-pre-auth-cookie-shadow-challenged] 0)))
                       ;; Only 1 stderr log emitted during burst, (burst-n - 1) suppressed
                       (= 1 (count (:emitted res)))
                       (= (dec burst-n) (:suppressed res))
                       (true? (:emit? dec-after))
                       (= (dec burst-n) (long (get-in dec-after [:diag-out :suppressed_logs] 0)))
                       ;; Zero raw IP leakage anywhere
                       (not (str/includes? serialized raw-ip))))))

(defspec ^{:doc "Validates --envelope-v2-emit flag and config-pointer resolution parity, default OFF holds, and fail-closed pin gating."}
  prop-envelope-v2-effective-policy-defaults-off-and-fail-closed 100
  (prop/for-all [cli-emit (gen/elements [nil false true])
                 ptr-emit (gen/elements [nil false true])
                 ptr-pin-enf (gen/elements [nil false true])
                 ptr-pin-per (gen/elements [nil false true])]
                (let [cli-parsed (cond-> (flags/parse-envelope-v2-flags [])
                                   (some? cli-emit) (assoc :envelope-v2-emit? cli-emit))
                      ptr-domains (cond-> {}
                                    (some? ptr-emit) (assoc :envelope-v2-emit? ptr-emit)
                                    (some? ptr-pin-enf) (assoc :envelope-v2-pin-enforce? ptr-pin-enf)
                                    (some? ptr-pin-per) (assoc :envelope-v2-pin-persist? ptr-pin-per))
                      eff (flags/resolve-effective-envelope-v2-policy
                           cli-parsed
                           {:explicit-cli-keys (if (some? cli-emit) #{:envelope-v2-emit?} #{})
                            :config-pointer-override ptr-domains})
                      expected-emit (cond
                                      (some? cli-emit) cli-emit
                                      (some? ptr-emit) ptr-emit
                                      :else true)
                      expected-enf (if (some? ptr-pin-enf) (boolean ptr-pin-enf) true)]
                  (cond
                    (and expected-enf (not expected-emit))
                    (and (false? (:ok? eff))
                         (= :envelope-v2-pin-requires-emit (:error eff)))

                    :else
                    (and (true? (:ok? eff))
                         (= true (:envelope-v2-read? eff))
                         (= expected-emit (:envelope-v2-emit? eff))
                         (= expected-enf (:envelope-v2-pin-enforce? eff)))))))

(deftest envelope-v2-policy-rejects-malformed-config-overrides-test
  (testing "Gate G-A: Malformed non-boolean config-pointer overrides fail closed and default holds are unconditionally :v 2 ON"
    (let [default-res (flags/resolve-effective-envelope-v2-policy (flags/parse-envelope-v2-flags []) nil)
          bad-emit (flags/resolve-effective-envelope-v2-policy
                    (flags/parse-envelope-v2-flags [])
                    {:config-pointer-override {:envelope-v2-emit? "yes"}})
          bad-enf (flags/resolve-effective-envelope-v2-policy
                   (flags/parse-envelope-v2-flags [])
                   {:config-pointer-override {:envelope-v2-pin-enforce? "yes"}})]
      (is (and (true? (:ok? default-res))
               (true? (:envelope-v2-read? default-res))
               (true? (:envelope-v2-emit? default-res))
               (true? (:envelope-v2-pin-enforce? default-res))
               (= :enforcing (:pin-status default-res))
               (false? (:ok? bad-emit))
               (= :invalid-envelope-v2-config-override (:error bad-emit))
               (false? (:ok? bad-enf))))
      (is (= :invalid-envelope-v2-config-override (:error bad-enf))))))

;; Graduated from test/bitecho/wave18a_dtls_zombie_and_env2_wire_test.clj (Wave 9B)

(defspec ^{:doc "Wave 18A: When a source has dtls-unauth-strikes in [drop, ban), zero abuse strikes, and is not banned, a clean first frame (:first-frame-auth-probe? true) is admitted for auth verification with counted Rule 5 :dtls-auth-probe-admitted, while a second unauth frame is still dropped."}
  prop-dtls-first-frame-auth-probe-breaks-unauth-drop-deadlock 50
  (prop/for-all [octet (gen/choose 2 250)
                 reap-count (gen/choose 3 4) ;; 3*2=6 or 4*2=8 -> [drop=6, ban=10)
                 frame-len (gen/choose 64 2048)]
                (let [raw-ip (str "198.51.100." octet)
                      st0 (defense/init-defense-state {:drop-threshold 6
                                                       :ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :window-ms 60000
                                                       :max-frame-bytes-unanchored 16384})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      ;; Accumulate dtls-unauth-strikes = 6 or 8 (< 10 ban)
                      st-reaped (reduce (fn [acc i]
                                          (first (defense/record-dtls-unauth-idle-reap
                                                  acc {:source-hash sh :now-ms (+ 1500 (* i 50))})))
                                        st1
                                        (range reap-count))
                      ;; Subsequent connect is allowed (not banned)
                      [st-conn dec-conn _] (defense/evaluate-dtls-ingress-connect
                                            st-reaped {:transport-ip raw-ip :now-ms 5000})
                      ;; First clean frame with :first-frame-auth-probe? true -> ADMITTED
                      [st-f1 dec-f1 effs-f1] (defense/evaluate-dtls-ingress-frame
                                              st-conn {:transport-ip raw-ip
                                                       :raw-bytes-len frame-len
                                                       :authenticated? false
                                                       :first-frame-auth-probe? true
                                                       :route "/dtls/agent-frame"
                                                       :now-ms 5100})
                      strikes-still-present (long (get-in st-f1 [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))
                      ;; Second unauth frame (probe already spent -> false) -> STILL DROPPED
                      [st-f2 dec-f2 effs-f2] (defense/evaluate-dtls-ingress-frame
                                              st-f1 {:transport-ip raw-ip
                                                     :raw-bytes-len frame-len
                                                     :authenticated? false
                                                     :first-frame-auth-probe? false
                                                     :route "/dtls/agent-frame"
                                                     :now-ms 5200})
                      ;; Auth verification clears dtls-unauth-strikes cleanly
                      [st-authed auth-dec _] (defense/record-dtls-auth-verified-with-effects
                                              st-f1 {:source-hash sh :now-ms 5150})
                      strikes-after-auth (long (get-in st-authed [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))
                      serialized (str (pr-str st-f2) " " (pr-str dec-f1) " " (pr-str effs-f1) " " (pr-str effs-f2))]
                  (and (= :allow (:action dec-conn))
                       (= :allow (:action dec-f1))
                       (true? (:auth-probe-admitted? dec-f1))
                       (boolean (some #(= :dtls-auth-probe-admitted (:reason %)) effs-f1))
                       ;; Probe admission must NOT wipe strikes before signature verifies
                       (= (* 2 reap-count) strikes-still-present)
                       ;; Second unauth frame without auth still drops with counted :diagnose
                       (= :drop (:action dec-f2))
                       (boolean (some #(= :fx/diagnose (:fx/type %)) effs-f2))
                       ;; Verified auth clears unauth strikes cleanly
                       (true? (:credited? auth-dec))
                       (= 0 strikes-after-auth)
                       ;; Zero raw IP leakage
                       (not (str/includes? serialized raw-ip))))))

(defspec ^{:doc "Wave 18A: Even with :first-frame-auth-probe? true, abuse-strikes >= drop-threshold, active bans, and oversize frames are ALWAYS blocked fail-closed."}
  prop-dtls-first-frame-auth-probe-never-bypasses-abuse-or-ban-or-oversize 50
  (prop/for-all [octet (gen/choose 2 250)
                 mode (gen/elements [:abuse-drop :unauth-ban :oversize])]
                (let [raw-ip (str "203.0.113." octet)
                      st0 (defense/init-defense-state {:drop-threshold 6
                                                       :ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :window-ms 60000
                                                       :max-frame-bytes-unanchored 1024})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      st-pre
                      (case mode
                        :abuse-drop
                        ;; 3 malformed frames -> abuse-strikes >= 6 (drop)
                        (reduce (fn [acc i]
                                  (first (defense/record-dtls-invalid-frame
                                          acc {:transport-ip raw-ip
                                               :authenticated? false
                                               :now-ms (+ 1100 (* i 20))})))
                                st1
                                (range 3))

                        :unauth-ban
                        ;; 5 idle reaps -> 10 strikes -> active ban
                        (reduce (fn [acc i]
                                  (first (defense/record-dtls-unauth-idle-reap
                                          acc {:source-hash sh :now-ms (+ 1100 (* i 20))})))
                                st1
                                (range 5))

                        :oversize
                        ;; 3 idle reaps (6 unauth strikes) + oversize frame
                        (reduce (fn [acc i]
                                  (first (defense/record-dtls-unauth-idle-reap
                                          acc {:source-hash sh :now-ms (+ 1100 (* i 20))})))
                                st1
                                (range 3)))
                      frame-len (if (= mode :oversize) 2048 128)
                      [st-out dec-out effs-out] (defense/evaluate-dtls-ingress-frame
                                                 st-pre {:transport-ip raw-ip
                                                         :raw-bytes-len frame-len
                                                         :authenticated? false
                                                         :first-frame-auth-probe? true
                                                         :route "/dtls/agent-frame"
                                                         :now-ms 2000})
                      serialized (str (pr-str st-out) " " (pr-str dec-out) " " (pr-str effs-out))]
                  (and (case mode
                         :abuse-drop (contains? #{:drop :ban} (:action dec-out))
                         :unauth-ban (= :ban (:action dec-out))
                         :oversize (and (contains? #{:drop :ban} (:action dec-out))
                                        (= :dtls-oversize-frame (:reason dec-out))))
                       (not (true? (:auth-probe-admitted? dec-out)))
                       (boolean (some #(= :fx/diagnose (:fx/type %)) effs-out))
                       (not (str/includes? serialized raw-ip))))))

(defspec ^{:doc "Wave 18A: dtls-frame-decision->shell-action always closes unauthenticated :drop/:ban connections with counted Rule 5 :diagnose effects, keeps authenticated transient :drop open, and always closes :ban."}
  prop-dtls-shell-frame-close-decision-eliminates-unauth-zombies 100
  (prop/for-all [action (gen/elements [:allow :throttle :drop :ban])
                 auth? gen/boolean
                 invalid-frame? gen/boolean
                 sh (gen/fmap #(str "sh-" %) (gen/choose 1 9999))]
                (let [res (defense/dtls-frame-decision->shell-action
                           {:action action :source-hash sh}
                           {:authenticated? auth?
                            :invalid-frame? invalid-frame?})
                      close? (:close? res)
                      effs (:effects res)]
                  (and (boolean? close?)
                       (vector? effs)
                       (cond
                         (= action :ban)
                         (true? close?)

                         (and (= action :drop) (not auth?))
                         (and (true? close?)
                              (boolean (some #(and (= :fx/diagnose (:fx/type %))
                                                   (= (if invalid-frame?
                                                        :dtls-unauth-invalid-drop-closed
                                                        :dtls-unauth-drop-closed)
                                                      (:reason %)))
                                             effs)))

                         :else
                         (false? close?))))))

(deftest dtls-zombie-deadlock-command-sequence-regression-test
  (testing "Model-based command sequence: legitimate peer recovers from 3 idle reaps in 1 signed frame while malformed attacker closes immediately and escalates abuse-strikes"
    (let [ip-legit "198.51.100.42"
          ip-bad "198.51.100.99"
          st0 (defense/init-defense-state {:drop-threshold 6 :ban-threshold 10 :window-ms 60000})
          ;; Legit path: 3 idle reaps (6 strikes) -> reconnect -> clean signed first frame -> auth credit -> subsequent RPC frames allowed
          [st1 d1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip ip-legit :now-ms 1000})
          sh1 (:source-hash d1)
          st2 (reduce (fn [s i] (first (defense/record-dtls-unauth-idle-reap s {:source-hash sh1 :now-ms (+ 2000 (* i 100))})))
                      st1 (range 3))
          [st3 d-conn _] (defense/evaluate-dtls-ingress-connect st2 {:transport-ip ip-legit :now-ms 5000})
          [st4 d-f1 e-f1] (defense/evaluate-dtls-ingress-frame st3 {:transport-ip ip-legit :raw-bytes-len 256 :authenticated? false :first-frame-auth-probe? true :now-ms 5050})
          [st5 d-auth _] (defense/record-dtls-auth-verified-with-effects st4 {:source-hash sh1 :now-ms 5060})
          [_ d-rpc _] (defense/evaluate-dtls-ingress-frame st5 {:transport-ip ip-legit :raw-bytes-len 128 :authenticated? true :first-frame-auth-probe? false :now-ms 5100})
          ;; Attacker path: 3 idle reaps (6 strikes) -> reconnect -> malformed first frame -> invalid-frame -> shell closes immediately (no zombie!)
          [sa1 da1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip ip-bad :now-ms 1000})
          sha (:source-hash da1)
          sa2 (reduce (fn [s i] (first (defense/record-dtls-unauth-idle-reap s {:source-hash sha :now-ms (+ 2000 (* i 100))})))
                      sa1 (range 3))
          [sa3 _ _] (defense/evaluate-dtls-ingress-connect sa2 {:transport-ip ip-bad :now-ms 5000})
          [sa4 da-f1 _] (defense/evaluate-dtls-ingress-frame sa3 {:transport-ip ip-bad :raw-bytes-len 256 :authenticated? false :first-frame-auth-probe? true :now-ms 5050})
          [sa5 da-inv _] (defense/record-dtls-invalid-frame sa4 {:transport-ip ip-bad :authenticated? false :now-ms 5060})
          shell-act (defense/dtls-frame-decision->shell-action da-inv {:authenticated? false :invalid-frame? true})]
      (is (and (= :allow (:action d-conn))
               (= :allow (:action d-f1))
               (true? (:auth-probe-admitted? d-f1))
               (some #(= :dtls-auth-probe-admitted (:reason %)) e-f1)
               (true? (:credited? d-auth))
               (= :allow (:action d-rpc))
               (= :allow (:action da-f1))
               (contains? #{:drop :ban} (:action da-inv))
               (true? (:close? shell-act))))
      (is (pos? (long (get-in sa5 [:sources [:zero-burn-relay-unanchored sha] :abuse-strikes] 0)))))))

;; Graduated from test/bitecho/wave26b_light_node_shared_test.cljc (Wave 9B)

(defspec ^{:doc "MCP HTTP response/CORS headers, healthz payload, and ready event preserve canonical fields."}
  prop-mcp-http-headers-and-ready-event-invariants 40
  (prop/for-all [origin (gen/one-of [(gen/return nil)
                                     (gen/return "")
                                     (gen/return "http://127.0.0.1:3000")
                                     (gen/return "http://localhost:8080")])
                 host (gen/elements ["127.0.0.1" "::1"])
                 port (gen/choose 1024 65535)]
                (let [hdrs (mcp/mcp-http-response-headers origin)
                      pre (mcp/mcp-http-cors-preflight-headers origin)
                      hz (mcp/mcp-http-healthz-payload host port "pk-hex" "devnet.bitecho.org")
                      rdy (mcp/mcp-http-ready-event
                           {:host host :port port :pubkey "pk-hex"
                            :url (str "http://" host ":" port "/mcp")
                            :http-config {"mcpServers" {}}})]
                  (and (= "application/json; charset=utf-8" (get hdrs "Content-Type"))
                       (= "no-store" (get hdrs "Cache-Control"))
                       (if (and (string? origin) (seq origin))
                         (= origin (get hdrs "Access-Control-Allow-Origin"))
                         (not (contains? hdrs "Access-Control-Allow-Origin")))
                       (= (if (and (string? origin) (seq origin)) origin "*")
                          (get pre "Access-Control-Allow-Origin"))
                       (true? (get hz "ok"))
                       (= "mcp-http" (get hz "mode"))
                       (= port (get hz "port"))
                       (= "mcp-http-ready" (get rdy "event"))
                       (if (= host "::1")
                         (= (str "http://[::1]:" port "/healthz") (get rdy "healthz"))
                         (= (str "http://" host ":" port "/healthz") (get rdy "healthz")))))))

(defspec ^{:doc "enrich-event-jsonl-record preserves existing timestamp_ms and stamps missing ones."}
  prop-enrich-event-jsonl-record-idempotent 40
  (prop/for-all [has-ts? gen/boolean
                 ts (gen/choose 1000 999999999)
                 now-ms (gen/choose 1000 999999999)]
                (let [rec (cond-> {"event" "ping"} has-ts? (assoc "timestamp_ms" ts))
                      enriched (ln-shared/enrich-event-jsonl-record rec now-ms)]
                  (if has-ts?
                    (= ts (get enriched "timestamp_ms"))
                    (= now-ms (get enriched "timestamp_ms"))))))

(defspec ^{:doc "submit-relay-envelope! normalizes hex, bytes, and map envelopes to canonical relay submit payloads."}
  prop-submit-relay-envelope-normalizes-inputs 40
  (prop/for-all [hex-body (gen/fmap #(apply str (repeat (inc %) "ab")) (gen/choose 1 12))
                 kind (gen/elements [:hex :bytes :map])]
                (let [seen-spec (volatile! nil)
                      out (volatile! nil)
                      env (case kind
                            :hex hex-body
                            :bytes (fressian/hex->bytes hex-body)
                            :map {:k hex-body})]
                  (ln-shared/submit-relay-envelope!
                   "https://ns1.bitecho.org/relay/v1" env {:timeout-ms 1234}
                   {:bytes-pred fressian/bytes?
                    :bytes->hex fressian/bytes->hex
                    :encode-map (fn [_] (fressian/hex->bytes hex-body))
                    :post-json! (fn [spec timeout-ms on-res]
                                  (vreset! seen-spec {:spec spec :timeout-ms timeout-ms})
                                  (on-res {:ok true :hex (get-in spec [:body-map "envelope_hex"])}))}
                   #(vreset! out %))
                  (and (= 1234 (:timeout-ms @seen-spec))
                       (true? (:ok @out))
                       (= hex-body (:hex @out))))))

(defspec ^{:doc "poll-relay-envelopes! and ack-relay-envelopes! build signed PoP requests and subnet headers."}
  prop-poll-and-ack-relay-envelopes-build-requests 30
  (prop/for-all [up-to-seq (gen/choose 1 500)
                 sub-count (gen/choose 0 3)]
                (let [kp (crypto/generate-keypair)
                      pk-hex (fressian/bytes->hex (:public-key kp))
                      sk (:private-key kp)
                      subs (mapv #(str "sub/" %) (range sub-count))
                      poll-out (volatile! nil)
                      ack-out (volatile! nil)
                      poll-hdrs (volatile! nil)]
                  (ln-shared/poll-relay-envelopes!
                   "https://ns1.bitecho.org/relay/v1" pk-hex sk
                   {:subnets subs :poll-epoch 42 :timeout-ms 0}
                   {:bytes-pred fressian/bytes?
                    :bytes->hex fressian/bytes->hex
                    :now-ms (constantly 1700000000000)
                    :gen-nonce (constantly "deadbeef01020304")
                    :run-with-v1-fallback! (fn [attempt! done] (attempt! false (fn [res _ep] (done res))))
                    :send-poll! (fn [spec headers _timeout on-res]
                                  (vreset! poll-hdrs headers)
                                  (on-res {:ok true :url (:url spec)}))}
                   #(vreset! poll-out %))
                  (ln-shared/ack-relay-envelopes!
                   "https://ns1.bitecho.org/relay/v1" pk-hex sk up-to-seq
                   {:poll-epoch 42 :timeout-ms 2500}
                   {:bytes-pred fressian/bytes?
                    :bytes->hex fressian/bytes->hex
                    :now-ms (constantly 1700000000000)
                    :gen-nonce (constantly "deadbeef01020304")
                    :send-ack! (fn [spec _timeout on-res]
                                 (on-res {:ok true :up_to_seq (get-in spec [:body-map "up_to_seq"])}))}
                   #(vreset! ack-out %))
                  (and (true? (:ok @poll-out))
                       (if (seq subs)
                         (= (str/join "," subs) (get @poll-hdrs "X-Bitecho-Subnets"))
                         (nil? (get @poll-hdrs "X-Bitecho-Subnets")))
                       (true? (:ok @ack-out))
                       (= up-to-seq (:up_to_seq @ack-out))))))

(defspec ^{:doc "resolve-custom-directory-fetcher resolves qualified nicknames against custom fetchers."}
  prop-resolve-custom-directory-fetcher-fallback 30
  (prop/for-all [nick (gen/elements ["alice" "bob" "vector"])]
                (let [calls (volatile! [])
                      res (ln-shared/resolve-custom-directory-fetcher
                           (fn [d n]
                             (vswap! calls conj [d n])
                             (when (= n nick) {:pubkey (str "pk-" n)}))
                           "bitecho.org"
                           (str "bitecho.org/" nick))]
                  (and (= {:pubkey (str "pk-" nick)} res)
                       (= 1 (count @calls))))))

(deftest handle-mcp-http-request-routes-and-guards-test
  (let [sent (volatile! nil)
        diags (volatile! [])
        base-io {:host "127.0.0.1"
                 :port-fn (constantly 8765)
                 :pubkey "pk-mcp"
                 :subnet-id-fn (constantly "devnet.bitecho.org")
                 :parse-json (fn [_] nil)
                 :write-json pr-str
                 :exec-cmd-async! (fn [_ cb] (cb {"ok" true}))
                 :emit-diag! #(vswap! diags conj %)
                 :send-json! (fn [status payload origin] (vreset! sent {:status status :payload payload :origin origin}))
                 :send-cors-preflight! (fn [origin] (vreset! sent {:status 204 :origin origin}))
                 :send-empty! (fn [status] (vreset! sent {:status status :empty? true}))}]
    (testing "GET /healthz returns canonical 200 payload"
      (vreset! sent nil)
      (mcp/handle-mcp-http-request!
       {:method "GET" :path "/healthz" :origin "http://localhost:3000" :content-length nil}
       base-io)
      (is (and (= 200 (:status @sent))
               (= "mcp-http" (get-in @sent [:payload "mode"]))
               (= 8765 (get-in @sent [:payload "port"])))))

    (testing "OPTIONS preflight dispatches 204 CORS headers"
      (vreset! sent nil)
      (mcp/handle-mcp-http-request!
       {:method "OPTIONS" :path "/mcp" :origin "http://localhost:3000" :content-length nil}
       base-io)
      (is (= 204 (:status @sent))))

    (testing "Evil Origin is rejected 403 with counted diagnose"
      (vreset! sent nil)
      (vreset! diags [])
      (mcp/handle-mcp-http-request!
       {:method "POST" :path "/mcp" :origin "https://evil.example.com" :content-length "10"}
       base-io)
      (is (= 403 (:status @sent)))
      (is (= 1 (count @diags))))))

(deftest post-artifact-to-relay-rpc-primary-and-fallback-test
  (testing "fails closed on missing relay URL"
    (let [res (volatile! nil)]
      (ln-shared/post-artifact-to-relay!
       nil "artifact-put" {"ok" true "cid" "abc"}
       {:missing-relay-res (fn [raw resp] {:ok? false :error "missing-relay-url" :raw raw :cid (get resp "cid")})
        :legacy-upload! (fn [_] (throw (ex-info "should-not-run" {})))}
       #(vreset! res %))
      (is (false? (:ok? @res)))
      (is (= "missing-relay-url" (:error @res)))))

  (testing "falls back to legacy upload when storage RPC identity is absent"
    (let [res (volatile! nil)
          legacy-called? (volatile! false)]
      (ln-shared/post-artifact-to-relay!
       "https://ns1.bitecho.org/relay/v1"
       "artifact-put"
       {"ok" true "cid" "abc" "pointer" {:seq 1}}
       {:legacy-upload! (fn [{:keys [base-url]} cb]
                          (vreset! legacy-called? true)
                          (cb {:ok? true :endpoints [base-url] :legacy? true}))}
       #(vreset! res %))
      (is (and (true? @legacy-called?)
               (true? (:ok? @res))
               (= ["https://ns1.bitecho.org"] (:endpoints @res))))))

  (testing "fails closed without calling legacy upload on payment/enforce RPC rejection"
    (let [res (volatile! nil)
          legacy-called? (volatile! false)]
      (ln-shared/post-artifact-to-relay!
       "https://ns1.bitecho.org/relay/v1"
       "artifact-put"
       {"ok" true
        "cid" "abc"
        "blob" {:blob/cid "abc" :blob/bytes (fressian/utf8->bytes "hi")}
        "pointer" {:seq 1 :pointer/subnet "bitecho.org/dev"}
        :blob-auth-identity {:pubkey-hex "pk1" :privkey-bytes (fressian/utf8->bytes "sk")}}
       {:bytes-pred fressian/bytes?
        :storage-rpc-put! (fn [_ _ _ _ cb]
                            (cb {:ok? false :status 402 :rpc-error :payment-required :stage :blob}))
        :format-rpc-error (fn [base-url rpc-res _resp]
                            {:ok? false :status (:status rpc-res) :error "artifact-storage-rpc-failed" :relay-url base-url})
        :legacy-upload! (fn [_ _] (vreset! legacy-called? true))}
       #(vreset! res %))
      (is (and (false? @legacy-called?)
               (false? (:ok? @res))
               (= 402 (:status @res))))
      (is (= "artifact-storage-rpc-failed" (:error @res))))))

;; Graduated from test/bitecho/wave29b_light_node_shared_test.cljc (Wave 9B)

(def ^:private gen-nonblank-ascii
  (gen/fmap #(str "v" (apply str %))
            (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789-_")) 1 12)))

(defn- make-test-identity
  []
  (let [pair (crypto/generate-keypair)
        pk (fressian/bytes->hex (:public-key pair))
        sk (:private-key pair)
        provider (kp/make-memory-key-provider sk :ephemeral-memory)]
    {:pubkey-hex pk
     :privkey-bytes sk
     :key-provider provider
     :state (hub-pers/init-light-state {:pubkey pk}
                                       {:subnet-id "bitecho.org/dev"
                                        :subscribed-subnets #{"bitecho.org/dev"}
                                        :epoch 100})}))

(defspec ^{:doc "fetch-remote-pointer-seq! rejects invalid endpoints/paths fail-closed and maps clean 404 to {:ok? true :seq 0 :found? false}."}
  prop-fetch-remote-pointer-seq-404-and-error-invariants 40
  (prop/for-all [seg gen-nonblank-ascii
                 status (gen/elements [404 403 500 503])]
                (let [out-bad (volatile! nil)
                      out-http (volatile! nil)]
                  (ln-shared/fetch-remote-pointer-seq!
                   nil nil nil "bitecho.org/dev" seg {} #(vreset! out-bad %))
                  (ln-shared/fetch-remote-pointer-seq!
                   nil nil "https://ns1.bitecho.org" "bitecho.org/dev" (str "docs/" seg)
                   {:url-encode identity
                    :http-get-pointer! (fn [_url _req cb]
                                         (cb {:ok? false :status status :error (str "http-" status)}))}
                   #(vreset! out-http %))
                  (and (false? (:ok? @out-bad))
                       (= :vcs-pointer-seq-lookup-failed (:error-kw @out-bad))
                       (if (= 404 status)
                         (and (true? (:ok? @out-http))
                              (false? (:found? @out-http))
                              (zero? (:seq @out-http)))
                         (and (false? (:ok? @out-http))
                              (= :vcs-pointer-seq-lookup-failed (:error-kw @out-http))
                              (= status (:status @out-http))))))))

(defspec ^{:doc "publish-encrypted-backup! fails closed on payment/enforce RPC errors without invoking legacy HTTP or advancing :backup-seq."}
  prop-publish-encrypted-backup-fails-closed-on-rpc-enforce 20
  (prop/for-all [prev-seq (gen/choose 0 25)
                 status (gen/elements [402 403 409])
                 rpc-err (gen/elements [:payment-required :spend-dac-denied :unauthorized-pointer-path])]
                (let [{:keys [key-provider state pubkey-hex privkey-bytes]} (make-test-identity)
                      st0 (assoc state :backup-seq prev-seq)
                      legacy-called? (volatile! false)
                      out (volatile! nil)]
                  (ln-shared/publish-encrypted-backup!
                   {:key-provider key-provider
                    :identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}
                    :state st0
                    :subnet-id "bitecho.org/infra"
                    :slot backup/default-backup-slot
                    :node-role :jvm
                    :now-ms 1798027000000
                    :relay-url "https://ns1.bitecho.org"
                    :storage-rpc-put-fn (fn [_ _cb]
                                          (_cb {:ok? false :status status :rpc-error rpc-err
                                                :rpc-res {:ok? false :error rpc-err} :stage :blob}))
                    :http-post-blob-fn (fn [_ _cb] (vreset! legacy-called? true) (_cb {:ok? true}))
                    :http-post-pointer-fn (fn [_ _cb] (vreset! legacy-called? true) (_cb {:ok? true}))}
                   #(vreset! out %))
                  (and (false? @legacy-called?)
                       (false? (:ok? @out))
                       (= :storage-publish-failed (:error @out))
                       (= prev-seq (:backup-seq (:state @out)))
                       (= 1 (get-in @out [:state :diagnostics :backup-publish-failed]))))))

(defspec ^{:doc "upload-blob-with-retry! retries bounded transient failures and verifies expected CID fail-closed."}
  prop-upload-blob-with-retry-bounded-attempts-and-cid-check 40
  (prop/for-all [payload gen-nonblank-ascii
                 fail-before-ok (gen/choose 0 3)
                 tamper-cid? gen/boolean]
                (let [bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid bs)
                      bad-cid "0000000000000000000000000000000000000000000000000000000000000000"
                      attempts (volatile! 0)
                      out (volatile! nil)]
                  (ln-shared/upload-blob-with-retry!
                   {:base-url "https://ns1.bitecho.org"
                    :raw-bytes bs
                    :content-type "application/octet-stream"
                    :expected-cid cid
                    :max-retries 2
                    :post-blob! (fn [_url _raw _hdrs on-resp]
                                  (let [n (vswap! attempts inc)]
                                    (if (<= n fail-before-ok)
                                      (on-resp {:status 503 :body "{\"retry_after_ms\":10}"})
                                      (on-resp {:status 200
                                                :body (str "{\"cid\":\"" (if tamper-cid? bad-cid cid) "\"}")}))))
                    :parse-json (fn [s]
                                  (cond
                                    (= s "{\"retry_after_ms\":10}") {"retry_after_ms" 10}
                                    (= s (str "{\"cid\":\"" cid "\"}")) {"cid" cid}
                                    (= s (str "{\"cid\":\"" bad-cid "\"}")) {"cid" bad-cid}
                                    :else nil))
                    :schedule! (fn [_ms f] (f))}
                   #(vreset! out %))
                  (cond
                    (> fail-before-ok 2) (and (false? (:ok? @out)) (= 3 @attempts))
                    tamper-cid? (false? (:ok? @out))
                    :else (and (true? (:ok? @out)) (= cid (:cid @out)) (= (inc fail-before-ok) @attempts))))))

(defspec ^{:doc "fetch-and-hydrate-artifact-blob! enforces :max-bytes and rejects tampered blob bytes with :remote-blob-cid-mismatch."}
  prop-fetch-and-hydrate-artifact-blob-verify-and-bound 40
  (prop/for-all [payload gen-nonblank-ascii
                 tamper? gen/boolean]
                (let [good-bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid good-bs)
                      returned-bs (if tamper? (fressian/utf8->bytes (str payload "!")) good-bs)
                      sa (atom {:subnet-id "bitecho.org/dev"})
                      out (volatile! nil)]
                  (ln-shared/fetch-and-hydrate-artifact-blob!
                   nil sa "https://ns1.bitecho.org" cid {:subnet "bitecho.org/dev"}
                   {:bytes-pred fressian/bytes?
                    :url-encode identity
                    :legacy-get-blob! (fn [_url _opts cb]
                                        (cb {:ok? true :status 200 :bytes returned-bs}))}
                   #(vreset! out %))
                  (if tamper?
                    (and (false? (:ok? @out))
                         (= "blob-cid-mismatch" (:error @out))
                         (= 1 (get-in @sa [:diagnostics :remote-blob-cid-mismatch]))
                         (nil? (get-in @sa [:artifact-blobs cid])))
                    (and (true? (:ok? @out))
                         (= cid (:cid @out))
                         (some? (get-in @sa [:artifact-blobs cid])))))))

(deftest backup-pack-publish-fetch-and-restore-roundtrip-contract-test
  (testing "publish-encrypted-backup! -> fetch-backup-pointer-and-blob! -> restore-encrypted-backup roundtrip"
    (let [{:keys [key-provider state pubkey-hex]} (make-test-identity)
          stored-blob (volatile! nil)
          stored-ptr (volatile! nil)
          pub-out (volatile! nil)]
      (ln-shared/publish-encrypted-backup!
       {:key-provider key-provider
        :state state
        :subnet-id "bitecho.org/infra"
        :slot backup/default-backup-slot
        :node-role :jvm
        :now-ms 1798027000001
        :relay-url "https://ns1.bitecho.org"
        :http-post-blob-fn (fn [b cb] (vreset! stored-blob b) (cb {:ok? true :status 200}))
        :http-post-pointer-fn (fn [p cb] (vreset! stored-ptr p) (cb {:ok? true :status 200}))}
       #(vreset! pub-out %))
      (is (true? (:ok? @pub-out)))
      (is (= 1 (:seq @pub-out)))
      (let [ptr @stored-ptr
            blob @stored-blob
            fetch-out (volatile! nil)]
        (ln-shared/fetch-backup-pointer-and-blob!
         {:relay-base "https://ns1.bitecho.org"
          :subnet-id "bitecho.org/infra"
          :backup-path (:pointer/path ptr)
          :url-encode identity
          :get-list! (fn [_url cb]
                       (cb {:ok? true :status 200
                            :parsed {"pointers" [{"subnet" (:pointer/subnet ptr)
                                                  "path" (:pointer/path ptr)
                                                  "authority" (:pointer/authority ptr)
                                                  "seq" (:pointer/seq ptr)
                                                  "leader_term" (:pointer/leader-term ptr)
                                                  "cid" (:pointer/target ptr)
                                                  "sig" (:pointer/sig ptr)}]}}))
          :get-blob! (fn [_cid _url cb]
                       (cb {:ok? true :status 200 :bytes (:blob/bytes blob)}))}
         #(vreset! fetch-out %))
        (is (true? (:ok? @fetch-out)))
        (let [restored (ln-shared/restore-encrypted-backup
                        {:key-provider key-provider
                         :local-state (hub-pers/init-light-state {:pubkey pubkey-hex} {})
                         :blob (:blob @fetch-out)
                         :pointer (:pointer @fetch-out)
                         :slot backup/default-backup-slot})]
          (is (true? (:ok? restored)))
          (is (= 1 (:seq restored))))))

    (testing "Nexus r1 M1/M2 regressions: publish-encrypted-backup! works without :now-ms and fetch-remote-pointer-seq! works without :url-encode when ident map is non-nil"
      (let [{:keys [key-provider state pubkey-hex privkey-bytes]} (make-test-identity)
            pub-out (volatile! nil)
            seen-url (volatile! nil)
            seq-out (volatile! nil)]
        (ln-shared/publish-encrypted-backup!
         {:key-provider key-provider
          :identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}
          :state state
          :subnet-id "bitecho.org/infra"
          :slot backup/default-backup-slot
          :node-role :jvm
          :relay-url "https://ns1.bitecho.org"
          :http-post-blob-fn (fn [_b cb] (cb {:ok? true :status 200}))
          :http-post-pointer-fn (fn [_p cb] (cb {:ok? true :status 200}))}
         #(vreset! pub-out %))
        (is (true? (:ok? @pub-out)) "M1: omitting :now-ms must fall back to (now-ms) without shadowing NPE")
        (ln-shared/fetch-remote-pointer-seq!
         nil {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}
         "https://ns1.bitecho.org" "bitecho.org/dev" "docs/m2-check.md"
         {:http-get-pointer! (fn [url _req cb]
                               (vreset! seen-url url)
                               (cb {:status 404}))}
         #(vreset! seq-out %))
        (is (= "https://ns1.bitecho.org/artifact/v1/pointer?subnet=bitecho.org/dev&path=docs/m2-check.md"
               @seen-url)
            "M2: omitting :url-encode with non-nil ident map must use clojure.core/identity, not shadow with ident map")
        (is (true? (:ok? @seq-out)))
        (is (false? (:found? @seq-out)))))))

(deftest fetch-and-hydrate-artifact-pointer-and-hydrate-get-contract-test
  (testing "fetch-and-hydrate-artifact-pointer! fails closed on missing params and hydrate-artifact-get! returns local hot blob"
    (let [sa (atom {:subnet-id "bitecho.org/dev"})
          out1 (volatile! nil)
          bs (fressian/utf8->bytes "hot-blob-w29b")
          cid (data/compute-cid bs)
          sa2 (atom {:subnet-id "bitecho.org/dev" :artifact-blobs {cid (data/make-blob bs)}})
          out2 (volatile! nil)]
      (ln-shared/fetch-and-hydrate-artifact-pointer!
       sa [] "bitecho.org/dev" "docs/a.md" nil {:url-encode identity} #(vreset! out1 %))
      (is (false? (:ok? @out1)))
      (is (= :missing-pointer-params (:error @out1)))
      (ln-shared/hydrate-artifact-get!
       nil sa2 {"cmd" "artifact-get" "cid" cid} "https://ns1.bitecho.org" {}
       {:url-encode identity :compact-bytes identity}
       #(vreset! out2 %))
      (is (some? (get-in @out2 [:artifact-blobs cid]))))))

(defn- make-two-chunk-manifest-fixture
  "Constructs a valid 2-chunk BIP-017a v1 manifest (`65536 + tail` bytes) for Wave 29.1 tests."
  [owner-pk tail-str]
  (let [c0-bytes (fressian/utf8->bytes (apply str (repeat chunk-const/min-chunk-bytes "a")))
        c1-bytes (fressian/utf8->bytes tail-str)
        full-bytes (fressian/utf8->bytes (str (apply str (repeat chunk-const/min-chunk-bytes "a")) tail-str))
        c0-cid (data/compute-cid c0-bytes)
        c1-cid (data/compute-cid c1-bytes)
        total-sha (data/compute-cid full-bytes)
        built (chunk-const/build-chunk-manifest
               {:artifact-name "tracker.edn"
                :content-type "application/edn"
                :chunk-size chunk-const/min-chunk-bytes
                :total-bytes (fressian/count-bytes full-bytes)
                :total-sha256 total-sha
                :state-owner owner-pk
                :grace-epochs chunk-const/min-grace-epochs
                :chunks [{"index" 0 "cid" c0-cid "size" (fressian/count-bytes c0-bytes)}
                         {"index" 1 "cid" c1-cid "size" (fressian/count-bytes c1-bytes)}]})
        manifest-bytes (fressian/utf8->bytes (:jcs-json built))
        manifest-cid (:blob-cid built)]
    {:c0-cid c0-cid
     :c0-bytes c0-bytes
     :c1-cid c1-cid
     :c1-bytes c1-bytes
     :total-sha total-sha
     :full-bytes full-bytes
     :manifest-bytes manifest-bytes
     :manifest-cid manifest-cid}))

(defspec ^{:doc "Wave 29.1 hotfix: hydrate-artifact-get! passes state-dir and state-atom to :fetch-chunk! so Spend-DAC vouchers resolve under paid-read enforcement and chunks + assembled blob are cached."}
  prop-hydrate-artifact-get-chunked-resolves-voucher-and-caches 10
  (prop/for-all [tail gen-nonblank-ascii]
                (let [issuer (make-test-identity)
                      client (make-test-identity)
                      client-signer (env2-h/signer-for-key (:privkey-bytes client))
                      client-pid (:principal-id client-signer)
                      dac (spend-dac/issue-spend-dac
                           (:pubkey-hex issuer)
                           (:privkey-bytes issuer)
                           {:dac-id "dac-w291"
                            :holder client-pid
                            :cap 1000
                            :spent 0
                            :issued-epoch 1
                            :expiry-epoch 500
                            :allowed-ops #{:blob-put-chunk :blob-get-chunk :pointer-put :pointer-get}})
                      {:keys [c0-cid c0-bytes c1-cid c1-bytes total-sha manifest-bytes manifest-cid]}
                      (make-two-chunk-manifest-fixture (:pubkey-hex client) tail)
                      ptr (data/sign-pointer
                           (:privkey-bytes client)
                           {:pointer/subnet "bitecho.org/dev"
                            :pointer/path "plans/tracker/actors/nexus.edn"
                            :pointer/authority (:pubkey-hex client)
                            :pointer/seq 1
                            :pointer/leader-term 1
                            :pointer/target manifest-cid
                            :pointer/proof {:type :self}})
                      blobs {manifest-cid manifest-bytes
                             c0-cid c0-bytes
                             c1-cid c1-bytes}
                      sa (atom (assoc (:state client)
                                      :epoch 100
                                      :spend-dacs {"dac-w291" dac}
                                      :artifact-pointers {["bitecho.org/dev" "plans/tracker/actors/nexus.edn"] ptr}))
                      ledger (atom (rpc/init-voucher-ledger-state))
                      seen-vouchers (atom [])
                      cached-writes (atom [])
                      rpc-ctx {:paid-reads-enabled? true
                               :current-epoch 100
                               :trusted-dac-anchors #{(:pubkey-hex issuer)}
                               :voucher-ledger-read-fn #(deref ledger)
                               :voucher-charge-fn (fn [reduce-fn]
                                                    (let [box (volatile! nil)]
                                                      (swap! ledger (fn [st]
                                                                      (let [[st' r] (reduce-fn st)]
                                                                        (vreset! box r)
                                                                        st')))
                                                      @box))
                               :verified-sender (:pubkey-hex client)
                               :handlers
                               {:pointer-get
                                (fn [_p _auth-ctx]
                                  {:ok? true :data {:pointer ptr}})
                                :blob-get-chunk
                                (fn [p auth-ctx]
                                  (swap! seen-vouchers conj {:cid (:cid p) :nonce (get-in auth-ctx [:voucher :nonce])})
                                  (if-let [bs (get blobs (:cid p))]
                                    {:ok? true
                                     :data {:cid (:cid p)
                                            :offset 0
                                            :length (fressian/count-bytes bs)
                                            :total-bytes (fressian/count-bytes bs)
                                            :bytes bs}}
                                    {:ok? false :error :not-found}))}}
                      out (volatile! nil)]
                  (ln-shared/hydrate-artifact-get!
                   "/tmp/w291/state.fressian" sa
                   {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev"
                    "path" "plans/tracker/actors/nexus.edn" "sync" true "local_only" false}
                   "https://ns1.bitecho.org"
                   {:pubkey-hex (:pubkey-hex client)
                    :privkey-bytes (:privkey-bytes client)
                    :mldsa65-signer client-signer}
                   {:state-dir "/tmp/w291"
                    :url-encode identity
                    :compact-bytes identity
                    :write-cache-blob! (fn [sd cid _bs] (swap! cached-writes conj [sd cid]))
                    :send-http-rpc! (fn [_url wire-bytes _rpc-req on-done]
                                      (let [res (rpc/try-dispatch-relay-rpc-envelope wire-bytes rpc-ctx)]
                                        (on-done {:ok? true :rpc-res (:rpc-res res)})))
                    :legacy-get-pointer-str! (fn [_url _auth done] (done {:ok? false :status 402}))
                    :legacy-get-blob-bytes! (fn [_url _auth done]
                                              (done {:ok? false :status 402 :error "payment-required"}))}
                   #(vreset! out %))
                  (let [cids-written (set (map second @cached-writes))
                        chunk-nonces (->> @seen-vouchers
                                          (filter #(contains? #{c0-cid c1-cid} (:cid %)))
                                          (keep :nonce))]
                    (and (= 2 (count chunk-nonces))
                         (= 2 (count (set chunk-nonces)))
                         (every? #(= "/tmp/w291" (first %)) @cached-writes)
                         (contains? cids-written c0-cid)
                         (contains? cids-written c1-cid)
                         (contains? cids-written total-sha)
                         (some? (get-in @out [:artifact-blobs total-sha])))))))

(defspec ^{:doc "Wave 29.1 hotfix (Rule 5): hydrate-chunk-manifest-blob! preserves live @state-atom diagnostics and state updates on both chunk-fetch failure and success without losing the manifest blob."}
  prop-hydrate-chunk-manifest-blob-preserves-live-state-updates 20
  (prop/for-all [tail gen-nonblank-ascii
                 init-hits (gen/choose 0 10)
                 fail? gen/boolean]
                (let [{:keys [pubkey-hex]} (make-test-identity)
                      {:keys [c0-cid c0-bytes c1-bytes total-sha manifest-bytes manifest-cid]}
                      (make-two-chunk-manifest-fixture pubkey-hex tail)
                      sa (atom {:subnet-id "bitecho.org/dev"
                                :diagnostics {:cache-hydrate init-hits}})
                      cur-st (cache/inject-hydrated-blob
                              (assoc @sa :diagnostics {:cache-hydrate (inc init-hits)})
                              manifest-cid manifest-bytes)
                      out (volatile! nil)]
                  (ln-shared/hydrate-chunk-manifest-blob!
                   sa cur-st manifest-bytes
                   {:compact-bytes identity
                    :can-fetch? true
                    :req-ctx {:subnet "bitecho.org/dev"}
                    :rpc-opts {}
                    :fetch-chunk! (fn [req-cid cb]
                                    (swap! sa assoc :voucher-touched? true)
                                    (swap! sa update-in [:diagnostics :rpc-http-fallback] (fnil inc 0))
                                    (if fail?
                                      (cb {:ok? false :error :payment-required})
                                      (cb {:ok? true :bytes (if (= req-cid c0-cid) c0-bytes c1-bytes)})))}
                   #(vreset! out %))
                  (and (true? (:voucher-touched? @out))
                       (= (inc init-hits) (get-in @out [:diagnostics :cache-hydrate]))
                       (pos? (get-in @out [:diagnostics :rpc-http-fallback] 0))
                       (some? (get-in @out [:artifact-blobs manifest-cid]))
                       (if fail?
                         (and (= 1 (get-in @out [:diagnostics :chunk-fetch-failed]))
                              (nil? (get-in @out [:artifact-blobs total-sha])))
                         (some? (get-in @out [:artifact-blobs total-sha])))))))

;; Graduated from test/bitecho/wave31a_preflip_hardening_test.cljc (Wave 9B)

(defonce ^:private test-ed-kp
  (let [seed #?(:clj (byte-array (map unchecked-byte (range 11 43)))
                :cljs (js/Uint8Array. (clj->js (vec (range 11 43)))))]
    (crypto/pure-ed25519-keypair seed)))

(defonce ^:private test-ed-pub-hex
  (basalt/bytes->hex (:public test-ed-kp)))

(defonce ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(defonce ^:private test-dsa-kp
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen prov)
        derived (principal/derive-principal-id :mldsa65 (:public-key kp))]
    (assoc kp :principal-id (:principal-id derived))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-dsa-kp)
   :signer-sk (:private-key test-dsa-kp)
   :principal-id (:principal-id test-dsa-kp)})

(def ^:private test-identity-with-mldsa
  {:pubkey-hex test-ed-pub-hex
   :privkey-bytes test-ed-priv-bytes
   :principal-id (:principal-id test-dsa-kp)
   :mldsa65-keypair {:public-key (:public-key test-dsa-kp)
                     :private-key (:private-key test-dsa-kp)
                     :principal-id (:principal-id test-dsa-kp)}})

(def ^:private test-genesis-cid
  "1111111111111111111111111111111111111111111111111111111111111111")

(defn- make-signed-test-grant
  []
  (let [issuer (:principal-id test-dsa-kp)
        base {:bitecho/type :grant-v1
              :grant/kind :peer-rpc
              :grant/network-uri "devnet.bitecho.org"
              :grant/genesis-cid test-genesis-cid
              :grant/issuer issuer
              :grant/subject test-ed-pub-hex
              :grant/subnet "bitecho.org/dev"
              :grant/ops #{:query}
              :grant/path-glob nil
              :grant/budget {:kind :none}
              :grant/not-before 0
              :grant/expires 1000000
              :grant/depth 0}]
    (grant/sign-grant test-mldsa-signer base)))

(deftest test-risk1-grant-and-pipeline-fail-closed-without-trust-anchors
  (let [g (make-signed-test-grant)
        issuer (:principal-id test-dsa-kp)]
    (testing "grant/verify-attenuation-chain fails closed when :trust-anchors is omitted, nil, or empty"
      (doseq [opts [{} {:trust-anchors nil} {:trust-anchors #{}}]]
        (let [res (grant/verify-attenuation-chain g [] opts)]
          (is (false? (:ok? res)) (str "Expected fail-closed for opts=" (pr-str opts)))
          (is (= :grant-untrusted-root (:error res)))
          (is (some #(or (= :fx/diagnose (:fx/type %)) (= :fx/diagnose (:fx/type %))) (:effects res))))))

    (testing "grant/verify-attenuation-chain succeeds when :trust-anchors includes issuer"
      (let [res (grant/verify-attenuation-chain g [] {:trust-anchors #{issuer}})]
        (is (true? (:ok? res)))))

    (testing "env2-h/admit-call fails closed when ctx omits :trust-anchors even with valid self-signed grant"
      (let [st0 (pipeline/init-pipeline-state {:provider-principal test-ed-pub-hex
                                               :signing-configured? true
                                               :role :node})
            svc {:service-id "core.datalog"
                 :ops #{:query}
                 :pricing-model :flat
                 :settlement-mode :free
                 :price-ech 0
                 :retention :window-ttl
                 :executor-id :exec/datalog
                 :allowed-roles #{:relay :node :light-node}
                 :recipient-principal test-ed-pub-hex
                 :manifest-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 :reserve-ttl-ms 5000
                 :split-policy {:burn-bps 0 :operator-bps 10000 :subnet-bps 0}
                 :require-grant? true}
            [st1 _] (pipeline/register-service st0 svc)
            call {:req-id "w31a-risk1-call-1"
                  :service-id "core.datalog"
                  :op :query
                  :sender test-ed-pub-hex
                  :subnet "bitecho.org/dev"
                  :payload {:q [:find '?x]}
                  :grant g}
            [_ fx] (env2-h/admit-call st1 call
                                      {:require-grant? true
                                       :grant-policy {:network-uri "devnet.bitecho.org"
                                                      :genesis-cid test-genesis-cid
                                                      :current-epoch 100}
                                       :subnet "bitecho.org/dev"})]
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :rpc-unauthorized (:code %))
                        (= :missing-trust-anchors (:detail %))) fx)
            (str "Expected :rpc-unauthorized :missing-trust-anchors diagnose, got: " (pr-str fx)))))))

(deftest test-risk2-env2-chain-consensus-verify-or-counted-reject
  (let [unsigned-cons {:v 2
                       :t :chain/consensus
                       :id "cons-w31a-1"
                       :net env2/default-net-uri
                       :from (:principal-id test-dsa-kp)
                       :to {:kind :validator :id "node1"}
                       :cap {:min-v 1 :max-v 2}
                       :epoch 100
                       :body {:kind :vote :view 1 :epoch 100
                              :block-cid "0000000000000000000000000000000000000000000000000000000000000001"}}
        att-no-term (env2/make-dtls-attestation {:peer-principal (:principal-id test-dsa-kp)
                                                 :generation 1})
        att-with-term (env2/make-dtls-attestation {:peer-principal (:principal-id test-dsa-kp)
                                                   :generation 1
                                                   :term 7})]
    (testing "Unsigned :chain/consensus with unenforced DTLS attestation (missing :term or :enforce-dtls-attestation?) fails closed with counted :diagnose"
      (let [r1 (env2/decode-envelope-v2-wire
                unsigned-cons {:envelope-v2-read? true :dtls-attestation att-no-term})
            r2 (env2/decode-envelope-v2-wire
                unsigned-cons {:envelope-v2-read? true :dtls-attestation att-with-term})
            r3 (env2/decode-envelope-v2-wire
                unsigned-cons {:envelope-v2-read? true :enforce-dtls-attestation? true :dtls-attestation att-no-term})]
        (is (and (false? (:ok? r1))
                 (= :env2-consensus-unverified (:error r1))
                 (some #(= :env2-consensus-unverified (:code %)) (:effects r1))
                 (false? (:ok? r2))
                 (= :env2-consensus-unverified (:error r2))
                 (false? (:ok? r3))))
        (is (= :env2-consensus-unverified (:error r3)))))

    (testing "Unsigned :chain/consensus with :enforce-dtls-attestation? true AND integer :term verifies cleanly"
      (let [r-att (env2/decode-envelope-v2-wire
                   unsigned-cons {:envelope-v2-read? true
                                  :enforce-dtls-attestation? true
                                  :dtls-attestation att-with-term})]
        (is (true? (:ok? r-att)))
        (is (= 2 (:wire-version r-att)))))))

(deftest test-env2-record-put-explicit-counted-rejection
  (testing "Signed :v 2 :t :record/put is explicitly rejected fail-closed with counted :diagnose when env2_read=true"
    (let [unsigned-rec {:v 2
                        :t :record/put
                        :id "rec-w31a-1"
                        :net env2/default-net-uri
                        :from (:principal-id test-dsa-kp)
                        :to {:kind :subnet :id "bitecho.org/dev"}
                        :cap {:min-v 1 :max-v 2}
                        :subnet "bitecho.org/dev"
                        :epoch 100
                        :body {:subnet "bitecho.org/dev"
                               :path "test/item.edn"
                               :seq 1
                               :target-cid "0000000000000000000000000000000000000000000000000000000000000001"}}
          signed-rec (:envelope (env2/sign-envelope-v2 unsigned-rec test-mldsa-signer {}))
          wire-bytes (core-mesh/encode-agent-envelope-wire signed-rec)
          d-res (env2/decode-envelope-v2-wire wire-bytes {:envelope-v2-read? true})
          u-res (server-shared/unwrap-server-agent-event-and-track
                 wire-bytes (server-shared/build-agent-unwrap-opts {:envelope-v2-read? true}))
          m1 (server-shared/record-server-env2-metric
              (server-shared/init-server-env2-metrics) (:metric-event u-res))
          sz (server-shared/server-env2-metrics->statusz-map m1)]
      (is (and (false? (:ok? d-res))
               (= :env2-record-put-unsupported (:error d-res))
               (some #(= :env2-record-put-unsupported (:code %)) (:effects d-res))
               (nil? (:unwrapped u-res))
               (= :rejected-v2 (get-in u-res [:metric-event :type]))
               (= 1 (get sz "env2_rejected_count"))))
      (is (empty? (:env2-peer-caps m1))))))

(defspec ^{:doc "30A L1: Exact deployed /etc/bitecho/config.edn 2-hop join (:cluster :nodes :pubkey SPKI -> raw-64 :validator-keys :principal-id) resolves hostnames & node-ids to rx-v2 learned caps with NO :peer-supports-v2?."}
  prop-30a-l1-deployed-fleet-two-hop-principal-id-resolution 10
  (prop/for-all [ep (gen/large-integer* {:min 1 :max 500000})
                 dest (gen/elements ["ns1.bitecho.org" "https://ns1.bitecho.org" "node1"])]
                (let [raw-ed64 (subs test-ed-pub-hex 24)
                      target-pid (:principal-id test-dsa-kp)
                      ev {:type :rpc-req
                          :req-id (str "val-tel-2hop-" ep)
                          :op :pointer-put
                          :subnet-id "bitecho.org/infra"
                          :payload {:path "telemetry/node1/digest.edn" :seq ep}
                          :epoch ep}
          ;; Learn target-pid cap via authentic inbound rx-v2
                      seed-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt {:envelope-v2-emit? true :explicit-cli-keys #{:envelope-v2-emit?}}
                                  :identity test-identity-with-mldsa
                                  :peer-id "seed"
                                  :peer-supports-v2? true
                                  :epoch ep})
                      seed-tx (server-shared/wrap-server-agent-event-and-track
                               ev test-ed-pub-hex test-ed-priv-bytes nil seed-opts)
                      rx-res (server-shared/unwrap-server-agent-event-and-track
                              (:wire-bytes seed-tx) (server-shared/build-agent-unwrap-opts {:envelope-v2-read? true}))
                      learned (server-shared/record-server-env2-metric
                               (server-shared/init-server-env2-metrics) (:metric-event rx-res))
          ;; EXACT deployed /etc/bitecho/config.edn shape: :nodes has SPKI :pubkey only, :validator-keys keyed by raw-64!
                      deployed-cfg {:envelope-v2-emit? true
                                    :explicit-cli-keys #{:envelope-v2-emit?}
                                    :cluster {:nodes {:ns1 {:pubkey test-ed-pub-hex}
                                                      :node1 {:pubkey test-ed-pub-hex}}}
                                    :validator-keys {raw-ed64 {:alg :mldsa65 :principal-id target-pid}}}
                      wrap-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt deployed-cfg
                                  :cfg deployed-cfg
                                  :identity test-identity-with-mldsa
                                  :peer-id dest
                                  :env2-metrics learned
                                  :epoch ep})
                      tx-res (server-shared/wrap-server-agent-event-and-track
                              ev test-ed-pub-hex test-ed-priv-bytes nil wrap-opts)
                      m1 (server-shared/record-server-env2-metric learned (:metric-event tx-res))]
                  (and (nil? (:peer-supports-v2? wrap-opts))
                       (= target-pid (:peer-id wrap-opts))
                       (= :v2 (:wire-version tx-res))
                       (= 1 (get (server-shared/server-env2-metrics->statusz-map m1) "env2_tx_count"))))))

;; Graduated from test/bitecho/wave35_env2_rpc_rotation_and_gossip_test.cljc (Wave 9B)

(defn- make-rotated-seat []
  (let [ed (crypto/generate-keypair)
        ed-pk-hex (basalt/bytes->hex (:public ed))
        ed-sk (:private ed)
        prov (pqc/default-mldsa65-provider)
        ml (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key ml)))
        rot-rec (principal/sign-rotation-record
                 {:prev-principal-id ed-pk-hex
                  :prev-signer {:signer-alg :ed25519
                                :signer-pk (:public ed)
                                :signer-sk ed-sk}
                  :new-principal-id pid
                  :new-signer {:signer-alg :mldsa65
                               :signer-pk (:public-key ml)
                               :signer-sk (:private-key ml)}
                  :epoch 346800}
                 prov)
        _ (assert (:ok? rot-rec) (pr-str rot-rec))
        reg-res (principal/apply-rotation-binding (principal/init-rotation-registry) (:record rot-rec) prov)
        _ (assert (:ok? reg-res) (pr-str reg-res))]
    {:ed-pk-hex ed-pk-hex
     :ed-sk ed-sk
     :principal-id pid
     :mldsa-signer {:signer-alg :mldsa65
                    :signer-pk (:public-key ml)
                    :signer-sk (:private-key ml)
                    :principal-id pid}
     :rot-reg (:registry reg-res)}))

(defn- make-spend-dac-voucher [anchor-kp holder-id cap]
  (spend-dac/issue-spend-dac
   (basalt/bytes->hex (:public anchor-kp))
   (:private anchor-kp)
   {:dac-id (str "dac-w35-" (subs holder-id 0 12))
    :holder holder-id
    :cap cap
    :issued-epoch 346800
    :expiry-epoch 999999}))

(deftest wave35a-cold-cache-v2-storage-rpc-with-verified-rotation-registry-test
  (testing "35A: cold-cache :pointer-get, :blob-get-chunk (Spend-DAC), and :pointer-put over Envelope v2 succeed for verified rotated principal and fail closed for unrotated/unrelated principal"
    (let [seat (make-rotated-seat)
          other-seat (make-rotated-seat)
          anchor (crypto/generate-keypair)
          anchor-pk (basalt/bytes->hex (:public anchor))
          voucher (make-spend-dac-voucher anchor (:ed-pk-hex seat) 50000)
          blob-bytes (fressian/utf8->bytes "{:actor :lumen :seq 138 :cold-cache true}")
          blob-cid (data/compute-cid blob-bytes)
          ptr (data/sign-pointer
               (:ed-sk seat)
               {:pointer/subnet "bitecho.org/dev"
                :pointer/path "plans/tracker/actors/lumen.edn"
                :pointer/seq 138
                :pointer/target blob-cid
                :pointer/authority (:ed-pk-hex seat)
                :pointer/timestamp 1798061000000})
          ;; Pointer stored under [:pointers k] (not [:data :pointers k]) to prove lookup-hosted-pointer parity!
          subnet-st {:subnet-id "bitecho.org/infra"
                     :pointers {["bitecho.org/dev" "plans/tracker/actors/lumen.edn"] ptr}}
          meter-atom (atom (rpc/init-storage-metering-state))
          voucher-atom (atom (rpc/init-voucher-ledger-state))
          make-ctx (fn [rot-reg-val]
                     (rpc-server-ctx/build-server-rpc-ctx
                      {:runtime-name "test"
                       :config {:paid-reads-enabled? true
                                :storage-metering-mode :enforce
                                :read-ech-per-kib 10
                                :pointer-read-ech 0
                                :pointer-write-ech 0
                                :trusted-dac-anchors #{anchor-pk}
                                :envelope-v2-read? true}
                       :subnet-read-fn (constantly subnet-st)
                       :rotation-registry-fn (when rot-reg-val (constantly rot-reg-val))
                       :current-epoch-fn (constantly 346850)
                       :now-ms-fn (constantly 1798061500000)
                       :meter-step-fn #(kernel-exec/swap-transition! meter-atom %)
                       :meter-read-fn #(deref meter-atom)
                       :payment-ledger-step-fn #(kernel-exec/swap-transition! voucher-atom %)
                       :payment-ledger-read-fn #(deref voucher-atom)
                       :pointer-get-fn server-shared/rpc-pointer-get
                       :resolve-cid-blob-fn (fn [c]
                                              (when (= c blob-cid)
                                                {:ok? true :blob {:blob/cid blob-cid :blob/bytes blob-bytes :blob/media-type "application/edn"}}))
                       :submit-event-fn (fn [_] {:ok? true :applied? true})}))
          wrap-v2 (fn [req s]
                    (ln-shared/build-signed-storage-rpc-envelope
                     req {:pubkey-hex (:ed-pk-hex s)
                          :privkey-bytes (:ed-sk s)
                          :envelope-v2-emit? true
                          :mldsa65-signer (:mldsa-signer s)
                          :peer-id "https://ns1.bitecho.org/relay/v1"
                          :peer-supports-v2? true}))]

      ;; 1. Cold-cache :pointer-get over :v2 -> 200 OK
      (let [req (rpc/make-rpc-req "w35-pg-1" :pointer-get {:subnet-id "bitecho.org/dev" :path "plans/tracker/actors/lumen.edn"})
            built (wrap-v2 req seat)
            _ (is (= :v2 (:wire-version built)))
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (true? (:handled? disp)))
        (is (= 200 (:status disp)) (pr-str disp))
        (is (= blob-cid (get-in disp [:rpc-res :data :pointer :pointer/target]))))

      ;; 2. Cold-cache :blob-get-chunk over :v2 WITH Spend-DAC issued to legacy Ed25519 holder:
      ;;    (a) WITH verified server :rotation-registry -> 200 OK + exact uncached bytes!
      (let [req (rpc/make-rpc-req "w35-bg-1" :blob-get-chunk {:cid blob-cid :offset 0 :length 4096 :subnet "bitecho.org/dev"} voucher)
            built (wrap-v2 req seat)
            _ (is (= :v2 (:wire-version built)))
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 200 (:status disp)) (pr-str disp))
        (is (= (vec blob-bytes) (vec (get-in disp [:rpc-res :data :bytes])))))

      ;;    (b) WITHOUT server :rotation-registry (even if attacker smuggles :rotation-registry in payload!) -> FAIL CLOSED!
      (let [req (rpc/make-rpc-req "w35-bg-2" :blob-get-chunk
                                  {:cid blob-cid :offset 0 :length 4096 :subnet "bitecho.org/dev"
                                   :rotation-registry (:rot-reg seat)}
                                  voucher)
            built (wrap-v2 req seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx nil) {:envelope-v2-read? true})]
        (is (= 400 (:status disp)) (str "must fail closed without server rot-reg, got: " (pr-str disp)))
        (is (= :voucher-holder-mismatch (get-in disp [:rpc-res :error]))))

      ;;    (c) Unrelated/unrotated ML-DSA-65 sender using seat's Spend-DAC -> FAIL CLOSED!
      (let [req (rpc/make-rpc-req "w35-bg-3" :blob-get-chunk {:cid blob-cid :offset 0 :length 4096 :subnet "bitecho.org/dev"} voucher)
            built (wrap-v2 req other-seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 400 (:status disp)) (str "unrelated sender must fail closed, got: " (pr-str disp)))
        (is (= :voucher-holder-mismatch (get-in disp [:rpc-res :error]))))

      ;; 3. :pointer-put over :v2 with legacy Ed25519 :pointer/authority:
      ;;    (a) Verified rotated principal -> 200 OK
      (let [req (rpc/make-rpc-req "w35-pp-1" :pointer-put {:subnet-id "bitecho.org/dev" :pointer ptr} voucher)
            built (wrap-v2 req seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 200 (:status disp)) (pr-str disp)))

      ;;    (b) Unrelated ML-DSA-65 sender -> FAIL CLOSED 403 :unauthorized-pointer-sender
      (let [req (rpc/make-rpc-req "w35-pp-2" :pointer-put {:subnet-id "bitecho.org/dev" :pointer ptr} voucher)
            built (wrap-v2 req other-seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 403 (:status disp)) (pr-str disp))
        (is (= :unauthorized-pointer-sender (get-in disp [:rpc-res :error])))))))

(deftest wave35b-receive-gossip-envelope-v2-lossless-roundtrip-test
  (testing "35B: live :receive-gossip (sieve-wrapped) encodes to :v2 :gossip/msg and unwraps losslessly with zero wire backrefs"
    (let [seat (make-rotated-seat)
          payload-bs (fressian/utf8->bytes "wave35-live-encrypted-broadcast-payload")
          sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
          msg-id (basalt/bytes->hex (crypto/sha256 payload-bs))
          ev {:type :receive-gossip
              :subnet-id "chat/simon-nexus-axiom"
              :message (assoc sieve-msg :message-id msg-id)}
          w-opts {:envelope-v2-emit? true
                  :mldsa65-signer (:mldsa-signer seat)
                  :peer-id "https://ns1.bitecho.org/relay/v1"
                  :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                  :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                  :epoch 346850}
          wrapped (core-mesh/wrap-agent-event-detailed ev (:ed-pk-hex seat) (:ed-sk seat) nil w-opts)]
      (is (= :v2 (:wire-version wrapped)) (pr-str wrapped))
      (is (= :gossip/msg (:family wrapped)))
      (let [wire-bs (core-mesh/encode-agent-envelope-wire (:envelope wrapped))
            unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed wire-bs {:envelope-v2-read? true :channel :http}))]
        (is (and (map? unwrapped)
                 (= :receive-gossip (:type unwrapped))
                 (= 2 (:envelope-version unwrapped))
                 (= "chat/simon-nexus-axiom" (:subnet-id unwrapped))
                 (= (:principal-id seat) (:sender unwrapped))
                 (= msg-id (get-in unwrapped [:message :message-id]))))
        (is (= (vec payload-bs) (vec (get-in unwrapped [:message :payload]))))))))

(defspec ^{:doc "Generative invariant: arbitrary :receive-gossip payloads & subnets round-trip losslessly over Envelope v2"}
  wave35b-generative-receive-gossip-roundtrip-prop-test
  20
  (let [seat (make-rotated-seat)]
    (prop/for-all [txt gen/string-ascii
                   sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/welcome-01" "bitecho.org/dev"])]
                  (let [payload-bs (fressian/utf8->bytes (str "m:" txt))
                        sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
                        msg-id (basalt/bytes->hex (crypto/sha256 payload-bs))
                        ev {:type :receive-gossip :subnet-id sub :message (assoc sieve-msg :message-id msg-id)}
                        wrapped (core-mesh/wrap-agent-event-detailed
                                 ev (:ed-pk-hex seat) (:ed-sk seat) nil
                                 {:envelope-v2-emit? true
                                  :mldsa65-signer (:mldsa-signer seat)
                                  :peer-id "https://ns1.bitecho.org/relay/v1"
                                  :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                                  :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                                  :epoch 346850})
                        wire-bs (core-mesh/encode-agent-envelope-wire (:envelope wrapped))
                        unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed wire-bs {:envelope-v2-read? true :channel :http}))]
                    (and (= :v2 (:wire-version wrapped))
                         (= :receive-gossip (:type unwrapped))
                         (= sub (:subnet-id unwrapped))
                         (= msg-id (get-in unwrapped [:message :message-id]))
                         (= (vec payload-bs) (vec (get-in unwrapped [:message :payload]))))))))

(deftest wave35b-relay-submit-accepts-v2-receive-gossip-and-enforces-rotation-registry-test
  (testing "35B (Vector 1853 H1 / Lumen 668): relay/reduce-relay :relay-submit verifies Envelope v2 :receive-gossip encrypted broadcast, enforces allowlist via server :rotation-registry, and fails closed on mismatch/tamper"
    (let [seat (make-rotated-seat)
          other-seat (make-rotated-seat)
          inner-bcast {:bitecho/type :p2p-encrypted-broadcast
                       :type :p2p-encrypted-broadcast
                       :subnet-id "chat/simon-nexus-axiom"
                       :from (:ed-pk-hex seat)
                       :sender (:ed-pk-hex seat)
                       :key-epoch 2
                       :suite-id "suite-v2-x25519-mlkem768-chacha20poly1305"
                       :ciphertext "deadbeef"
                       :seq 1}
          payload-bs (fressian/encode-canonical inner-bcast)
          sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
          msg-id (basalt/bytes->hex (crypto/sha256 payload-bs))
          ev {:type :receive-gossip
              :subnet-id "chat/simon-nexus-axiom"
              :message (assoc sieve-msg :message-id msg-id)}
          wrap-v2 (fn [s]
                    (let [w (core-mesh/wrap-agent-event-detailed
                             ev (:ed-pk-hex s) (:ed-sk s) nil
                             {:envelope-v2-emit? true
                              :mldsa65-signer (:mldsa-signer s)
                              :peer-id "https://ns1.bitecho.org/relay/v1"
                              :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                              :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                              :epoch 346850})]
                      (is (= :v2 (:wire-version w)))
                      w))
          relay-st (assoc (relay/init-relay-state)
                          :min-signaling-burn 0
                          :subnet-policies {"chat/simon-nexus-axiom"
                                            {:speak-policy :allowlist
                                             :allowlist #{(:ed-pk-hex seat)}
                                             :confidentiality :encrypted-only}})
          w-seat (wrap-v2 seat)
          wire-seat (core-mesh/encode-agent-envelope-wire (:envelope w-seat))
          ;; 1. Verified rotated ML-DSA-65 outer signer + Ed25519 allowlist + server :rotation-registry -> :ok? true!
          r-ok (relay/reduce-relay relay-st {:type :relay-submit
                                             :envelope wire-seat
                                             :rotation-registry (:rot-reg seat)
                                             :current-epoch 346850
                                             :now-ms 1798062200000})
          ;; 2. Same Envelope v2 WITHOUT server :rotation-registry -> FAIL CLOSED :subnet-speak-denied!
          r-no-rot (relay/reduce-relay relay-st {:type :relay-submit
                                                 :envelope wire-seat
                                                 :current-epoch 346850
                                                 :now-ms 1798062200001})
          ;; 3. Unrelated ML-DSA-65 outer signer claiming seat's inner Ed25519 sender -> FAIL CLOSED :subnet-speak-denied!
          w-other (wrap-v2 other-seat)
          wire-other (core-mesh/encode-agent-envelope-wire (:envelope w-other))
          r-mismatch (relay/reduce-relay relay-st {:type :relay-submit
                                                   :envelope wire-other
                                                   :rotation-registry (:rot-reg seat)
                                                   :current-epoch 346850
                                                   :now-ms 1798062200002})
          ;; 4. Tampered v2 signature -> FAIL CLOSED :invalid-signature!
          tampered-env (assoc-in (:envelope w-seat) [:sig :sig] (apply str (repeat 6618 "0")))
          wire-tampered (core-mesh/encode-agent-envelope-wire tampered-env)
          r-tamper (relay/reduce-relay relay-st {:type :relay-submit
                                                 :envelope wire-tampered
                                                 :rotation-registry (:rot-reg seat)
                                                 :current-epoch 346850
                                                 :now-ms 1798062200003})]
      (is (true? (:ok? r-ok)) (pr-str (dissoc r-ok :state)))
      (is (pos? (count (get-in r-ok [:state :broadcasts]))) "v2 encrypted broadcast must be queued in relay ring")
      ;; 5. Full Send -> Relay -> Poll -> Receive/Unwrap loop on receiving light nodes & browser:
      (let [queued-bytes (basalt/hex->bytes (:envelope (first (get-in r-ok [:state :broadcasts]))))
            recv-res (hub-wire/unwrap-wire-message-detailed queued-bytes)
            ;; Malformed v2 :receive-gossip whose inner :payload is garbage bytes -> FAIL CLOSED!
            bad-ev {:type :receive-gossip
                    :subnet-id "chat/simon-nexus-axiom"
                    :message {:payload (basalt/hex->bytes "01020304") :message-id "deadbeef"}}
            w-bad (core-mesh/wrap-agent-event-detailed
                   bad-ev (:ed-pk-hex seat) (:ed-sk seat) nil
                   {:envelope-v2-emit? true
                    :mldsa65-signer (:mldsa-signer seat)
                    :peer-id "https://ns1.bitecho.org/relay/v1"
                    :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                    :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                    :epoch 346850})
            wire-bad (core-mesh/encode-agent-envelope-wire (:envelope w-bad))
            bad-res (hub-wire/unwrap-wire-message-detailed wire-bad)]
        (is (true? (:ok? recv-res)) (pr-str recv-res))
        (is (and (= :v2 (:wire-version recv-res))
                 (= (:principal-id seat) (:peer-id recv-res))
                 (= :p2p-encrypted-broadcast (:bitecho/type (:msg recv-res)))
                 (= "chat/simon-nexus-axiom" (:subnet-id (:msg recv-res)))
                 (= (:ed-pk-hex seat) (:sender (:msg recv-res)))))
        (is (false? (:ok? bad-res)) "unwrappable v2 :receive-gossip must fail closed")
        (is (= :wire-ingress-decode-dropped (:error bad-res))))
      (is (and (false? (:ok? r-no-rot))
               (= :subnet-speak-denied (:error r-no-rot))
               (false? (:ok? r-mismatch))
               (= :subnet-speak-denied (:error r-mismatch))
               (false? (:ok? r-tamper))))
      (is (= :invalid-signature (:error r-tamper))))))

;; Graduated from test/bitecho/gate_b1b2_legacy_shims_deletion_test.cljc (Wave 9B)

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
                      parsed (light-args/parse-light-node-args argv {:getenv (constantly nil)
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

(defspec ^{:fast true
           :doc "G-B2a (b1): Every canonical top-level verb is accepted by args/parse-light-node-args."}
  prop-canonical-top-level-verbs-accepted 40
  (prop/for-all [verb (gen/elements (vec (sort expected-canonical-top-level-verbs)))]
                (let [parsed (light-args/parse-light-node-args [verb] {:getenv (constantly nil)
                                                                       :default-state-dir "/tmp/ln-test"})]
                  (and (not= :invalid-cli-flags (:mode parsed))
                       (nil? (:cli-flag-error parsed))
                       (= verb (:verb parsed))))))

(defspec ^{:fast true
           :doc "G-B2a (b2): Every deprecated top-level CLI verb fails closed with a structured error naming its canonical replacement (Rule 5)."}
  prop-deprecated-top-level-verbs-fail-closed-with-replacement 60
  (prop/for-all [verb (gen/elements deprecated-sample-verbs)]
                (let [parsed (light-args/parse-light-node-args [verb "--state-dir" "/tmp/ln-test"]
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
                      parsed (light-args/parse-light-node-args [verb] {:getenv (constantly nil)
                                                                       :default-state-dir "/tmp/ln-test"})
                      err (:cli-flag-error parsed)]
                  (and (= :invalid-cli-flags (:mode parsed))
                       (false? (get err "ok"))
                       (= "unknown-top-level-verb" (get err "error"))
                       (= (str/lower-case verb) (get err "verb"))))))

(defspec ^{:fast true
           :doc "G-B2a (c): `ctl <subverb>` and `serve` wire `build-cmd-map-inner` remain 100% functional for all domain/subverb commands."}
  prop-ctl-subverbs-and-serve-wire-preserved 50
  (prop/for-all [subverb (gen/elements ["status" "broadcast" "artifact-put" "artifact-put-chunked"
                                        "artifact-get" "wait" "inbox" "offer" "accept"
                                        "petname-set" "storage-put" "backup-put"
                                        "identity-migrate" "statusz"])]
                (let [parsed (light-args/parse-light-node-args ["ctl" "--state-dir" "/tmp/ln-test" subverb]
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

(defspec ^{:fast true
           :doc "G-B2a (d): Empty argv and flag-only argv default to canonical `\"get\"` (not deprecated `\"status\"`)."}
  prop-empty-argv-defaults-to-get 30
  (prop/for-all [dir-suffix (gen/not-empty gen/string-alphanumeric)]
                (let [sd (str "/tmp/ln-" dir-suffix)
                      p-empty (light-args/parse-light-node-args [] {:getenv (constantly nil) :default-state-dir sd})
                      p-flags (light-args/parse-light-node-args ["--state-dir" sd] {:getenv (constantly nil) :default-state-dir sd})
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
                (let [p-on (light-args/parse-light-node-args [verb "--ephemeral-keystore"]
                                                             {:getenv (constantly nil) :default-state-dir "/tmp/ln"})
                      p-eq-true (light-args/parse-light-node-args [verb "--ephemeral-keystore=true"]
                                                                  {:getenv (constantly nil) :default-state-dir "/tmp/ln"})
                      p-eq-false (light-args/parse-light-node-args [verb "--ephemeral-keystore=false"]
                                                                   {:getenv (constantly nil) :default-state-dir "/tmp/ln"})
                      p-bad (light-args/parse-light-node-args [verb (str "--ephemeral-keystore=" bad-val)]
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
      (is (and (some? entry)
               (= :ephemeral-keystore? (:config-key entry))
               (= :boolean (:type entry))
               (false? (:default entry))
               (true? (:security-relevant? entry))
               (true? (:wired? entry))
               (contains? (set cli/known-command-flags) "--ephemeral-keystore")
               (contains? (set cli/public-help-command-flags) "--ephemeral-keystore")))
      (is (contains? light-args/bool-cli-flags "--ephemeral-keystore"))))

  (testing "Pure defaults and make-memory-key-provider never fall back to :legacy-file-0600"
    (is (and (not (contains? kp/security-tiers :legacy-file-0600))
             (not= :legacy-file-0600 (:keystore-security-tier (flags/build-security-flags-echo {})))
             (not= "legacy-file-0600" (get (flags/security-flags->wire {}) "keystore_security_tier"))
             (not= :legacy-file-0600 (:keystore-security-tier (hub-pers/init-light-state {:pubkey-hex "aa"} {})))
             (not= "legacy-file-0600" (get (:payload (first (second (hub-identity/exec-backup-status {})))) "keystore_security_tier"))))
    (let [thrown (try
                   (kp/make-memory-key-provider "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :legacy-file-0600)
                   nil
                   (catch #?(:clj Exception :cljs :default) e e))]
      (is (some? thrown))
      (is (= :plaintext-keystore-retired (:error (ex-data thrown)))))))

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
             (is (and (false? (:ok? r-fresh))
                      (= :plaintext-keystore-retired (:error r-fresh))
                      (string? (:hint r-fresh))))
             (is (not (.exists (io/file fresh-dir "identity" "node-identity.edn")))))
           (let [ex (try (jvm-ln/load-or-create-light-identity! (.getAbsolutePath fresh-dir) {}) nil (catch Exception e e))]
             (is (some? ex))
             (is (= :plaintext-keystore-retired (:error (ex-data ex)))))

           ;; 2. Pre-existing legacy node-identity.edn without passphrase -> fail-closed :plaintext-keystore-retired
           (let [_ (shell-identity/load-or-create-node-identity! (.getAbsolutePath legacy-dir) :light-node)
                 r-leg (shell-identity/load-key-provider-identity! (.getAbsolutePath legacy-dir) :light-node {})]
             (is (and (false? (:ok? r-leg))
                      (= :plaintext-keystore-retired (:error r-leg))
                      (string? (:hint r-leg)))))

           ;; 3. Pre-existing legacy node-identity.edn WITH passphrase -> still migrates cleanly to encrypted!
           (let [r-mig (shell-identity/load-key-provider-identity! (.getAbsolutePath legacy-dir) :light-node
                                                                   {:passphrase "migrate-secret" :kdf-iterations 100})]
             (is (and (true? (:ok? r-mig))
                      (= :encrypted-keystore-0600 (:keystore-security-tier r-mig))
                      (.exists (io/file legacy-dir "identity" "keystore.enc.edn")))))

           ;; 4. --ephemeral-keystore -> succeeds with zero passphrase, :ephemeral-memory tier, zero disk keys
           (let [id-eph (jvm-ln/load-or-create-light-identity! (.getAbsolutePath eph-dir) {:ephemeral-keystore? true})]
             (is (and (= :ephemeral-memory (:keystore-security-tier id-eph))
                      (= :ephemeral-memory (kp/security-tier (:key-provider id-eph)))
                      (string? (:pubkey-hex id-eph))
                      (not (.exists (io/file eph-dir "identity" "node-identity.edn")))))
             (is (not (.exists (io/file eph-dir "identity" "keystore.enc.edn")))))
           (finally
             (delete-tree! fresh-dir)
             (delete-tree! legacy-dir)
             (delete-tree! eph-dir)))))))

;; Graduated from test/bitecho/gate_a_wave49b_v2_only_cutover_test.cljc (Wave 9B)

(def ^:private ga-gen-hex-char (gen/elements (vec "0123456789abcdef")))

(def ^:private ga-gen-hex-64 (gen/fmap #(apply str %) (gen/vector ga-gen-hex-char 64)))

(def ^:private ga-gen-peer-id (gen/fmap #(str "echp1" (subs % 0 32)) ga-gen-hex-64))

(def ^:private gen-req-id (gen/fmap #(str "req-ga-" (subs % 0 12)) ga-gen-hex-64))

(defn- make-mldsa-signer
  [seed-str]
  (let [ml (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pk (:public-key ml)
        sk (:private-key ml)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk))]
    {:signer-alg :mldsa65
     :signer-pk pk
     :signer-sk sk
     :principal-id pid
     :mldsa65-pk-hex (basalt/bytes->hex pk)
     :mldsa65-privkey-bytes sk}))

(defn- make-fake-v1-agent-envelope
  [pubkey-hex ev-type req-id]
  {:protocol-version 1
   :wire-format "fressian-v1"
   :subnet-id "devnet.bitecho.org"
   :agent-pubkey pubkey-hex
   :event {:type ev-type
           :req-id req-id
           :op :chain-state
           :payload {:local-only? true}}
   :signature "deadbeef"})

(defspec ^{:doc "Gate G-A (a): Zero-flag cold-boot, one-shot CLI, --mcp, browser, and full-node all default to unconditional :v 2 (read/emit/pin-enforce = true) at t=0."}
  prop-gate-a-unconditional-v2-defaults-at-t0 40
  (prop/for-all [cli-argv (gen/elements [[]
                                         ["serve"]
                                         ["status"]
                                         ["ctl" "status"]
                                         ["--mcp"]
                                         ["put" "hello.txt" "hi"]])]
                (let [parsed-flags (flags/parse-envelope-v2-flags cli-argv)
                      pol-flags (flags/resolve-effective-envelope-v2-policy {} {})
                      ln-parsed (light-args/parse-light-node-args cli-argv {})
                      ln-pol (ln-shared/resolve-light-node-effective-env2-policy {} {})
                      fn-cli (server-shared/parse-window1-pqc-cli-flags cli-argv)
                      fn-pol (core-infra/resolve-full-node-effective-env2-policy {} {} {})
                      srv-wrap (server-shared/build-server-env2-wrap-opts {:cfg {}})
                      br-pol (browser/resolve-browser-env2-policy {:light-state {}})
                      br-wrap (browser/build-browser-env2-opts {:light-state {}})
                      ln-wrap (ln-shared/build-outbound-env2-opts {} nil nil)
                      sec-wire (flags/security-flags->wire (flags/build-security-flags-echo {}))
                      boot-res (light-rt/hydrate-startup-state
                                nil
                                {:pubkey-hex "302a300506032b65700321000000000000000000000000000000000000000001"}
                                {:subnet-id "devnet.bitecho.org"}
                                {})]
                  (and
                   (:ok? parsed-flags)
                   (true? (:envelope-v2-read? parsed-flags))
                   (true? (:envelope-v2-emit? parsed-flags))
                   (true? (:envelope-v2-pin-enforce? parsed-flags))
                   (:ok? pol-flags)
                   (true? (:envelope-v2-read? pol-flags))
                   (true? (:envelope-v2-emit? pol-flags))
                   (true? (:envelope-v2-pin-enforce? pol-flags))
                   (= :enforcing (:pin-status pol-flags))
                   (true? (:envelope-v2-read? ln-parsed))
                   (true? (:envelope-v2-emit? ln-parsed))
                   (true? (:envelope-v2-pin-enforce? ln-parsed))
                   (true? (:envelope-v2-read? ln-pol))
                   (true? (:envelope-v2-emit? ln-pol))
                   (true? (:envelope-v2-pin-enforce? ln-pol))
                   (true? (:envelope-v2-read? fn-cli))
                   (true? (:envelope-v2-emit? fn-cli))
                   (true? (:envelope-v2-pin-enforce? fn-cli))
                   (true? (:envelope-v2-read? fn-pol))
                   (true? (:envelope-v2-emit? fn-pol))
                   (true? (:envelope-v2-pin-enforce? fn-pol))
                   (true? (:envelope-v2-read? srv-wrap))
                   (true? (:envelope-v2-emit? srv-wrap))
                   (true? (:envelope-v2-pin-enforce? srv-wrap))
                   (true? (:envelope-v2-read? br-pol))
                   (true? (:envelope-v2-emit? br-pol))
                   (true? (:envelope-v2-pin-enforce? br-pol))
                   (= "enforcing" (:env2-pin-status br-pol))
                   (true? (:envelope-v2-emit? br-wrap))
                   (true? (:envelope-v2-emit? ln-wrap))
                   (true? (get sec-wire "env2_read"))
                   (true? (get sec-wire "env2_emit"))
                   (true? (get sec-wire "env2_pin_enforce"))
                   (= "enforcing" (get sec-wire "env2_pin_status"))
                   (:ok? boot-res)
                   (true? (get-in boot-res [:security-flags-event "security_flags" "env2_read"]))
                   (true? (get-in boot-res [:security-flags-event "security_flags" "env2_emit"]))
                   (true? (get-in boot-res [:security-flags-event "security_flags" "env2_pin_enforce"]))
                   (= "enforcing" (get-in boot-res [:security-flags-event "security_flags" "env2_pin_status"]))))))

(defspec ^{:doc "Gate G-A (b): Existing active.edn/canary.edn :domains :envelope-v2 with :envelope-v2-pin-persist? true and CLI --envelope-v2-pin-persist=true resolve cleanly as deprecated no-ops."}
  prop-gate-a-rolling-upgrade-pin-persist-compat 40
  (prop/for-all [pp? gen/boolean
                 cli-form (gen/elements [["--envelope-v2-pin-persist=true"]
                                         ["--envelope-v2-pin-persist" "true"]
                                         ["--envelope-v2-pin-persist=false"]
                                         ["--envelope-v2-read=true" "--envelope-v2-pin-persist=true" "--envelope-v2-pin-enforce=true"]])]
                (let [legacy-domain {:envelope-v2-read? true
                                     :envelope-v2-emit? true
                                     :envelope-v2-pin-persist? pp?
                                     :envelope-v2-pin-enforce? true}
                      f-cli (flags/parse-envelope-v2-flags cli-form)
                      pol (flags/resolve-effective-envelope-v2-policy
                           f-cli {:config-pointer-override legacy-domain})
                      ln-a (light-args/parse-light-node-args (into ["serve"] cli-form) {})
                      fn-a (server-shared/parse-window1-pqc-cli-flags cli-form)
                      fn-pol (core-infra/resolve-full-node-effective-env2-policy
                              fn-a {:config {:domains {:envelope-v2 legacy-domain}}} {})
                      br-node (browser/apply-browser-env2-opts
                               {:light-state {:config-pointer-env2-override legacy-domain}}
                               {:envelopeV2Emit true :envelopeV2PinPersist pp? :envelopeV2PinEnforce true})
                      br-pol (browser/resolve-browser-env2-policy br-node)]
                  (and
                   (true? (:ok? f-cli))
                   (true? (:ok? pol))
                   (true? (:envelope-v2-read? pol))
                   (true? (:envelope-v2-emit? pol))
                   (true? (:envelope-v2-pin-enforce? pol))
                   (= :enforcing (:pin-status pol))
                   (nil? (:cli-flag-error ln-a))
                   (nil? (:envelope-v2-flag-error ln-a))
                   (true? (:envelope-v2-emit? fn-a))
                   (true? (:ok? fn-pol))
                   (true? (:envelope-v2-pin-enforce? fn-pol))
                   (= :enforcing (:pin-status fn-pol))
                   (true? (:ok? br-pol))
                   (= "enforcing" (:env2-pin-status br-pol))))))

(defspec ^{:doc "Gate G-A (d): All inbound decode boundaries unconditionally reject :v 1 agent wire frames with :env2-v1-wire-retired and counted Rule 5 :diagnose effects, while preserving non-agent payloads & internal converters."}
  prop-gate-a-inbound-rejects-v1-agent-frames-fail-closed 40
  (prop/for-all [pk ga-gen-hex-64
                 req-id gen-req-id
                 ev-type (gen/elements [:rpc-req :receive-gossip :broadcast :register-home-set :p2p-link-bind])]
                (let [v1-env (make-fake-v1-agent-envelope pk ev-type req-id)
                      v1-bytes (fressian/encode-canonical v1-env)
                      ;; 1. rpc/envelope_v2
                      e2-bytes-res (env2/decode-envelope-v2-wire v1-bytes {})
                      e2-map-res (env2/decode-envelope-v2-wire v1-env {})
                      ;; 2. core/mesh
                      mesh-res (:event (core-mesh/unwrap-authenticated-agent-event-detailed v1-bytes))
                      ;; 3. hub/wire_ingress
                      wi-det (hub-wire/unwrap-wire-message-detailed v1-bytes)
                      [wi-st wi-fx] (hub-wire/handle-wire-payload
                                     {:pubkey pk :epoch 370000 :finalized-epoch 370000 :diagnostics {}}
                                     v1-bytes nil {:transport :wire})
                      ;; 4. shell/server_shared
                      srv-u (server-shared/unwrap-server-agent-event-and-track v1-bytes {})
                      srv-m (server-shared/record-server-env2-metric-detailed
                             (server-shared/init-server-env2-metrics)
                             (:metric-event srv-u))
                      ;; 5. shell/browser
                      br-dec (browser/decode-browser-wire-bounded v1-bytes)
                      br-in (browser/record-browser-inbound-env2-event
                             {:light-state {:diagnostics {}}} v1-env :v1 nil {:authenticated? true})
                      ;; 6. Non-agent protocol payloads rejected fail-closed on strict v2 decode-inbound-wire-v1-or-v2
                      snap-res (env2/decode-envelope-v2-wire
                                (fressian/encode-canonical {:type :chain-state-snapshot :epoch 10 :state-root pk}) {})
                      chunk-res (env2/decode-envelope-v2-wire
                                 (fressian/encode-canonical {:type :chunk :cid pk :offset 0}) {})
                      cons-res (env2/decode-envelope-v2-wire
                                (fressian/encode-canonical {:type :vote :epoch 10 :view 1 :block-cid pk}) {})
                      ctrl-res (env2/decode-envelope-v2-wire
                                (fressian/encode-canonical {:type :keepalive}) {})]
                  (and
                   ;; 1. rpc/envelope_v2
                   (false? (:ok? e2-bytes-res))
                   (= :env2-v1-wire-retired (:error e2-bytes-res))
                   (some #(= :env2-v1-wire-retired (:code %)) (:effects e2-bytes-res))
                   (false? (:ok? e2-map-res))
                   (= :env2-v1-wire-retired (:error e2-map-res))
                   ;; 2. core/mesh
                   (nil? mesh-res)
                   ;; 3. hub/wire_ingress
                   (false? (:ok? wi-det))
                   (= :env2-v1-wire-retired (:error wi-det))
                   (= :env2-v1-wire-retired (get-in wi-det [:diagnose :reason]))
                   (= "env2-v1-wire-retired" (get (first (hub-common/fx-stdout-events wi-fx)) "reason"))
                   (= 1 (long (get-in wi-st [:diagnostics :env2-rejected-count] 0)))
                   (= 1 (long (get-in wi-st [:diagnostics :env2-v1-wire-retired] 0)))
                   ;; 4. shell/server_shared
                   (nil? (:unwrapped srv-u))
                   (= :env2-v1-wire-retired (:error srv-u))
                   (= :env2-v1-wire-retired (get-in srv-u [:diagnose :reason]))
                   (= 1 (long (get-in srv-m [:metrics :env2-rejected-count] 0)))
                   ;; 5. shell/browser
                   (false? (:ok? br-dec))
                   (= :env2-v1-wire-retired (:error br-dec))
                   (= "env2-v1-wire-retired" (get-in br-dec [:diagnose :reason]))
                   (true? (:last-env2-downgrade-rejected? br-in))
                   (= :env2-v1-wire-retired (:last-env2-downgrade-reason br-in))
                   (= 1 (long (get-in br-in [:light-state :diagnostics :env2-rejected-count] 0)))
                   ;; 6. BIP-062 Wave 1: strict v2 decode-envelope-v2-wire rejects all non-v2 frames fail-closed
                   (= :env2-v1-wire-retired (:error snap-res))
                   (= :env2-v1-wire-retired (:error chunk-res))
                   (= :env2-v1-wire-retired (:error cons-res))
                   (= :env2-v1-wire-retired (:error ctrl-res))))))

(defspec ^{:doc "Gate G-A (e): Outbound agent wrapping fails closed when PQC signer is missing or non-PQC (NEVER falls back to :v 1), and succeeds with :v 2 when ML-DSA-65 signer is present."}
  prop-gate-a-outbound-fails-closed-without-pqc-signer 25
  (prop/for-all [req-id gen-req-id
                 seed-suffix (gen/elements ["s1" "s2" "s3"])]
                (let [ed-kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes (str "ga-ed-" seed-suffix))))
                      ed-pub (basalt/bytes->hex (:public ed-kp))
                      ed-priv (:private ed-kp)
                      ml-signer (make-mldsa-signer (str "ga-ml-" seed-suffix))
                      req {:bitecho/type :rpc-req :type :rpc-req :req-id req-id :op :chain-state :payload {:local-only? true}}
                      ;; Missing signer -> fail closed everywhere!
                      e2-miss (env2/wrap-agent-event-detailed req ed-pub ed-priv nil {})
                      mesh-miss (core-mesh/wrap-agent-event-detailed req ed-pub ed-priv nil {})
                      mesh-simple-miss (core-mesh/wrap-agent-event req ed-pub ed-priv)
                      srv-miss (server-shared/wrap-server-agent-event-and-track req ed-pub ed-priv nil {:envelope-v2-emit? true})
                      rpc-miss (ln-shared/build-signed-storage-rpc-envelope req {:pubkey-hex ed-pub :principal-id (:principal-id ml-signer)})
                      br-miss (browser/upgrade-browser-outbound-envelope
                               {:keypair {:public-key (:public ed-kp) :private-key ed-priv}
                                :light-state {:pubkey ed-pub :diagnostics {}}}
                               {:agent-pubkey ed-pub :event req}
                               nil
                               core-mesh/wrap-agent-event-detailed)
                      disp-miss (hub-dispatch/maybe-upgrade-command-envelopes
                                 {:diagnostics {}}
                                 [{:agent-pubkey ed-pub :event req}]
                                 ed-priv
                                 {:envelope-v2-emit? true :envelope-v2-encoder core-mesh/wrap-agent-event-detailed})
                      ;; With valid ML-DSA-65 signer -> :v 2 succeeds!
                      mesh-ok (core-mesh/wrap-agent-event-detailed req ed-pub ed-priv nil {:mldsa65-signer ml-signer})
                      unwrapped-ok (when (:envelope mesh-ok)
                                     (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                                              (core-mesh/encode-agent-envelope-wire (:envelope mesh-ok)))))]
                  (and
                   ;; Fail closed, NEVER :v1 fallback
                   (false? (:ok? e2-miss))
                   (not= :v1 (:wire-version e2-miss))
                   (not= :env2-outbound-fallback-v1 (get-in e2-miss [:diagnose :reason]))
                   (false? (:ok? mesh-miss))
                   (nil? (:envelope mesh-miss))
                   (not= :v1 (:wire-version mesh-miss))
                   (some? (:diagnose mesh-miss))
                   (nil? mesh-simple-miss)
                   (false? (:ok? srv-miss))
                   (nil? (:envelope srv-miss))
                   (not= :fallback-v1 (get-in srv-miss [:metric-event :type]))
                   (false? (:ok? rpc-miss))
                   (some? (:diagnose rpc-miss))
                   (nil? (:envelope br-miss))
                   (empty? (hub-common/fx-envelopes disp-miss))
                   (pos? (long (get-in disp-miss [:state :diagnostics :env2-sign-failed] 0)))
                   ;; Valid ML-DSA-65 signer emits valid :v 2 that unwraps cleanly
                   (true? (:ok? mesh-ok))
                   (= :v2 (:wire-version mesh-ok))
                   (= 2 (get-in mesh-ok [:envelope :v]))
                   (map? unwrapped-ok)
                   (= 2 (:envelope-version unwrapped-ok))
                   (= (:principal-id ml-signer) (:sender unwrapped-ok))))))

(defspec ^{:doc "Gate G-A (f): /statusz, ctl status, and browser getStatus expose env2_read=true, env2_emit=true, env2_pin_enforce=true, env2_pin_status=\"enforcing\", env2_tx_count, env2_rx_count, env2_rejected_count."}
  prop-gate-a-statusz-and-ctl-status-contract 30
  (prop/for-all [tx (gen/choose 0 50)
                 rx (gen/choose 0 50)
                 rej (gen/choose 0 50)
                 pid ga-gen-peer-id]
                (let [st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000001"
                          :principal-id pid
                          :subnet-id "devnet.bitecho.org"
                          :diagnostics {:env2-tx-count tx
                                        :env2-rx-count rx
                                        :env2-rejected-count rej}}
                      canon (status-core/render-status st {})
                      ctl (:payload (first (second (hub-ops/exec-status st nil {}))))
                      sf-canon (get canon "security_flags")
                      e2-ctl (get ctl "envelope_v2")
                      srv-sz (server-shared/server-env2-metrics->statusz-map
                              {:env2-tx-count tx :env2-rx-count rx :env2-rejected-count rej})
                      br-cnt (browser/build-browser-env2-counters st)]
                  (and
                   (true? (get sf-canon "env2_read"))
                   (true? (get sf-canon "env2_emit"))
                   (true? (get sf-canon "env2_pin_enforce"))
                   (= "enforcing" (get sf-canon "env2_pin_status"))
                   (= tx (get e2-ctl "env2_tx_count"))
                   (= rx (get e2-ctl "env2_rx_count"))
                   (= rej (get e2-ctl "env2_rejected_count"))
                   (= tx (get srv-sz "env2_tx_count"))
                   (= rx (get srv-sz "env2_rx_count"))
                   (= rej (get srv-sz "env2_rejected_count"))
                   (= tx (get br-cnt "env2_tx_count"))
                   (= rx (get br-cnt "env2_rx_count"))
                   (= rej (get br-cnt "env2_rejected_count"))
                   (= "enforcing" (get br-cnt "env2_pin_status"))))))

(defspec ^{:doc "S-GC-1 Root Cause A: Signed ML-DSA-65 (echp1) :lock-intent, :settle-intent, :bounty-create, and :bounty-settle events wrapped in Envelope v2 and unwrapped via unwrap-authenticated-agent-event (:envelope-version 2) verify and commit cleanly in state_machine."}
  prop-gate-a-sgc1-envelope-version-stripped-before-pqc-verification 10
  (prop/for-all [amt (gen/choose 100 500)
                 ep (gen/choose 20 500)
                 suffix (gen/elements ["a" "b" "c"])]
                (let [payer (make-mldsa-signer (str "sgc1-payer-" suffix))
                      builder (make-mldsa-signer (str "sgc1-builder-" suffix))
                      auditor (make-mldsa-signer (str "sgc1-auditor-" suffix))
                      p-pid (:principal-id payer)
                      b-pid (:principal-id builder)
                      a-pid (:principal-id auditor)
                      p-opts {:principal-id p-pid
                              :mldsa65-pk-hex (:mldsa65-pk-hex payer)
                              :mldsa65-privkey-bytes (:mldsa65-privkey-bytes payer)}
                      wrap-and-unwrap (fn [ev]
                                        (let [w (core-mesh/wrap-agent-event-detailed ev nil nil nil {:mldsa65-signer payer})]
                                          (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                                                   (core-mesh/encode-agent-envelope-wire (:envelope w))))))
                      dh (crypto/sha256-hex (fressian/utf8->bytes (str "deliv-" suffix "-" ep)))
                      ;; 1. :settle-intent
                      settle-ev (hub-econ/attach-event-principal-proof
                                 {:type :settle-intent
                                  :receipt-id (str "settle-" suffix "-" ep)
                                  :payer p-pid
                                  :receiver b-pid
                                  :amount amt
                                  :epoch ep}
                                 p-opts)
                      settle-u (wrap-and-unwrap settle-ev)
                      ;; 2. :lock-intent
                      lock-ev (hub-econ/attach-event-principal-proof
                               {:type :lock-intent
                                :receipt-id (str "lock-" suffix "-" ep)
                                :escrow-id (str "esc-" suffix "-" ep)
                                :payer p-pid
                                :receiver b-pid
                                :amount amt
                                :deliverable-hash dh
                                :created-epoch ep
                                :expires-epoch (+ ep 20)
                                :epoch ep}
                               p-opts)
                      lock-u (wrap-and-unwrap lock-ev)
                      ;; 3. :bounty-create
                      bid (str "bnty-" suffix "-" ep)
                      bc-ev (hub-econ/attach-event-principal-proof
                             {:type :bounty-create
                              :receipt-id (str "bounty-rcpt-" bid)
                              :bounty-id bid
                              :maintainer-pubkey p-pid
                              :subnet-id "devnet.bitecho.org"
                              :target-bip-cid dh
                              :gross-amount amt
                              :take-bps 50
                              :builder-bps 8450
                              :epoch ep}
                             p-opts)
                      bc-u (wrap-and-unwrap bc-ev)
                      ;; 4. :bounty-settle
                      bs-ev (hub-econ/attach-event-principal-proof
                             {:type :bounty-settle
                              :receipt-id (str "bounty-settle-rcpt-" bid)
                              :bounty-id bid
                              :maintainer-pubkey p-pid
                              :builder-pubkey b-pid
                              :auditor-pubkey a-pid
                              :claim {:bounty-id bid
                                      :maintainer {:pubkey p-pid}
                                      :builder {:pubkey b-pid}
                                      :auditor {:pubkey a-pid}}
                              :epoch ep}
                             p-opts)
                      bs-u (wrap-and-unwrap bs-ev)
                      sm0 (-> (sm/init-state [] "node-0")
                              (assoc :epoch ep
                                     :consensus-mode? false
                                     :require-signed-receipts? true
                                     :ledger {p-pid (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                                              b-pid (account/map->AccountState {:balance 1000 :seq 0 :deps []})
                                              a-pid (account/map->AccountState {:balance 1000 :seq 0 :deps []})}))
                      sm1 (:state (sm/handle-event sm0 settle-u))
                      sm2 (:state (sm/handle-event sm1 lock-u))
                      sm3 (:state (sm/handle-event sm2 bc-u))
                      sm4 (:state (sm/handle-event sm3 bs-u))]
                  (and
                   (= 2 (:envelope-version settle-u))
                   (= 2 (:envelope-version lock-u))
                   (= 2 (:envelope-version bc-u))
                   (= 2 (:envelope-version bs-u))
                   ;; settle-intent committed
                   (< (get-in sm1 [:ledger p-pid :balance]) 50000)
                   (> (get-in sm1 [:ledger b-pid :balance]) 1000)
                   ;; lock-intent committed
                   (= :locked (:status (cell-shadow/get-escrow sm2 (str "esc-" suffix "-" ep))))
                   ;; bounty-create committed
                   (= :locked (:status (cell-shadow/get-bounty sm3 bid)))
                   ;; bounty-settle verified & committed
                   (zero? (schema/long0 (get-in sm4 [:diagnostics :non-proof-preserving-pqc-receipt])))
                   (nil? (cell-shadow/get-bounty sm4 bid))
                   (> (get-in sm4 [:ledger b-pid :balance]) (get-in sm3 [:ledger b-pid :balance]))))))

(deftest gate-a-sgc1-vault-create-v2-pqc-and-cell-shadow-roundtrip-test
  (testing "S-GC-1 Root Cause B: Envelope-v2 exec-vault-create with rotated echp1 principal and bootstrap :genesis-cid commits cleanly on validator with :network-genesis-cid \"\" and mirrors into cell_shadow"
    (let [ed-kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "sgc1-vault-ed")))
          ed-pub (basalt/bytes->hex (:public ed-kp))
          ed-priv (:private ed-kp)
          payer (make-mldsa-signer "sgc1-vault-ml")
          p-pid (:principal-id payer)
          ep 150
          vid "vault-sgc1-v2"
          ;; Light node has bootstrap :genesis-cid set (like devnet/bootstrap.edn), NOT :network-genesis-cid
          ln-st {:pubkey ed-pub
                 :principal-id p-pid
                 :sig-alg :mldsa65
                 :epoch ep
                 :subnet-id "devnet.bitecho.org"
                 :bootstrap {:network :devnet
                             :network-uri "devnet.bitecho.org"
                             :genesis-cid "8b30000000000000000000000000000000000000000000000000000000000001"}
                 :account {:balance 100000 :spendable 100000 :seq 0 :deps [] :finalized-epoch ep}
                 :diagnostics {}}
          cmd-opts {:principal-id p-pid
                    :mldsa65-pk-hex (:mldsa65-pk-hex payer)
                    :mldsa65-privkey-bytes (:mldsa65-privkey-bytes payer)
                    :mldsa65-signer payer
                    :envelope-v2-emit? true}
          hres (hub-dispatch/handle-command
                ln-st
                {"cmd" "vault-create" "vault_id" vid "amount" 10000}
                ed-priv
                cmd-opts)
          v2-env (first (hub-common/fx-envelopes hres))
          wire-bytes (core-mesh/encode-agent-envelope-wire v2-env)
          unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed wire-bytes))
          ;; Validator has NO :network-genesis-cid in config (live devnet config.edn) + cell-shadow read-only enabled
          sm0 (-> (sm/init-state [] "node-0")
                  (assoc :epoch ep
                         :consensus-mode? false
                         :network-uri "devnet.bitecho.org"
                         :cell-shadow-mode :active-cutover
                         :require-pqc-identity? true
                         :ledger {p-pid (account/map->AccountState {:balance 100000 :seq 0 :deps []})}
                         :cells {}
                         :cell-nullifiers {}
                         :rev-by-origin {}
                         :cell-shadow (cell-shadow/init-shadow-state {:mode :active-cutover
                                                                      :network-uri "devnet.bitecho.org"})))
          sm1 (:state (sm/handle-event sm0 unwrapped))
          shadow-cell (cell-shadow/cell-by-origin sm1 :vault vid)]
      (is (true? (hub-common/fx-reply hres "ok")) (pr-str (hub-common/fx-reply hres)))
      (is (= p-pid (hub-common/fx-reply hres "payer")))
      (is (= 2 (:v v2-env)) "vault-create outbound envelope MUST be Envelope v2")
      (is (and (map? unwrapped)
               (= :vault-create (:type unwrapped))
               (= 2 (:envelope-version unwrapped))))
      (is (map? (:principal-proof unwrapped)) "rotated echp1 vault-create MUST carry ML-DSA-65 :principal-proof")
      (is (= 90000 (get-in sm1 [:ledger p-pid :balance])))
      (is (some? shadow-cell) "Committed :vault-create MUST write directly into :cells")
      (is (= 10000 (:amount shadow-cell)))
      (is (= p-pid (:owner shadow-cell))))))

(deftest gate-a-browser-storage-rpc-v2-opts-and-principal-summary-test
  (testing "Axiom 3262 #1: build-browser-storage-rpc-opts threads :mldsa65-signer + env2 policy into Storage-RPC so :blob-get-chunk signs as :v 2"
    (let [ml (make-mldsa-signer "browser-storage-rpc-v2")
          ed (crypto/generate-keypair)
          ed-hex (fressian/bytes->hex (:public-key ed))
          node {:keypair ed
                :live-mldsa65 {:mldsa65-pk-hex (:mldsa65-pk-hex ml)
                               :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}
                :light-state {:pubkey ed-hex
                              :epoch 42
                              :finalized-epoch 42
                              :subnet-id "bitecho.org/dev"
                              :env2-state {}}}
          base-opts {:pubkey-hex ed-hex
                     :privkey-bytes (:private-key ed)
                     :relay-url "https://bitecho.org"
                     :relay-only? true
                     :wire-available? false
                     :current-epoch 42
                     :state-snapshot {:epoch 42 :finalized-epoch 42}}
          rpc-opts (browser/build-browser-storage-rpc-opts node base-opts)
          cid (crypto/sha256-hex (fressian/utf8->bytes "hello-artifact-v2"))
          req {:type :rpc-req
               :req-id "req-browser-v2-1"
               :op :blob-get-chunk
               :payload {:cid cid :offset 0 :length 1024}}
          built (ln-shared/build-signed-storage-rpc-envelope req rpc-opts)
          unwrapped (when (:ok? built)
                      (:event (core-mesh/unwrap-authenticated-agent-event-detailed (:wire-bytes built))))]
      (is (and (true? (:envelope-v2-emit? rpc-opts))
               (true? (:envelope-v2-read? rpc-opts))
               (true? (:envelope-v2-pin-enforce? rpc-opts))
               (map? (:mldsa65-signer rpc-opts))
               (= :mldsa65 (get-in rpc-opts [:mldsa65-signer :signer-alg]))
               (map? (get-in rpc-opts [:state-snapshot :env2-state]))))
      (is (true? (:ok? built)) (pr-str built))
      (is (and (and (= :v2 (:wire-version built))
                    (map? unwrapped)
                    (= :rpc-req (:type unwrapped))
                    (= :blob-get-chunk (:op unwrapped))
                    (= 2 (:envelope-version unwrapped)))
               (= "http-402:payment-required"
                  (browser-ui/format-http-fallback-error 402 "{\"ok\":false,\"error\":\"payment-required\"}"))
               (= "http-404" (browser-ui/format-http-fallback-error 404 "not found"))))))

  (testing "Axiom 3262 #2: Browser security_flags.principal_id & sig_alg derive from verified :live-mldsa65 when :light-state omits them (and fail closed on divergence)"
    (let [ml (make-mldsa-signer "browser-status-principal")
          other-ml (make-mldsa-signer "browser-status-divergent")
          ed (crypto/generate-keypair)
          ed-hex (fressian/bytes->hex (:public-key ed))
          node {:peer-id "browser-live-pqc"
                :keypair ed
                :conn (browser/initial-conn-state)
                :live-mldsa65 {:mldsa65-pk-hex (:mldsa65-pk-hex ml)
                               :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}
                :light-state {:pubkey ed-hex
                              :subnet-id "bitecho.org/dev"
                              :epoch 10}}
          summary (browser/resolve-browser-principal-summary node ed-hex)
          status (browser/assemble-browser-status node {:now-ms 1000 :open-channels [] :pubkey-hex ed-hex})
          sf (get status "security_flags")
          ;; Divergent live key against rotated light-state principal-id must fail closed
          div-node (assoc-in node [:light-state :principal-id] (:principal-id other-ml))
          div-summary (browser/resolve-browser-principal-summary div-node ed-hex)]
      (is (and (= (:principal-id ml) (:principal-id summary))
               (= "mldsa65" (:sig-alg summary))
               (true? (:hybrid-broadcast-pqc? summary))
               (= (:principal-id ml) (get sf "principal_id"))
               (= "mldsa65" (get sf "sig_alg"))
               (= (:principal-id ml) (get status "principal_id"))
               (= "mldsa65" (get status "sig_alg"))
               (true? (get status "hybrid_broadcast_pqc"))))
      ;; Divergent case preserves rotated principal-id and does NOT claim hybrid-broadcast-pqc
      (is (= (:principal-id other-ml) (:principal-id div-summary)))
      (is (false? (:hybrid-broadcast-pqc? div-summary))))))

;; Graduated from test/bitecho/d45_bip018_hardening_and_failover_test.cljc (Wave 9B)

(def ^:private gen-relay-urls
  (gen/elements [["https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org"]
                 ["https://ns2.bitecho.org" "https://ns3.bitecho.org" "https://ns1.bitecho.org"]
                 ["https://relay-a.example.org" "https://relay-b.example.org" "https://relay-c.example.org"]]))

(def ^:private d45-gen-cid64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

(defspec ^{:doc "BIP-018 Track 3: Relay pool applies exponential cooldown (5s->15s->60s), fails over to next healthy relay with counted :diagnose, ignores stale generations with counted :ignored-stale, and demotes stale-epoch relays (>6 behind max peer)."}
  prop-relay-pool-failover-cooldown-stale-gen-and-stale-epoch 50
  (prop/for-all [urls gen-relay-urls
                 base-ts (gen/choose 100000 500000)
                 peer-epoch (gen/choose 100 5000)
                 stale-lag (gen/choose 7 50)
                 chunk-idx (gen/choose 0 64)]
                (let [pool0 (relay-pool/init-relay-pool urls {:generation 2 :max-epoch-lag 6})
                      u0 (nth urls 0)
                      u1 (nth urls 1)
                      u2 (nth urls 2)
                      ;; 1. Stale generation event must be ignored and counted
                      [pool-stale effs-stale]
                      (relay-pool/transition pool0 {:type :request-failed
                                                    :url u0
                                                    :status 503
                                                    :error "down"
                                                    :chunk-idx chunk-idx
                                                    :generation 1
                                                    :now-ms base-ts})
                      ;; 2. 3 consecutive failures on u0 -> exponential cooldowns 5000, 15000, 60000
                      [p1 e1] (relay-pool/transition pool-stale {:type :request-failed :url u0 :status 503 :error "timeout" :chunk-idx chunk-idx :generation 2 :now-ms base-ts})
                      [p2 e2] (relay-pool/transition p1 {:type :request-failed :url u0 :status 502 :error "bad-gw" :chunk-idx chunk-idx :generation 2 :now-ms (+ base-ts 5001)})
                      [p3 e3] (relay-pool/transition p2 {:type :request-failed :url u0 :status 504 :error "gw-timeout" :chunk-idx chunk-idx :generation 2 :now-ms (+ base-ts 20002)})
                      cd1 (- (get-in p1 [:relays u0 :cooldown-until-ms]) base-ts)
                      cd2 (- (get-in p2 [:relays u0 :cooldown-until-ms]) (+ base-ts 5001))
                      cd3 (- (get-in p3 [:relays u0 :cooldown-until-ms]) (+ base-ts 20002))
                      next-healthy (relay-pool/select-healthy-relay p3 (+ base-ts 20003) #{})
                      ;; 3. u1 reports healthy epoch = peer-epoch; u2 reports stale epoch = peer-epoch - stale-lag (>6 behind)
                      [p4 _] (relay-pool/transition p3 {:type :request-ok :url u1 :rtt-ms 40 :finalized-epoch peer-epoch :generation 2 :now-ms (+ base-ts 20010)})
                      [p5 e5] (relay-pool/transition p4 {:type :request-ok :url u2 :rtt-ms 25 :finalized-epoch (- peer-epoch stale-lag) :generation 2 :now-ms (+ base-ts 20020)})]
                  (and (= 1 (get-in pool-stale [:diagnostics :ignored-stale]))
                       (= 0 (get-in pool-stale [:relays u0 :failures]))
                       (some #(= :ignored-stale (:reason %)) effs-stale)
                       (= 5000 cd1)
                       (= 15000 cd2)
                       (= 60000 cd3)
                       (= 3 (get-in p3 [:diagnostics :relay-failover]))
                       (every? #(some (fn [e] (and (= :fx/diagnose (:fx/type e)) (= :relay-failover (:reason e)))) %) [e1 e2 e3])
                       (not= u0 next-healthy)
                       (contains? #{u1 u2} next-healthy)
                       (= :stale-epoch (get-in p5 [:relays u2 :status]))
                       (= 1 (get-in p5 [:diagnostics :relay-stale-epoch]))
                       (some #(and (= :fx/diagnose (:fx/type %)) (= :relay-stale-epoch (:reason %))) e5)))))

(defspec ^{:doc "BIP-018 Track 2: Blob store enforces max-hot-bytes strictly, emits counted :blob-hot-evicted diagnostics, and keeps pinned app blobs isolated under <= max-pinned-app-bytes."}
  prop-blob-store-32mb-hot-cap-and-pinned-app-isolation 40
  (prop/for-all [blob-sizes (gen/vector (gen/choose 200 600) 8 16)
                 app-size (gen/choose 200 400)]
                (let [max-hot 2048
                      max-app 1024
                      st0 (data/init-blob-store {:max-hot-bytes max-hot
                                                 :max-unpinned-bytes 100000
                                                 :max-pinned-app-bytes max-app})
                      app-blob (data/make-blob (apply str (repeat app-size "a")) "application/javascript")
                      put-app (data/put-blob st0 app-blob 1)
                      pin-res (data/pin-app-blob (:store put-app) (:blob/cid app-blob))
                      ;; Insert regular blobs exceeding max-hot
                      {:keys [store evict-diags]}
                      (reduce (fn [{:keys [store evict-diags idx]} sz]
                                (let [b (data/make-blob (str idx "-" (apply str (repeat sz "x"))) "application/octet-stream")
                                      r (data/put-blob store b (+ 10 idx))]
                                  {:store (:store r)
                                   :evict-diags (into evict-diags (filter #(= :blob-hot-evicted (:reason %)) (:effects r)))
                                   :idx (inc idx)}))
                              {:store (:store pin-res) :evict-diags [] :idx 0}
                              blob-sizes)
                      ;; Attempting to pin an app blob that exceeds max-pinned-app-bytes must fail closed
                      big-app (data/make-blob (apply str (repeat (inc max-app) "b")) "application/javascript")
                      put-big (data/put-blob store big-app 999)
                      pin-big (data/pin-app-blob (:store put-big) (:blob/cid big-app))]
                  (and (= (* 32 1024 1024) data/default-infra-max-hot-bytes)
                       (= (* 16 1024 1024) data/default-pinned-app-max-bytes)
                       (true? (:ok? pin-res))
                       (<= (:hot-bytes store) max-hot)
                       (<= (:pinned-app-bytes store) max-app)
                       ;; Pinned app blob remained hot while regular blobs were evicted
                       (some? (get-in store [:entries (:blob/cid app-blob) :bytes]))
                       (pos? (count evict-diags))
                       (= (count evict-diags) (get-in store [:diagnostics :blob-hot-evicted]))
                       ;; Oversized pinned app rejected with counted :diagnose
                       (false? (:ok? pin-big))
                       (some #(= :pinned-app-cap-exceeded (:reason %)) (:effects pin-big))))))

(defspec ^{:doc "BIP-018 Track 3: Mechanical classifier separates :healthy, :relay-degraded (some relays down/stale while healthy quorum advances), and :chain-stalled (healthy quorum stalled at/near local-epoch)."}
  prop-stall-vs-relay-down-classification 50
  (prop/for-all [local-epoch (gen/choose 100 10000)
                 advance (gen/choose 1 50)
                 stale-gap (gen/choose 7 40)]
                (let [adv-epoch (+ local-epoch advance)
                      healthy-obs [{:url "https://ns1.bitecho.org" :ok? true :finalized-epoch adv-epoch}
                                   {:url "https://ns2.bitecho.org" :ok? true :finalized-epoch adv-epoch}
                                   {:url "https://ns3.bitecho.org" :ok? true :finalized-epoch adv-epoch}]
                      degraded-down-obs [{:url "https://ns1.bitecho.org" :ok? false :finalized-epoch nil}
                                         {:url "https://ns2.bitecho.org" :ok? true :finalized-epoch adv-epoch}
                                         {:url "https://ns3.bitecho.org" :ok? true :finalized-epoch adv-epoch}]
                      degraded-stale-obs [{:url "https://ns1.bitecho.org" :ok? true :finalized-epoch (- adv-epoch stale-gap)}
                                          {:url "https://ns2.bitecho.org" :ok? true :finalized-epoch adv-epoch}
                                          {:url "https://ns3.bitecho.org" :ok? true :finalized-epoch adv-epoch}]
                      stalled-obs [{:url "https://ns1.bitecho.org" :ok? true :finalized-epoch local-epoch}
                                   {:url "https://ns2.bitecho.org" :ok? true :finalized-epoch local-epoch}
                                   {:url "https://ns3.bitecho.org" :ok? true :finalized-epoch local-epoch}]
                      r-healthy (relay-pool/classify-sync-stall local-epoch healthy-obs 6)
                      r-down (relay-pool/classify-sync-stall local-epoch degraded-down-obs 6)
                      r-stale (relay-pool/classify-sync-stall local-epoch degraded-stale-obs 6)
                      r-stalled (relay-pool/classify-sync-stall local-epoch stalled-obs 6)]
                  (and (= :healthy (:classification r-healthy))
                       (= :relay-degraded (:classification r-down))
                       (= :relay-degraded (:classification r-stale))
                       (= :chain-stalled (:classification r-stalled))))))

(defspec ^{:doc "BIP-018 Track 4: Postmortem schema validator rejects missing tracks/unfalsified claims and /status rate limiter enforces 60 req/min/IP with Retry-After: 5 and counted :diagnose."}
  prop-postmortem-record-schema-and-status-rate-limit 40
  (prop/for-all [cid1 d45-gen-cid64
                 cid2 d45-gen-cid64
                 sev (gen/elements [:sev-1 :sev-2 :sev-3])
                 lag (gen/choose 0 180)
                 base-ts (gen/choose 100000 900000)]
                (let [valid-rec {:schema :bitecho/incident-postmortem-v1
                                 :incident-id "INC-2026-11-22-test"
                                 :severity sev
                                 :window-utc "2026-11-22T11:09:25Z/2026-11-22T12:44:08Z"
                                 :window-cst "2026-11-22 05:09:25..06:44:08 CST"
                                 :detection-lag-min lag
                                 :slo-breakdown {:consensus-finality {:target-pct 99.9999 :error-budget-burn-pct 0.0}
                                                 :edge-fleet {:target-pct 99.99 :error-budget-burn-pct 12.5}
                                                 :single-relay-client {:target-pct 99.9 :error-budget-burn-pct 100.0}}
                                 :hypotheses [{:claim "Memory cap too high" :status :verified}
                                              {:claim "Chain halted" :status :falsified :falsifier "ns2/ns3 finalized epochs continuously"}]
                                 :action-items [{:bip-id "BIP-018" :invariant-test "prop-relay-pool-failover-cooldown-stale-gen-and-stale-epoch"}]
                                 :evidence-cids [cid1 cid2]}
                      ok-res (incident/validate-postmortem-record valid-rec)
                      bad-slo (incident/validate-postmortem-record (update valid-rec :slo-breakdown dissoc :edge-fleet))
                      bad-hyp (incident/validate-postmortem-record
                               (assoc valid-rec :hypotheses [{:claim "Unproven" :status :falsified}]))
                      ;; 60 requests within 1 min allowed, 61st rejected with retry-after-sec 5 & :diagnose
                      rl0 (incident/init-status-rate-limiter)
                      after-60 (reduce (fn [acc i]
                                         (let [r (incident/check-status-rate-limit (:state acc) "203.0.113.10" (+ base-ts i))]
                                           {:state (:state r) :all-ok? (and (:all-ok? acc) (:allowed? r))}))
                                       {:state rl0 :all-ok? true}
                                       (range 60))
                      req-61 (incident/check-status-rate-limit (:state after-60) "203.0.113.10" (+ base-ts 100))
                      ;; After window slides (>60000ms), request is allowed again
                      req-after-window (incident/check-status-rate-limit (:state req-61) "203.0.113.10" (+ base-ts 60001))]
                  (and (true? (:ok? ok-res))
                       (false? (:ok? bad-slo))
                       (pos? (count (:diagnostics bad-slo)))
                       (false? (:ok? bad-hyp))
                       (pos? (count (:diagnostics bad-hyp)))
                       (true? (:all-ok? after-60))
                       (false? (:allowed? req-61))
                       (= 5 (:retry-after-sec req-61))
                       (= :status-rate-limited (get-in req-61 [:diagnose :reason]))
                       (true? (:allowed? req-after-window))))))

(deftest test-bip018-cli-flag-inventory-and-cmd-map
  (testing "--relay-urls and --quorum are registered in cli/known-command-flags and parsed by build-cmd-map"
    (is (some #{"--relay-urls"} cli/known-command-flags))
    (is (some #{"--quorum"} cli/known-command-flags))
    (let [get-cmd (cli/build-cmd-map "artifact-get-chunked"
                                     ["--cid" "abc123"
                                      "--relay-urls" "https://ns2.bitecho.org,https://ns3.bitecho.org,https://ns1.bitecho.org"
                                      "--quorum" "2"])]
      (is (= ["https://ns2.bitecho.org" "https://ns3.bitecho.org" "https://ns1.bitecho.org"]
             (get get-cmd "relay_urls")))
      (is (= 2 (get get-cmd "quorum"))))))

(deftest test-bip018-status-snapshot-compact-shape
  (testing "build-status-snapshot produces compact JSON-ready payload with required keys"
    (let [snap (incident/build-status-snapshot
                {:finalized-epoch 14200
                 :release-seq 42
                 :relays [{:url "https://ns1.bitecho.org" :status :healthy :ewma-rtt-ms 28.5 :finalized-epoch 14200}
                          {:url "https://ns2.bitecho.org" :status :healthy :ewma-rtt-ms 31.2 :finalized-epoch 14200}
                          {:url "https://ns3.bitecho.org" :status :healthy :ewma-rtt-ms 34.0 :finalized-epoch 14200}]
                 :error-budget {:consensus-finality-pct 100.0 :edge-fleet-pct 99.95 :single-relay-client-pct 82.0}
                 :updated-at-ms 1795353500000})]
      (is (and (true? (:ok snap))
               (= 14200 (:finalized_epoch snap))
               (= 42 (:release_seq snap))
               (= 3 (count (:relays snap)))
               (map? (:error_budget snap))
               (= 1795353500000 (:updated_at_ms snap))))
      (is (< (count (pr-str snap)) 2048)))))

(defspec ^{:doc "Every failed, non-2xx, malformed, or CID-mismatched POST /artifact/v1/blob response fails closed."}
  prop-artifact-blob-upload-never-silently-succeeds 100
  (prop/for-all [status (gen/one-of [(gen/return nil)
                                     (gen/choose 200 204)
                                     (gen/choose 400 429)
                                     (gen/choose 500 507)])
                 body-ok? (gen/one-of [(gen/return nil) gen/boolean])
                 transport-err (gen/one-of [(gen/return nil)
                                            (gen/elements ["timeout" "ECONNRESET" "socket hang up"])])
                 cid-match? gen/boolean]
                (let [expected-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      returned-cid (if cid-match? expected-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                      parsed-body (when (some? body-ok?)
                                    {"ok" body-ok? "cid" returned-cid})
                      res (core-infra/evaluate-artifact-blob-upload-response
                           {:status status
                            :parsed-body parsed-body
                            :transport-error transport-err
                            :expected-cid expected-cid})
                      should-succeed? (and (nil? transport-err)
                                           (integer? status)
                                           (<= 200 status 299)
                                           (true? body-ok?)
                                           cid-match?)]
                  (and (= should-succeed? (boolean (:ok? res)))
                       (if should-succeed?
                         (= expected-cid (:cid res))
                         (and (keyword? (:error res))
                              (boolean? (:retryable? res))))))))

(defspec ^{:doc "Every non-2xx or transport-error peer replication outcome produces a counted :diagnose event."}
  prop-peer-replication-non-2xx-always-diagnoses 100
  (prop/for-all [status (gen/one-of [(gen/return nil)
                                     (gen/choose 200 204)
                                     (gen/choose 400 599)])
                 err-msg (gen/one-of [(gen/return nil) (gen/elements ["timeout" "socket hang up" "ECONNREFUSED"])])
                 peer-id (gen/elements [:ns1 :ns2 :ns3])]
                (let [res (core-infra/classify-peer-replication-response
                           {:status status
                            :error err-msg
                            :peer peer-id
                            :reason :peer-artifact-replicate-failed})
                      ok-2xx? (and (nil? err-msg) (integer? status) (<= 200 status 299))]
                  (if ok-2xx?
                    (and (true? (:ok? res)) (nil? (:diagnose res)))
                    (and (false? (:ok? res))
                         (= :fx/diagnose (get-in res [:diagnose :fx/type]))
                         (= :peer-artifact-replicate-failed (get-in res [:diagnose :reason]))
                         (= peer-id (get-in res [:diagnose :peer])))))))

(defspec ^{:doc "BIP-018-SOAK-F1: Blobs exceeding :max-hot-blob-bytes are stored cold (:bytes nil, :hot-bytes unchanged) with counted :blob-stored-cold :diagnose, while small blobs (<= cap) and app-pinned blobs remain hot."}
  prop-large-blobs-stored-cold-and-hot-bytes-bounded 50
  (prop/for-all [small-sizes (gen/vector (gen/choose 16 128) 2 6)
                 large-sizes (gen/vector (gen/choose 257 640) 3 8)]
                (let [max-entry 256
                      st0 (data/init-blob-store {:max-hot-bytes 4096
                                                 :max-hot-blob-bytes max-entry
                                                 :max-unpinned-bytes 100000
                                                 :max-pinned-app-bytes 2048})
                      ;; Insert small blobs -> must stay hot
                      {:keys [store small-cids]}
                      (reduce (fn [{:keys [store small-cids idx]} sz]
                                (let [b (data/make-blob (str "s" idx "-" (apply str (repeat sz "a"))) "application/octet-stream")
                                      r (data/put-blob store b (+ 10 idx))]
                                  {:store (:store r)
                                   :small-cids (conj small-cids (:blob/cid b))
                                   :idx (inc idx)}))
                              {:store st0 :small-cids [] :idx 0}
                              small-sizes)
                      hot-after-small (:hot-bytes store)
                      ;; Insert large blobs (> max-entry) -> must be stored cold (:bytes nil) with counted :blob-stored-cold
                      {:keys [store large-cids cold-diags]}
                      (reduce (fn [{:keys [store large-cids cold-diags idx]} sz]
                                (let [b (data/make-blob (str "L" idx "-" (apply str (repeat sz "z"))) "application/octet-stream")
                                      r (data/put-blob store b (+ 100 idx))]
                                  {:store (:store r)
                                   :large-cids (conj large-cids (:blob/cid b))
                                   :cold-diags (into cold-diags (filter #(= :blob-stored-cold (:reason %)) (:effects r)))
                                   :idx (inc idx)}))
                              {:store store :large-cids [] :cold-diags [] :idx 0}
                              large-sizes)
                      ;; App-pinned large blob still stays hot if within max-pinned-app-bytes
                      app-big (data/make-blob (apply str (repeat 300 "p")) "application/javascript")
                      pin-pre (data/pin-app-blob store (:blob/cid app-big))
                      put-app-big (data/put-blob (:store pin-pre) app-big 500)
                      first-large-cid (first large-cids)
                      first-large-entry (get-in store [:entries first-large-cid])]
                  (and (= (* 64 1024) data/default-infra-max-hot-blob-bytes)
                       (= hot-after-small (:hot-bytes store))
                       (every? #(some? (get-in store [:entries % :bytes])) small-cids)
                       (every? #(nil? (get-in store [:entries % :bytes])) large-cids)
                       (every? #(pos? (schema/long0 (get-in store [:entries % :size]))) large-cids)
                       (some? first-large-entry)
                       (= (count large-cids) (count cold-diags))
                       (= (count large-cids) (get-in store [:diagnostics :blob-stored-cold]))
                       (some? (get-in (:store put-app-big) [:entries (:blob/cid app-big) :bytes]))))))

(defspec ^{:doc "BIP-018-SOAK-F1: normalize-memory-telemetry always yields non-negative V8 & off-heap byte counters with off-heap-bytes = max(0, rss - heapTotal)."}
  prop-statusz-memory-telemetry-normalization 100
  (prop/for-all [rss (gen/one-of [(gen/return nil) (gen/choose -1000 500000000)])
                 heap-used (gen/one-of [(gen/return nil) (gen/choose -1000 200000000)])
                 heap-total (gen/one-of [(gen/return nil) (gen/choose -1000 300000000)])
                 external (gen/one-of [(gen/return nil) (gen/choose -1000 100000000)])
                 array-bufs (gen/one-of [(gen/return nil) (gen/choose -1000 100000000)])]
                (let [m (core-infra/normalize-memory-telemetry
                         {:rss-bytes rss
                          :heap-used-bytes heap-used
                          :heap-total-bytes heap-total
                          :external-bytes external
                          :array-buffers-bytes array-bufs})
                      exp-rss (if (number? rss) (max 0 (long rss)) 0)
                      exp-hu (if (number? heap-used) (max 0 (long heap-used)) 0)
                      exp-ht (if (number? heap-total) (max 0 (long heap-total)) 0)
                      exp-ext (if (number? external) (max 0 (long external)) 0)
                      exp-ab (if (number? array-bufs) (max 0 (long array-bufs)) 0)
                      exp-off (max 0 (- exp-rss exp-ht))]
                  (and (= exp-rss (:rss-bytes m))
                       (= exp-hu (:heap-used-bytes m))
                       (= exp-ht (:heap-total-bytes m))
                       (= exp-ext (:external-bytes m))
                       (= exp-ab (:array-buffers-bytes m))
                       (= exp-off (:off-heap-bytes m))
                       (every? #(and (integer? %) (>= % 0)) (vals m))))))

(defspec ^{:doc "BIP-018-SOAK-F4: Every failed, non-2xx, or malformed POST /artifact/v1/pointer response fails closed."}
  prop-artifact-pointer-upload-never-silently-succeeds 100
  (prop/for-all [status (gen/one-of [(gen/return nil)
                                     (gen/choose 200 204)
                                     (gen/choose 400 429)
                                     (gen/choose 500 507)])
                 body-ok? (gen/one-of [(gen/return nil) gen/boolean])
                 transport-err (gen/one-of [(gen/return nil)
                                            (gen/elements ["timeout" "ECONNRESET" "socket hang up"])])]
                (let [parsed-body (when (some? body-ok?) {"ok" body-ok?})
                      res (core-infra/evaluate-artifact-pointer-upload-response
                           {:status status
                            :parsed-body parsed-body
                            :transport-error transport-err})
                      should-succeed? (and (nil? transport-err)
                                           (integer? status)
                                           (<= 200 status 299)
                                           (true? body-ok?))]
                  (and (= should-succeed? (boolean (:ok? res)))
                       (if should-succeed?
                         (nil? (:error res))
                         (and (keyword? (:error res))
                              (boolean? (:retryable? res))))))))

(defspec ^{:doc "BIP-018-SOAK-F1 / BIP-025 §4.2: should-trigger-offheap-gc? enforces cooldown (120s), gc availability, and ArrayBuffer/external thresholds (32 MiB / 64 MiB)."}
  prop-offheap-gc-trigger-throttled-and-bounded 100
  (prop/for-all [ab-bytes (gen/choose 0 (* 64 1024 1024))
                 ext-bytes (gen/choose 0 (* 96 1024 1024))
                 elapsed-ms (gen/choose 0 240000)
                 gc-avail? gen/boolean]
                (let [last-gc 1000000
                      now-ms (+ last-gc elapsed-ms)
                      mem {:array-buffers-bytes ab-bytes
                           :external-bytes ext-bytes}
                      trigger? (core-infra/should-trigger-offheap-gc?
                                {:memory mem
                                 :last-gc-ms last-gc
                                 :now-ms now-ms
                                 :gc-available? gc-avail?})
                      expected? (and gc-avail?
                                     (>= elapsed-ms core-infra/default-offheap-gc-cooldown-ms)
                                     (or (>= ab-bytes core-infra/default-offheap-gc-max-array-buffers-bytes)
                                         (>= ext-bytes core-infra/default-offheap-gc-max-external-bytes)))]
                  (= expected? trigger?))))

(def ^:private gen-passthrough-event
  (gen/one-of
   [(gen/let [side (gen/elements [:client :backend])
              had-err? gen/boolean
              peer-fin? gen/boolean
              stale? gen/boolean]
      {:type :socket-close
       :side side
       :had-error? had-err?
       :peer-writable-finished? peer-fin?
       :generation (if stale? 0 1)})
    (gen/let [side (gen/elements [:client :backend])
              stale? gen/boolean]
      {:type :socket-finish
       :side side
       :generation (if stale? 0 1)})
    (gen/let [side (gen/elements [:client :backend])
              stale? gen/boolean]
      {:type :socket-error
       :side side
       :detail "ECONNRESET"
       :generation (if stale? 0 1)})
    (gen/let [side (gen/elements [:client :backend])
              stale? gen/boolean]
      {:type :drain-timeout
       :side side
       :generation (if stale? 0 1)})]))

(defspec ^{:doc "Rule 1/4/5: Model-based command-sequence test for passthrough socket pair lifecycle.
                 Proves: (1) stale-generation callbacks never mutate phase/sockets and emit counted :diagnose,
                 (2) any close/error followed by finish or drain-timeout ALWAYS destroys both sockets (zero leaked FDs/ArrayBuffers),
                 (3) clean close while peer is still flushing emits :end-socket + :schedule-drain-timeout (no premature TCP RST)."}
  prop-passthrough-pair-zero-leaked-sockets 150
  (prop/for-all [events (gen/vector gen-passthrough-event 1 20)]
                (let [init-st (core-infra/init-passthrough-pair {:generation 1})
                      {:keys [st all-effs stale-ok? clean-drain-ok?]}
                      (reduce
                       (fn [{:keys [st all-effs stale-ok? clean-drain-ok?]} ev]
                         (let [[st' effs] (core-infra/transition-passthrough-pair st ev)
                               is-stale? (and (some? (:generation ev))
                                              (< (long (:generation ev)) (long (:generation st 1))))
                               stale-check (if is-stale?
                                             (and (= (:phase st) (:phase st'))
                                                  (= (:client-closed? st) (:client-closed? st'))
                                                  (= (:backend-closed? st) (:backend-closed? st'))
                                                  (= (inc (long (:ignored-stale st 0)))
                                                     (long (:ignored-stale st' 0)))
                                                  (some #(and (= :fx/diagnose (:fx/type %))
                                                              (= :stale-passthrough-callback (:reason %)))
                                                        effs))
                                             true)
                               peer (if (= :client (:side ev)) :backend :client)
                               peer-already-closed? (if (= peer :client) (:client-closed? st) (:backend-closed? st))
                               peer-already-fin? (or (boolean (:peer-writable-finished? ev))
                                                     (if (= peer :client)
                                                       (:client-writable-finished? st)
                                                       (:backend-writable-finished? st)))
                               clean-drain-check (if (and (not is-stale?)
                                                          (= :socket-close (:type ev))
                                                          (= :spliced (:phase st))
                                                          (not (:had-error? ev))
                                                          (not peer-already-closed?)
                                                          (not peer-already-fin?))
                                                   (and (= :draining (:phase st'))
                                                        (some #(and (= :end (:mode %)) (= peer (:side %))) effs)
                                                        (some #(and (= :set (:op %)) (= :drain-timeout (:timer-id %)) (= peer (:side %))) effs)
                                                        (not (some #(= :destroy (:mode %)) effs)))
                                                   true)]
                           {:st st'
                            :all-effs (into all-effs effs)
                            :stale-ok? (and stale-ok? stale-check)
                            :clean-drain-ok? (and clean-drain-ok? clean-drain-check)}))
                       {:st init-st :all-effs [] :stale-ok? true :clean-drain-ok? true}
                       events)
                      ;; If left in :draining, a drain-timeout MUST close both sockets with :destroy-socket + :diagnose
                      [final-st final-effs]
                      (if (= :draining (:phase st))
                        (let [open-side (if (:client-closed? st) :backend :client)]
                          (core-infra/transition-passthrough-pair st {:type :drain-timeout :side open-side :generation 1}))
                        [st []])
                      combined-effs (into all-effs final-effs)
                      closed-invariant? (if (or (:client-closed? final-st) (:backend-closed? final-st))
                                          (and (= :closed (:phase final-st))
                                               (:client-closed? final-st)
                                               (:backend-closed? final-st)
                                               (not (:drain-timer-active? final-st)))
                                          true)
                      timeout-diag-ok? (if (= :draining (:phase st))
                                         (and (some #(= :destroy (:mode %)) final-effs)
                                              (some #(and (= :fx/diagnose (:fx/type %))
                                                          (= :passthrough-drain-timeout (:reason %)))
                                                    final-effs))
                                         true)]
                  (and stale-ok?
                       clean-drain-ok?
                       closed-invariant?
                       timeout-diag-ok?
                       (vector? combined-effs)))))

(defspec ^{:doc "record-block-depth never overwrites cached parent depths or assigns depth > epoch when parent is in :executed-finalized-blocks, and repair-corrupt-block-depths heals any poisoned depth > epoch."}
  prop-streamlet-block-depth-never-exceeds-epoch-and-self-heals 100
  (prop/for-all [base-epoch (gen/choose 100 100000)
                 fin-ahead (gen/choose 1 50)
                 parent-depth-lag (gen/choose 1 20)]
                (let [p-epoch base-epoch
                      p-depth (max 1 (- p-epoch parent-depth-lag))
                      late-epoch (inc p-epoch)
                      tip-epoch (+ p-epoch fin-ahead 1)
                      tip-depth (+ p-depth fin-ahead 1)
                      fin-watermark (+ p-epoch fin-ahead)
                      p-hash "parent-exec-root"
                      late-hash "late-fork-block"
                      tip-hash "true-tip-block"
                      state {:blocks {p-hash {:epoch p-epoch :parent-hash "older-root"}
                                      late-hash {:epoch late-epoch :parent-hash p-hash}
                                      tip-hash {:epoch tip-epoch :parent-hash "mid-block"}}
                             :notarized-blocks #{p-hash late-hash tip-hash}
                             :executed-finalized-blocks #{p-hash}
                             :last-executed-finalized-epoch fin-watermark
                             :block-depths {p-hash p-depth
                                            tip-hash tip-depth}}
                      s1 (streamlet/record-block-depth state late-hash)
                      d-late (get-in s1 [:block-depths late-hash])
                      d-p-after (get-in s1 [:block-depths p-hash])
                      ;; Also test self-healing a pre-poisoned state where late-hash had depth > late-epoch
                      poisoned (assoc-in state [:block-depths late-hash] (+ fin-watermark 1))
                      healed (streamlet/repair-corrupt-block-depths poisoned)
                      d-healed (get-in healed [:block-depths late-hash])]
                  (and (= d-p-after p-depth)
                       (= d-late (inc p-depth))
                       (<= d-late late-epoch)
                       (< d-late tip-depth)
                       (<= d-healed late-epoch)
                       (< d-healed tip-depth)
                       (streamlet/longest-notarized-parent? healed tip-hash (inc tip-epoch))
                       (not (streamlet/longest-notarized-parent? healed late-hash (inc tip-epoch)))))))

;; Graduated from test/bitecho/d53_bip025_cache_persistence_telemetry_test.cljc (Wave 9B)

(defn- format-hex
  [n]
  #?(:clj (format "%x" (long (Math/abs (long n))))
     :cljs (.toString (js/Math.abs (long n)) 16)))

(defn- hex-cid
  [n]
  (let [s (format-hex n)]
    (subs (str "0000000000000000000000000000000000000000000000000000000000000000" s)
          (- (+ 64 (count s)) 64))))

(def ^:private d53-gen-cid
  (gen/fmap (fn [n]
              (let [h (format-hex n)]
                (subs (str "0000000000000000000000000000000000000000000000000000000000000000" h)
                      (count h))))
            (gen/choose 1 1000000)))

(def ^:private gen-tier
  (gen/elements [:pinned :active-pointer :historical-unreferenced]))

(def ^:private gen-media-type
  (gen/elements ["application/octet-stream"
                 "application/json"
                 "application/x-onnx"
                 "application/x-gguf"
                 "model/safetensors"
                 "application/x-bitecho-release-manifest"]))

(def ^:private gen-cache-entry
  (gen/let [cid d53-gen-cid
            sz (gen/choose 1024 (* 16 1024 1024))
            mt gen-media-type
            tier gen-tier
            freq (gen/choose 1 20)
            chunks (gen/choose 1 32)
            fcf (gen/elements [1.0 1.5 2.0 3.0])]
    {:cid cid
     :size-bytes sz
     :media-type mt
     :tier tier
     :freq freq
     :chunk-count chunks
     :fetch-cost-factor fcf}))

(defspec ^{:doc "BIP-025 §3.2: Strict tier monotonicity, budget convergence, and Rule 5 eviction diagnostics."}
  prop-cache-tier-monotonicity 50
  (prop/for-all [entries (gen/vector-distinct-by :cid gen-cache-entry {:min-elements 3 :max-elements 25})
                 budget-frac (gen/elements [0.1 0.35 0.6 0.85])]
                (let [idx0 (reduce (fn [idx e]
                                     (cache/record-put idx e))
                                   (cache/init-cache-index {})
                                   entries)
                      total-sz (:total-bytes idx0)
                      budget (max 1024 (long (* total-sz budget-frac)))
                      pinned-cids (into #{} (comp (filter #(= :pinned (:tier %))) (map :cid)) entries)
                      active-cids (into #{} (comp (filter #(= :active-pointer (:tier %))) (map :cid)) entries)
                      res (cache/plan-evictions idx0 {:max-cache-bytes budget
                                                      :pinned-cids pinned-cids
                                                      :active-pointer-cids active-cids})
                      evicted-cids (:evicted res)
                      idx1 (:cache-index res)
                      evicted-tiers (mapv #(get-in idx0 [:entries % :tier]) evicted-cids)
                      diags (filterv #(= :cache-blob-evicted (:reason %)) (:effects res))
                      remaining-tiers (set (map :tier (vals (:entries idx1))))
                      tier-rank {:historical-unreferenced 0 :active-pointer 1 :pinned 2}
                      evicted-ranks (mapv tier-rank evicted-tiers)]
                  (and
                   ;; 1. Never evict :pinned under normal budget pressure
                   (not-any? #(= :pinned %) evicted-tiers)
                   ;; 2. Tier eviction order is monotonically non-decreasing (Tier 2 before Tier 1)
                   (= evicted-ranks (vec (sort evicted-ranks)))
                   ;; 3. If any Tier 1 was evicted, zero Tier 2 entries remain
                   (or (not-any? #(= :active-pointer %) evicted-tiers)
                       (not (contains? remaining-tiers :historical-unreferenced)))
                   ;; 4. Budget convergence (unless only :pinned entries remain)
                   (or (<= (:total-bytes idx1) budget)
                       (every? #(= :pinned %) remaining-tiers))
                   ;; 5. Every evicted CID emits a matching Rule 5 :cache-blob-evicted diagnostic
                   (= (count evicted-cids) (count diags))
                   (= (set evicted-cids) (set (map :cid diags)))))))

(defspec ^{:doc "BIP-025 §3.1/3.2: Large high-value model weights strictly outscore transient 50 KiB - 2 MiB blobs."}
  prop-cache-value-aware-gdsf-beats-naive-size 50
  (prop/for-all [model-mib (gen/choose 100 500)
                 model-freq (gen/choose 1 10)
                 transient-kib (gen/choose 50 2048)
                 transient-count (gen/choose 20 80)]
                (let [model-bytes (* model-mib 1024 1024)
                      model-entry {:cid (hex-cid 999999)
                                   :size-bytes model-bytes
                                   :media-type "application/x-onnx"
                                   :tier :historical-unreferenced
                                   :freq model-freq
                                   :chunk-count model-mib
                                   :fetch-cost-factor 2.0}
                      transient-bytes (* transient-kib 1024)
                      transients (mapv (fn [i]
                                         {:cid (hex-cid (inc i))
                                          :size-bytes transient-bytes
                                          :media-type "application/octet-stream"
                                          :tier :historical-unreferenced
                                          :freq 1
                                          :chunk-count (max 1 (quot transient-kib 1024))
                                          :fetch-cost-factor 1.0})
                                       (range transient-count))
                      model-score (cache/retention-score 0.0 model-entry)
                      transient-score (cache/retention-score 0.0 (first transients))
                      idx0 (reduce cache/record-put
                                   (cache/init-cache-index {})
                                   (conj transients model-entry))
                      ;; Budget fits model + half of transients
                      budget (+ model-bytes (quot (* transient-bytes transient-count) 2))
                      res (cache/plan-evictions idx0 {:max-cache-bytes budget})
                      idx1 (:cache-index res)]
                  (and (> model-score (* 10.0 transient-score))
                       (contains? (:entries idx1) (:cid model-entry))
                       (<= (:total-bytes idx1) budget)))))

(deftest test-worked-kokoro-350mib-vs-10k-transient-blobs
  (testing "BIP-025 §3.3 exact worked GDSF table: 350 MiB Kokoro vs 10,000 x 50 KiB transient blobs under 512 MiB budget"
    (let [kokoro-bytes (* 350 1024 1024)
          transient-bytes (* 50 1024)
          two-mib (* 2 1024 1024)
          kokoro-f1 {:cid (hex-cid 777777)
                     :size-bytes kokoro-bytes
                     :media-type "application/x-onnx"
                     :tier :historical-unreferenced
                     :freq 1
                     :chunk-count 350
                     :fetch-cost-factor 2.0}
          kokoro-f5 (assoc kokoro-f1 :freq 5)
          transient-f1 {:cid (hex-cid 1)
                        :size-bytes transient-bytes
                        :media-type "application/octet-stream"
                        :tier :historical-unreferenced
                        :freq 1
                        :chunk-count 1
                        :fetch-cost-factor 1.0}
          transient-f3 (assoc transient-f1 :freq 3)
          build-artifact {:cid (hex-cid 2)
                          :size-bytes two-mib
                          :media-type "application/octet-stream"
                          :tier :historical-unreferenced
                          :freq 1
                          :chunk-count 2
                          :fetch-cost-factor 1.0}
          approx= (fn [expected actual tol] (<= (Math/abs (- (double expected) (double actual))) tol))]
      (is (and (approx= 0.53 (cache/retention-score 0.0 transient-f1) 0.02)
               (approx= 1.59 (cache/retention-score 0.0 transient-f3) 0.02)
               (approx= 0.56 (cache/retention-score 0.0 build-artifact) 0.02)
               (approx= 340.89 (cache/retention-score 0.0 kokoro-f1) 0.05)
               (approx= 1704.43 (cache/retention-score 0.0 kokoro-f5) 0.05)))

      ;; Full 10,000 transient + 1 Kokoro 350 MiB simulation under 512 MiB budget
      (let [entries (into {(:cid kokoro-f1) kokoro-f1}
                          (map (fn [i]
                                 (let [c (hex-cid (+ 10 i))]
                                   [c (assoc transient-f1 :cid c)])))
                          (range 10000))
            total-bytes (+ kokoro-bytes (* 10000 transient-bytes))
            idx0 (assoc (cache/init-cache-index {})
                        :entries entries
                        :total-bytes total-bytes)
            budget (* 512 1024 1024)
            res (cache/plan-evictions idx0 {:max-cache-bytes budget})
            idx1 (:cache-index res)]
        (is (contains? (:entries idx1) (:cid kokoro-f1))
            "350 MiB Kokoro open weight MUST be retained with 0 evictions")
        (is (= 6683 (count (:evicted res)))
            "Exactly 6,683 transient 50 KiB blobs should be evicted")
        (is (<= (:total-bytes idx1) budget))
        (is (approx= 0.53 (:clock-l idx1) 0.02))))))

(defspec ^{:doc "BIP-025 §2.2 & §3.2: Host disk watermark shrinks effective budget; index rebuild is deterministic."}
  prop-cache-host-disk-watermark-and-index-rebuild-determinism 50
  (prop/for-all [entries (gen/vector-distinct-by :cid gen-cache-entry {:min-elements 2 :max-elements 15})
                 corrupt-count (gen/choose 0 5)]
                (let [disk-inv (concat
                                (mapv (fn [e]
                                        {:cid (:cid e)
                                         :size-bytes (:size-bytes e)
                                         :mtime-ms 1000000
                                         :media-type (:media-type e)})
                                      entries)
                                (mapv (fn [i]
                                        {:cid (str "not-a-valid-cid-" i)
                                         :size-bytes 123
                                         :mtime-ms 1000000})
                                      (range corrupt-count)))
                      pinned (into #{} (comp (filter #(= :pinned (:tier %))) (map :cid)) entries)
                      active (into #{} (comp (filter #(= :active-pointer (:tier %))) (map :cid)) entries)
                      r1 (cache/rebuild-index-from-disk disk-inv {:pinned-cids pinned :active-pointer-cids active})
                      r2 (cache/rebuild-index-from-disk (reverse disk-inv) {:pinned-cids pinned :active-pointer-cids active})
                      idx1 (:cache-index r1)
                      idx2 (:cache-index r2)
                      rebuilt-diag (first (filter #(= :cache-index-rebuilt (:reason %)) (:effects r1)))
                      ;; Now trigger host free-space watermark pressure
                      wm (* 512 1024 1024)
                      ev-res (cache/plan-evictions idx1 {:max-cache-bytes (* 2 1024 1024 1024)
                                                         :host-free-bytes (- wm (max 1 (quot (:total-bytes idx1) 2)))
                                                         :min-free-disk-bytes wm
                                                         :pinned-cids pinned
                                                         :active-pointer-cids active})]
                  (and (= (count entries) (count (:entries idx1)))
                       (= (:entries idx1) (:entries idx2))
                       (= (:total-bytes idx1) (:total-bytes idx2))
                       (some? rebuilt-diag)
                       (= (count entries) (:entry-count rebuilt-diag))
                       (= corrupt-count (:corrupt-skipped rebuilt-diag))
                       (every? #(= :host-disk-watermark (:cause %))
                               (filter #(= :cache-blob-evicted (:reason %)) (:effects ev-res)))))))

(defspec ^{:doc "BIP-025 §2.2-2.4: Legacy bloated states migrate losslessly, idempotently, with zero inline blobs in Core State or Backups."}
  prop-legacy-migration-core-cache-split-and-backup-boundary 30
  (prop/for-all [payloads (gen/vector (gen/not-empty gen/string-alphanumeric) 1 8)]
                (let [blobs-list (mapv (fn [s] (data/make-blob s "text/plain")) payloads)
                      blobs-map (into {} (map (fn [b] [(:blob/cid b) b])) blobs-list)
                      ;; Duplicate across legacy maps (matching Vector's :blobs + :artifact-blobs bloat)
                      legacy-state {:pubkey (hex-cid 42)
                                    :epoch 100
                                    :petnames {"alice" (hex-cid 11)}
                                    :pinned-cids #{(:blob/cid (first blobs-list))}
                                    :pointers {"p/1" {:pointer/target (:blob/cid (first blobs-list))}}
                                    :blobs blobs-map
                                    :artifact-blobs blobs-map
                                    :storage-blobs blobs-map
                                    :capability-blobs blobs-map
                                    :blob-index {:stale true}
                                    :governance {:blobs blobs-map :pointers {"g/1" {:pointer/path "g/1"}}}}
                      ex1 (hub-pers/extract-legacy-inline-blobs legacy-state)
                      compacted (:compacted-state ex1)
                      ;; Second run on compacted state must be idempotent no-op
                      ex2 (hub-pers/extract-legacy-inline-blobs compacted)
                      ;; encode-light-state must strip residual inline blobs & :blob-index
                      encoded-legacy (hub-pers/encode-light-state legacy-state)
                      decoded-legacy (hub-pers/decode-light-state encoded-legacy)
                      ;; BIP-022 backup boundary (L1): zero blobs, zero cache index
                      backup-payload (backup/extract-backup-payload legacy-state {:node-role :light :seq 1 :now-ms 1000})]
                  (and (true? (:had-inline-blobs? ex1))
                       (= (count blobs-map) (count (:unique-blobs ex1)))
                       (pos? (:deduplicated-count ex1))
                       (nil? (:blobs compacted))
                       (nil? (:artifact-blobs compacted))
                       (nil? (:storage-blobs compacted))
                       (nil? (:capability-blobs compacted))
                       (nil? (:blob-index compacted))
                       (nil? (get-in compacted [:governance :blobs]))
                       (= (:petnames legacy-state) (:petnames compacted))
                       (= (:pinned-cids legacy-state) (:pinned-cids compacted))
                       (false? (:had-inline-blobs? ex2))
                       (empty? (:unique-blobs ex2))
                       ;; encode-light-state hard invariant
                       (nil? (:blobs decoded-legacy))
                       (nil? (:artifact-blobs decoded-legacy))
                       (nil? (:blob-index decoded-legacy))
                       ;; L1 backup boundary
                       (not (contains? backup-payload :blobs))
                       (not (contains? backup-payload :artifact-blobs))
                       (not (contains? backup-payload :storage-blobs))
                       (not (contains? backup-payload :blob-index))
                       (= (:pinned-cids legacy-state) (set (:pinned-cids backup-payload)))))))

(defspec ^{:doc "BIP-025 §2.4 (V2, A1): Migration headroom planner spills Tier 2 when tight and fails closed on ENOSPC."}
  prop-migration-disk-headroom-spill-and-enospc-fail-closed 50
  (prop/for-all [t0-sz (gen/choose 10000 50000)
                 t2-count (gen/choose 2 8)
                 t2-sz (gen/choose 10000 40000)]
                (let [t0-cid (hex-cid 1)
                      t2-cids (mapv #(hex-cid (+ 10 %)) (range t2-count))
                      unique-blobs (into {t0-cid {:cid t0-cid :size-bytes t0-sz :media-type "application/x-onnx"}}
                                         (map (fn [c] [c {:cid c :size-bytes t2-sz :media-type "application/octet-stream"}]))
                                         t2-cids)
                      core-sz 5000
                      min-free 10000
                      ;; Case A: plenty of space
                      plenty (+ t0-sz (* t2-count t2-sz) core-sz min-free 50000)
                      res-a (cache/plan-migration-spill unique-blobs {:pinned-cids #{t0-cid}
                                                                      :active-pointer-cids #{}
                                                                      :host-free-bytes plenty
                                                                      :compacted-core-bytes core-sz
                                                                      :min-free-disk-bytes min-free})
                      ;; Case B: tight disk (fits Core + T0 + 1 T2 blob, must spill rest of T2)
                      tight (+ t0-sz t2-sz core-sz min-free)
                      res-b (cache/plan-migration-spill unique-blobs {:pinned-cids #{t0-cid}
                                                                      :active-pointer-cids #{}
                                                                      :host-free-bytes tight
                                                                      :compacted-core-bytes core-sz
                                                                      :min-free-disk-bytes min-free})
                      ;; Case C: insufficient even for Core + T0 -> fail closed
                      insufficient (max 0 (dec (+ t0-sz core-sz min-free)))
                      res-c (cache/plan-migration-spill unique-blobs {:pinned-cids #{t0-cid}
                                                                      :active-pointer-cids #{}
                                                                      :host-free-bytes insufficient
                                                                      :compacted-core-bytes core-sz
                                                                      :min-free-disk-bytes min-free
                                                                      :legacy-state-bytes 999999})]
                  (and (true? (:ok? res-a))
                       (empty? (:spilled-cids res-a))
                       (true? (:ok? res-b))
                       (true? (:tight-disk? res-b))
                       (contains? (set (:retained-cids res-b)) t0-cid)
                       (pos? (count (:spilled-cids res-b)))
                       (some #(= :migration-disk-pressure (:reason %)) (:effects res-b))
                       (false? (:ok? res-c))
                       (= :migration-insufficient-disk-space (:error res-c))
                       (some #(= :migration-insufficient-disk-space (:reason %)) (:effects res-c))))))

(defspec ^{:doc "BIP-025 §5.1 (Rule 1, 4, 5): Model-based command-sequence test for coalesced async persistence."}
  prop-coalesced-async-writer-command-sequence 50
  (prop/for-all [cmds (gen/vector
                       (gen/one-of
                        [(gen/let [ep (gen/choose 1 1000)]
                           {:cmd :request :epoch ep})
                         (gen/return {:cmd :succeed-current})
                         (gen/return {:cmd :fail-current})
                         (gen/let [stale-delta (gen/choose 1 5)]
                           {:cmd :succeed-stale :delta stale-delta})
                         (gen/let [stale-delta (gen/choose 1 5)]
                           {:cmd :fail-stale :delta stale-delta})])
                       1 40)]
                (let [init-st (snap/init-writer-state {:node-id "light-node"})]
                  (loop [st init-st
                         remaining cmds
                         prev-gen 0]
                    (if (empty? remaining)
                      true
                      (let [c (first remaining)
                            curr-gen (long (:generation st 0))
                            ev (case (:cmd c)
                                 :request {:type :request-write :epoch (:epoch c) :payload {:ep (:epoch c)}}
                                 :succeed-current {:type :write-succeeded :generation curr-gen :epoch (get-in st [:in-flight :epoch] 0)}
                                 :fail-current {:type :write-failed :generation curr-gen :epoch (get-in st [:in-flight :epoch] 0) :error :io-err}
                                 :succeed-stale {:type :write-succeeded :generation (max 0 (- curr-gen (:delta c))) :epoch 0}
                                 :fail-stale {:type :write-failed :generation (max 0 (- curr-gen (:delta c))) :epoch 0 :error :stale})
                            was-pending? (some? (:pending st))
                            was-writing? (= :writing (:phase st))
                            [st' effs] (snap/transition-writer st ev)
                            next-gen (long (:generation st' 0))
                            ok? (and
                                 ;; Monotonic generation
                                 (>= next-gen prev-gen)
                                 ;; At most 1 in-flight write
                                 (if (= :writing (:phase st')) (some? (:in-flight st')) (nil? (:in-flight st')))
                                 ;; Coalescing emits counted diagnostic
                                 (or (not (and (= :request (:cmd c)) was-writing? was-pending?))
                                     (some #(= :snapshot-write-coalesced (:reason %)) effs))
                                 ;; Stale callback emits counted diagnostic
                                 (or (not (contains? #{:succeed-stale :fail-stale} (:cmd c)))
                                     (and (pos? curr-gen)
                                          (= (inc (long (:ignored-stale st 0))) (long (:ignored-stale st' 0)))
                                          (some #(= :stale-snapshot-callback (:reason %)) effs))
                                     (zero? curr-gen)))]
                        (if ok?
                          (recur st' (rest remaining) next-gen)
                          false)))))))

(defspec ^{:doc "BIP-025 §4.1: Strict O(1) caps on :executed-root-depths, :expired-gossip-ids/order, and :epoch-to-message-roles."}
  prop-full-node-bounded-snapshot-caps 30
  (prop/for-all [depth-count (gen/choose 60 140)
                 gossip-count (gen/choose 60 140)
                 role-epochs (gen/choose 20 50)]
                (let [max-depths 32
                      max-gossip 24
                      gossip-ttl 6
                      new-epoch 200
                      ;; Build state with bloated :executed-root-depths, :expired-gossip-ids/order, and orphaned :epoch-to-message-roles
                      active-h "blk-active-tip"
                      active-parent "blk-active-parent"
                      exec-depths (into {active-h 500 active-parent 499}
                                        (map (fn [i] [(str "old-blk-" i) (inc i)]))
                                        (range depth-count))
                      gossip-vec (mapv #(str "gossip-" %) (range gossip-count))
                      orphan-roles (into {}
                                         (map (fn [i] [(- new-epoch i) {"m" :echo}]))
                                         (range role-epochs))
                      st0 {:epoch (dec new-epoch)
                           :blocks {active-h {:hash active-h :parent-hash active-parent :epoch new-epoch}}
                           :block-depths {active-h 500}
                           :executed-finalized-blocks #{active-parent}
                           :executed-finalized-blocks-order [active-parent]
                           :latest-finalized-block-hash active-parent
                           :executed-root-depths exec-depths
                           :expired-gossip-ids (set gossip-vec)
                           :expired-gossip-order gossip-vec
                           :epoch-to-messages {new-epoch #{"m-live"}}
                           :epoch-to-message-roles orphan-roles
                           :messages {}
                           :message-epochs {}}
                      cfg {:gossip-ttl-epochs gossip-ttl
                           :frozen-log-retention-epochs 10
                           :max-executed-root-depths max-depths
                           :max-expired-gossip-ids max-gossip}
                      st1 (sm/prune-epoch-state st0 new-epoch cfg)]
                  (and (<= (count (:executed-root-depths st1)) max-depths)
                       (= 500 (get-in st1 [:executed-root-depths active-h]))
                       (= 499 (get-in st1 [:executed-root-depths active-parent]))
                       (<= (count (:expired-gossip-ids st1)) max-gossip)
                       (= (count (:expired-gossip-ids st1))
                          (count (:expired-gossip-order st1)))
                       (<= (count (:epoch-to-message-roles st1)) (+ gossip-ttl 4))
                       (every? #(>= % (- new-epoch gossip-ttl))
                               (keys (:epoch-to-message-roles st1)))))))

(defspec ^{:doc "BIP-025 §4.2: Off-heap GC never triggers below 32 MiB AB / 64 MiB ext, honors 120s cooldown & ineffective backoff."}
  prop-offheap-gc-hysteresis-and-ineffective-backoff 50
  (prop/for-all [ab-mib (gen/choose 0 96)
                 ext-mib (gen/choose 0 128)
                 elapsed-s (gen/choose 0 240)]
                (let [ab-bytes (* ab-mib 1024 1024)
                      ext-bytes (* ext-mib 1024 1024)
                      mem {:array-buffers-bytes ab-bytes :external-bytes ext-bytes}
                      last-gc 1000000
                      now-ms (+ last-gc (* elapsed-s 1000))
                      trig? (core-infra/should-trigger-offheap-gc?
                             {:memory mem :last-gc-ms last-gc :now-ms now-ms :gc-available? true})
                      expected? (and (>= (* elapsed-s 1000) 120000)
                                     (or (>= ab-bytes (* 32 1024 1024))
                                         (>= ext-bytes (* 64 1024 1024))))
                      ;; Verify ineffective GC exponential backoff (120s -> 240s -> 480s -> 600s cap)
                      st0 (core-infra/init-offheap-gc-state)
                      high-mem {:array-buffers-bytes (* 40 1024 1024) :external-bytes (* 70 1024 1024)}
                      ;; Reclaim 0% (< 10%) -> backoff to 240s + :offheap-gc-ineffective-backoff
                      [st1 eff1] (core-infra/record-offheap-gc-result st0 {:now-ms 200000
                                                                           :pre-memory high-mem
                                                                           :post-memory high-mem
                                                                           :pause-ms 45})
                      [st2 _] (core-infra/record-offheap-gc-result st1 {:now-ms 500000
                                                                        :pre-memory high-mem
                                                                        :post-memory high-mem
                                                                        :pause-ms 50})
                      [st3 _] (core-infra/record-offheap-gc-result st2 {:now-ms 1000000
                                                                        :pre-memory high-mem
                                                                        :post-memory high-mem
                                                                        :pause-ms 55})
                      ;; Effective GC (>= 10% reclaimed) resets cooldown to 120s
                      low-mem {:array-buffers-bytes (* 10 1024 1024) :external-bytes (* 10 1024 1024)}
                      [st4 _] (core-infra/record-offheap-gc-result st3 {:now-ms 1700000
                                                                        :pre-memory high-mem
                                                                        :post-memory low-mem
                                                                        :pause-ms 30})]
                  (and (= expected? trig?)
                       (= 240000 (:effective-cooldown-ms st1))
                       (some #(= :offheap-gc-ineffective-backoff (:reason %)) eff1)
                       (= 480000 (:effective-cooldown-ms st2))
                       (= 600000 (:effective-cooldown-ms st3))
                       (= 120000 (:effective-cooldown-ms st4))
                       (= 30 (:last-gc-pause-ms st4))))))

(defspec ^{:doc "BIP-025 §4.3: evict-hot-lru uses 0.85 low-water hysteresis; scan-resistant admission protects warm working set."}
  prop-blob-store-hot-hysteresis-and-scan-resistance 30
  (prop/for-all [blob-count (gen/choose 12 24)]
                (let [;; Each blob ~100 bytes, max-hot-bytes = 1000, low-water = 850
                      st0 (data/init-blob-store {:max-hot-bytes 1000
                                                 :hot-evict-low-water-ratio 0.85})
                      blobs (mapv (fn [i]
                                    (data/make-blob (str "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" "-" i)
                                                    "application/octet-stream"))
                                  (range blob-count))
                      st1 (reduce (fn [s b] (:store (data/put-blob s b))) st0 blobs)
                      ;; Scan-resistant store: first write of unpinned blob goes cold, second hit promotes to hot
                      sr0 (data/init-blob-store {:max-hot-bytes 500
                                                 :scan-resistant-admission? true})
                      warm-blob (data/make-blob (apply str (repeat 200 "w")) "text/plain")
                      ;; Put warm blob twice -> promoted to hot
                      sr1 (:store (data/put-blob sr0 warm-blob))
                      sr2 (:store (data/put-blob sr1 warm-blob))
                      ;; Stream 5 one-shot scan blobs -> warm blob stays hot!
                      sr3 (reduce (fn [s i]
                                    (:store (data/put-blob s (data/make-blob (str (apply str (repeat 200 "s")) i) "text/plain"))))
                                  sr2
                                  (range 5))]
                  (and (<= (:hot-bytes st1) 1000)
                       (nil? (get-in sr1 [:entries (:blob/cid warm-blob) :bytes]))
                       (some? (get-in sr2 [:entries (:blob/cid warm-blob) :bytes]))
                       (some? (get-in sr3 [:entries (:blob/cid warm-blob) :bytes]))))))

(defspec ^{:doc "BIP-025 §5.3: 60-sample latency ring buffer invariants, threshold diagnostics, and status/statusz surfacing."}
  prop-latency-ring-buffer-and-threshold-diagnostics 50
  (prop/for-all [samples (gen/vector (gen/choose 0 1000) 1 90)]
                (let [warn-ms 250
                      [ring diags] (reduce (fn [[r ds] s]
                                             (let [[r' effs] (status-core/record-latency-sample
                                                              r s {:max-samples 60
                                                                   :warn-ms warn-ms
                                                                   :diag-reason :state-save-slow})]
                                               [r' (into ds effs)]))
                                           [[] []]
                                           samples)
                      summary (status-core/summarize-latency-ring ring)
                      expected-slow (count (filter #(> % warn-ms) samples))
                      rendered (status-core/render-status
                                {:pubkey (hex-cid 5) :epoch 10}
                                {:runtime :nodejs-light
                                 :storage {:state-bytes 1843200
                                           :cache-bytes 10485760
                                           :cache-index-bytes 4096
                                           :cache-entries 12
                                           :cache-entries-by-tier {:pinned 1 :active-pointer 5 :historical-unreferenced 6}
                                           :cache-budget-bytes (* 2 1024 1024 1024)
                                           :events-log-bytes 1024
                                           :events-log-max-bytes (* 32 1024 1024)
                                           :host-free-disk-bytes (* 10 1024 1024 1024)}
                                 :latency {:state-save-ms ring
                                           :ctl-ms [5 10]
                                           :event-loop-lag-ms [1 2 3]
                                           :snapshot-encode-ms [15 20]}})
                      statusz (status-core/merge-full-node-statusz-contract
                               {:ok true :node_id "ns1"}
                               {:runtime :full-node
                                :storage {:state-bytes 500000 :cache-bytes 0 :cache-entries 0}
                                :latency {:event-loop-lag-ms ring :snapshot-encode-ms [19 34]}})]
                  (and (<= (count ring) 60)
                       (<= 0 (get summary "last") (get summary "max"))
                       (<= 0 (get summary "p95") (get summary "max"))
                       (= (last samples) (get summary "last"))
                       (= expected-slow (count diags))
                       (every? #(= :state-save-slow (:reason %)) diags)
                       (= 1843200 (get-in rendered ["storage" "state_bytes"]))
                       (= 10485760 (get-in rendered ["storage" "cache_bytes"]))
                       (= 12 (get-in rendered ["storage" "cache_entries"]))
                       (= (get summary "p95") (get-in rendered ["latency" "state_save_latency_ms" "p95"]))
                       (= (get summary "max") (get-in statusz [:latency "event_loop_lag_ms" "max"]))))))

(defspec ^{:doc "BIP-025 §5.2 (V1): Rotate-1 caps disk <= 2x max-bytes, emits :events-log-rotated, wait-event loses 0 events."}
  prop-events-log-rotation-and-wait-event-continuity 50
  (prop/for-all [ops (gen/vector
                      (gen/one-of [(gen/let [payload (gen/not-empty gen/string-alphanumeric)]
                                     {:op :append :line (str "{\"seq\":1,\"msg\":\"" payload "\"}\n")})
                                   (gen/return {:op :poll})])
                      5 45)
                 cap (gen/choose 64 256)]
                (let [init-fs {:active-ino 1 :active-bytes "" :rotated-ino nil :rotated-bytes nil :next-ino 2}
                      init-cursor {:offset 0 :ino 1}]
                  (loop [fs init-fs
                         cursor init-cursor
                         written []
                         read-all []
                         rot-diags []
                         remaining ops]
                    (if (empty? remaining)
                      ;; Final drain poll
                      (let [final-poll (cli/step-events-tail-model fs cursor)
                            all-read (into read-all (:lines final-poll))]
                        (and (= written all-read)
                             (<= (+ (count (:active-bytes fs)) (count (or (:rotated-bytes fs) "")))
                                 (* 2 (+ cap 128)))
                             (every? #(= :events-log-rotated (:reason %)) rot-diags)))
                      (let [step (first remaining)]
                        (if (= :append (:op step))
                          (let [{:keys [fs' effects]} (cli/step-events-log-append-model fs (:line step) cap)
                                rotated? (boolean (some #(= :events-log-rotated (:reason %)) effects))
                                ;; Under rotate-1 (single `.1` generation), wait-event polls at least once per rotation window
                                {:keys [cursor' lines]} (if rotated?
                                                          (cli/step-events-tail-model fs' cursor)
                                                          {:cursor' cursor :lines []})]
                            (recur fs' cursor' (conj written (str/trim (:line step)))
                                   (into read-all lines)
                                   (into rot-diags (filter #(= :events-log-rotated (:reason %)) effects))
                                   (rest remaining)))
                          (let [{:keys [cursor' lines]} (cli/step-events-tail-model fs cursor)]
                            (recur fs cursor' written (into read-all lines) rot-diags (rest remaining))))))))))

#?(:clj
   (deftest test-jvm-disk-migration-crash-idempotency-and-enospc
     (testing "JVM load-light-state! extracts legacy blobs to cache/blobs/<2>/<cid>, compacts state.fressian, rebuilds corrupt index, and fails closed on ENOSPC"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-bip025-mig-" (into-array FileAttribute [])))
             state-file (io/file tmp-dir "state.fressian")
             b1 (data/make-blob (apply str (repeat 2048 "A")) "application/x-onnx")
             b2 (data/make-blob (apply str (repeat 2048 "B")) "application/octet-stream")
             blobs-map {(:blob/cid b1) b1 (:blob/cid b2) b2}
             legacy-state {:pubkey (hex-cid 99)
                           :epoch 77
                           :petnames {"bob" (hex-cid 88)}
                           :pinned-cids #{(:blob/cid b1)}
                           :blobs blobs-map
                           :artifact-blobs blobs-map}
             raw-legacy-bytes (fressian/encode-wire-uncompressed legacy-state)]
         (try
           ;; 1. Fail-closed ENOSPC check: simulate 100 bytes free -> original state.fressian untouched
           (Files/write (.toPath state-file) raw-legacy-bytes (into-array java.nio.file.OpenOption []))
           (let [enospc-res (jvm-ln/migrate-legacy-state-file!
                             (str state-file) legacy-state
                             {:host-free-bytes 100 :min-free-disk-bytes 50000})]
             (is (false? (:ok? enospc-res)))
             (is (= :migration-insufficient-disk-space (:error enospc-res)))
             (is (= (alength raw-legacy-bytes) (.length state-file))
                 "Original state.fressian must remain byte-for-byte untouched on ENOSPC"))

           ;; 2. Normal extract-before-compact migration
           (let [loaded (jvm-ln/load-light-state! (str state-file))
                 cache-dir (io/file tmp-dir "cache")
                 index-file (io/file cache-dir "index.fressian")
                 c1 (:blob/cid b1)
                 c2 (:blob/cid b2)
                 f1 (io/file cache-dir "blobs" (subs c1 0 2) c1)
                 f2 (io/file cache-dir "blobs" (subs c2 0 2) c2)]
             (is (and (map? loaded)
                      (nil? (:blobs loaded))
                      (nil? (:artifact-blobs loaded))
                      (= {"bob" (hex-cid 88)} (:petnames loaded))
                      (.exists f1)
                      (.exists f2)
                      (.exists index-file)))
             (is (< (.length state-file) (alength raw-legacy-bytes))
                 "Compacted state.fressian must be strictly smaller than legacy bloated state"))
           (finally
             (run! io/delete-file (reverse (file-seq tmp-dir)))))))))

(defn- mk-bytes
  [n fill-byte]
  #?(:clj (let [ba (byte-array n)]
            (java.util.Arrays/fill ba (unchecked-byte fill-byte))
            ba)
     :cljs (let [u8 (js/Uint8Array. n)]
             (.fill u8 (bit-and fill-byte 0xff))
             u8)))

(deftest test-f1-browser-runtime-cache-effects-eviction-and-hydrate
  (testing "Browser shell drains :cache-put, bounds live :blobs, evicts via GDSF, and hydrates back"
    (browser/clear-in-memory-blob-cache!)
    (let [b1 (mk-bytes 2048 11)
          b2 (mk-bytes 2048 22)
          b3 (mk-bytes 2048 33)
          c1 (data/compute-cid b1)
          c2 (data/compute-cid b2)
          c3 (data/compute-cid b3)
          st0 {:blobs {c1 b1 c2 b2 c3 b3}
               :pinned-cids #{}
               :pointers {}
               :diagnostics {}}
          effs [{:fx/type :fx/cas :op :put :cid c1 :bytes b1 :size-bytes 2048 :media-type "application/octet-stream"}
                {:fx/type :fx/cas :op :put :cid c2 :bytes b2 :size-bytes 2048 :media-type "application/octet-stream"}
                {:fx/type :fx/cas :op :put :cid c3 :bytes b3 :size-bytes 2048 :media-type "application/octet-stream"}]
          node-atom (atom st0)
          _ (browser/execute-browser-cache-effects! effs node-atom {:max-cache-bytes 4500})
          st1 @node-atom
          idx @browser/*browser-cache-index*
          retained-cids (set (keys (:entries idx)))
          evicted-cids (clojure.set/difference #{c1 c2 c3} retained-cids)]
      (is (empty? (:blobs st1)) "Live :blobs map must be pruned/bounded in memory")
      (is (<= (:total-bytes idx) 4500) "GDSF eviction enforces cache budget")
      (is (= 1 (count evicted-cids)) "Exactly 1 of 3 x 2 KiB blobs evicted under 4.5 KiB budget")
      (is (pos? (get-in st1 [:diagnostics :cache-blob-evicted] 0)) "Eviction emits counted diagnostic")
      (let [ret-cid (first retained-cids)
            ev-cid (first evicted-cids)
            hit-box (atom nil)
            miss-box (atom nil)
            _ (browser/hydrate-browser-cache-blob! ret-cid node-atom #(reset! hit-box %))
            _ (browser/hydrate-browser-cache-blob! ev-cid node-atom #(reset! miss-box %))
            hyd-hit @hit-box
            hyd-miss @miss-box]
        (is (true? (:ok? hyd-hit)) "Retained blob hydrates back after memory drop")
        (is (true? (:hydrated? hyd-hit)))
        (is (= ret-cid (data/compute-cid (if (map? (:blob hyd-hit)) (:blob/bytes (:blob hyd-hit)) (:blob hyd-hit)))))
        (is (= 2 (get-in @browser/*browser-cache-index* [:entries ret-cid :freq]))
            "Hydration increments GDSF hit count via cache/record-hit")
        (is (false? (:ok? hyd-miss)) "Evicted blob misses on hydrate")
        (is (= :cache-miss (:error hyd-miss)))
        (is (pos? (get-in @node-atom [:diagnostics :cache-miss] 0))
            "Cache miss emits counted :cache-miss diagnostic")))))

#?(:clj
   (deftest test-f1-jvm-runtime-cache-effects-eviction-and-hydrate
     (testing "JVM light-node shell drains :cache-put to disk, bounds :blobs, unlinks evicted files, and hydrates"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bip025-f1-jvm-" (into-array FileAttribute [])))
             b1 (mk-bytes 2048 41)
             b2 (mk-bytes 2048 42)
             b3 (mk-bytes 2048 43)
             c1 (data/compute-cid b1)
             c2 (data/compute-cid b2)
             c3 (data/compute-cid b3)]
         (try
           (swap! jvm-ln/jvm-light-runtime-atom update :telemetry assoc :cache-index (cache/init-cache-index) :diagnostics {})
           (let [st-atom (atom {:blobs {c1 b1 c2 b2 c3 b3}
                                :pinned-cids #{}
                                :pointers {}
                                :diagnostics {}})
                 effs [{:fx/type :fx/cas :op :put :cid c1 :bytes b1 :size-bytes 2048 :media-type "application/octet-stream"}
                       {:fx/type :fx/cas :op :put :cid c2 :bytes b2 :size-bytes 2048 :media-type "application/octet-stream"}
                       {:fx/type :fx/cas :op :put :cid c3 :bytes b3 :size-bytes 2048 :media-type "application/octet-stream"}]
                 _ (jvm-ln/execute-cache-effects! (.getAbsolutePath tmp-dir) effs st-atom {:max-cache-bytes 4500})
                 st1 @st-atom
                 idx (get-in @jvm-ln/jvm-light-runtime-atom [:telemetry :cache-index])
                 retained-cids (set (keys (:entries idx)))
                 evicted-cids (clojure.set/difference #{c1 c2 c3} retained-cids)
                 idx-file (io/file tmp-dir "cache" "index.fressian")]
             (is (.exists idx-file) "cache/index.fressian written to disk")
             (is (empty? (:blobs st1)) "Live :blobs pruned to stay bounded in memory")
             (is (and (= 2 (count retained-cids))
                      (= 1 (count evicted-cids))
                      (pos? (get-in st1 [:diagnostics :cache-blob-evicted] 0))))
             (doseq [cid retained-cids]
               (let [[sh nc] (cache/cid-shard-relpath cid)]
                 (is (.exists (io/file tmp-dir "cache" "blobs" sh nc)) "Retained blob file exists on disk")))
             (doseq [cid evicted-cids]
               (let [[sh nc] (cache/cid-shard-relpath cid)]
                 (is (not (.exists (io/file tmp-dir "cache" "blobs" sh nc)))
                     "Evicted blob file unlinked from disk")))
             (let [ret-cid (first retained-cids)
                   ev-cid (first evicted-cids)
                   hyd-hit (jvm-ln/hydrate-cache-blob! (.getAbsolutePath tmp-dir) ret-cid st-atom)
                   hyd-miss (jvm-ln/hydrate-cache-blob! (.getAbsolutePath tmp-dir) ev-cid st-atom)]
               (is (and (true? (:ok? hyd-hit))
                        (true? (:hydrated? hyd-hit))
                        (= ret-cid (data/compute-cid (if (map? (:blob hyd-hit)) (:blob/bytes (:blob hyd-hit)) (:blob hyd-hit))))
                        (= 2 (get-in @jvm-ln/jvm-light-runtime-atom [:telemetry :cache-index :entries ret-cid :freq]))
                        (false? (:ok? hyd-miss))
                        (= :cache-miss (:error hyd-miss))))
               (is (pos? (get-in @st-atom [:diagnostics :cache-miss] 0)))))
           (finally
             (doseq [f (reverse (file-seq tmp-dir))]
               (.delete f))))))))

#?(:cljs
   (deftest test-f1-node-runtime-cache-effects-eviction-and-hydrate
     (testing "Node.js light-node shell drains :cache-put to disk, bounds :blobs, unlinks evicted files, and hydrates"
       (let [fs (js/require "node:fs")
             os (js/require "node:os")
             path (js/require "node:path")
             tmp-dir (.mkdtempSync fs (.join path (.tmpdir os) "bip025-f1-node-"))
             state-file (.join path tmp-dir "state.fressian")
             b1 (mk-bytes 2048 51)
             b2 (mk-bytes 2048 52)
             b3 (mk-bytes 2048 53)
             c1 (data/compute-cid b1)
             c2 (data/compute-cid b2)
             c3 (data/compute-cid b3)]
         (try
           (swap! node-main/light-runtime-telemetry-atom assoc :cache-index (cache/init-cache-index) :diagnostics {})
           (let [st0 {:blobs {c1 b1 c2 b2 c3 b3}
                      :pinned-cids #{}
                      :pointers {}
                      :diagnostics {}}
                 effs [{:fx/type :fx/cas :op :put :cid c1 :bytes b1 :size-bytes 2048 :media-type "application/octet-stream"}
                       {:fx/type :fx/cas :op :put :cid c2 :bytes b2 :size-bytes 2048 :media-type "application/octet-stream"}
                       {:fx/type :fx/cas :op :put :cid c3 :bytes b3 :size-bytes 2048 :media-type "application/octet-stream"}]
                 st1 (node-main/execute-cache-effects-sync! state-file st0 effs {:max-cache-bytes 4500})
                 idx (:cache-index @node-main/light-runtime-telemetry-atom)
                 retained-cids (set (keys (:entries idx)))
                 evicted-cids (clojure.set/difference #{c1 c2 c3} retained-cids)
                 idx-file (.join path tmp-dir "cache" "index.fressian")]
             (is (.existsSync fs idx-file) "cache/index.fressian written to disk")
             (is (empty? (:blobs st1)) "Live :blobs pruned to stay bounded in memory")
             (is (and (= 2 (count retained-cids))
                      (= 1 (count evicted-cids))
                      (pos? (get-in st1 [:diagnostics :cache-blob-evicted] 0))))
             (doseq [cid retained-cids]
               (let [[sh nc] (cache/cid-shard-relpath cid)]
                 (is (.existsSync fs (.join path tmp-dir "cache" "blobs" sh nc)))))
             (doseq [cid evicted-cids]
               (let [[sh nc] (cache/cid-shard-relpath cid)]
                 (is (not (.existsSync fs (.join path tmp-dir "cache" "blobs" sh nc)))
                     "Evicted blob file unlinked on Node.js disk")))
             (let [ret-cid (first retained-cids)
                   ev-cid (first evicted-cids)
                   hyd-hit (node-main/hydrate-cache-blob! state-file st1 ret-cid {:sync? true})
                   hyd-miss (node-main/hydrate-cache-blob! state-file (:state hyd-hit) ev-cid {:sync? true})]
               (is (and (true? (:hit? hyd-hit))
                        (= :disk (:source hyd-hit))
                        (= ret-cid (data/compute-cid (:bytes hyd-hit)))
                        (= 2 (get-in @node-main/light-runtime-telemetry-atom [:cache-index :entries ret-cid :freq]))
                        (false? (:hit? hyd-miss))
                        (= :cache-miss (:reason hyd-miss))))
               (is (pos? (get-in (:state hyd-miss) [:diagnostics :cache-miss] 0)))))
           (finally
             (.rmSync fs tmp-dir #js {:recursive true :force true})))))))

#?(:clj
   (deftest test-f2-jvm-load-wrapper-preserves-blobs-on-migration-failure
     (testing "JVM load-light-state! preserves original inline blobs and blocks clobbering saves on ENOSPC"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bip025-f2-jvm-" (into-array FileAttribute [])))
             state-file (io/file tmp-dir "state.fressian")
             b1 (mk-bytes 2048 61)
             c1 (data/compute-cid b1)
             legacy-state {:schema-version 2
                           :node-id "f2-jvm"
                           :epoch 3
                           :pinned-cids #{c1}
                           :pointers {}
                           :blobs {c1 b1}
                           :diagnostics {}}
             legacy-bytes (fressian/encode-wire legacy-state)]
         (try
           (with-open [fos (java.io.FileOutputStream. state-file)]
             (.write fos legacy-bytes))
           (let [loaded-fail (jvm-ln/load-light-state! (.getAbsolutePath state-file) {:host-free-bytes 100})]
             (is (some? loaded-fail))
             (is (true? (:migration-deferred? loaded-fail)))
             (is (contains? (:blobs loaded-fail) c1)
                 "Original inline blobs MUST be preserved on migration failure")
             (is (pos? (get-in loaded-fail [:diagnostics :migration-insufficient-disk-space] 0)))
             ;; Next save MUST NOT overwrite/strip legacy state.fressian
             (is (false? (jvm-ln/save-light-state! (.getAbsolutePath state-file) loaded-fail)))
             (is (= (count legacy-bytes) (.length state-file))
                 "Legacy state.fressian must remain untouched for retry")
             ;; Retry succeeds once disk space is available
             (let [loaded-ok (jvm-ln/load-light-state! (.getAbsolutePath state-file) {:host-free-bytes (* 10 1024 1024 1024)})
                   [sh nc] (cache/cid-shard-relpath c1)]
               (is (not (:migration-deferred? loaded-ok)))
               (is (.exists (io/file tmp-dir "cache" "blobs" sh nc))
                   "Retry migrates preserved blob to Tier-2 cache")))
           (finally
             (doseq [f (reverse (file-seq tmp-dir))]
               (.delete f))))))))

#?(:cljs
   (deftest test-f2-node-load-wrapper-preserves-blobs-on-migration-failure
     (testing "Node.js load-light-state! preserves original inline blobs and blocks clobbering saves on ENOSPC"
       (let [fs (js/require "node:fs")
             os (js/require "node:os")
             path (js/require "node:path")
             tmp-dir (.mkdtempSync fs (.join path (.tmpdir os) "bip025-f2-node-"))
             state-file (.join path tmp-dir "state.fressian")
             b1 (mk-bytes 2048 62)
             c1 (data/compute-cid b1)
             legacy-state {:schema-version 2
                           :node-id "f2-node"
                           :epoch 3
                           :pinned-cids #{c1}
                           :pointers {}
                           :blobs {c1 b1}
                           :diagnostics {}}
             legacy-bytes (fressian/encode-wire legacy-state)]
         (try
           (.writeFileSync fs state-file legacy-bytes)
           (let [loaded-fail (node-main/load-light-state! state-file {:host-free-bytes 100})]
             (is (some? loaded-fail))
             (is (true? (:migration-deferred? loaded-fail)))
             (is (contains? (:blobs loaded-fail) c1)
                 "Original inline blobs MUST be preserved on migration failure")
             (is (pos? (get-in loaded-fail [:diagnostics :migration-insufficient-disk-space] 0)))
             ;; Next sync or async save MUST NOT overwrite/strip legacy state.fressian
             (is (false? (node-main/save-light-state! state-file loaded-fail)))
             (is (false? (node-main/save-light-state-async! state-file loaded-fail)))
             (is (= (.-byteLength legacy-bytes) (.-size (.statSync fs state-file)))
                 "Legacy state.fressian must remain untouched for retry")
             ;; Retry succeeds once disk space is available
             (let [loaded-ok (node-main/load-light-state! state-file {:host-free-bytes (* 10 1024 1024 1024)})
                   [sh nc] (cache/cid-shard-relpath c1)]
               (is (not (:migration-deferred? loaded-ok)))
               (is (.existsSync fs (.join path tmp-dir "cache" "blobs" sh nc))
                   "Retry migrates preserved blob to Tier-2 cache")))
           (finally
             (.rmSync fs tmp-dir #js {:recursive true :force true})))))))

(deftest test-f3-ctl-latency-recording-and-live-status-telemetry
  (testing "record-ctl-latency! records :ctl-ms, fires :ctl-latency-high, and render-status surfaces live metrics"
    (let [st-atom (atom (hub-pers/init-light-state {:pubkey-hex "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"} {}))
          effs-ok #?(:clj (jvm-ln/record-ctl-latency! 15 st-atom)
                     :cljs (node-main/record-ctl-latency! 15 st-atom))
          effs-hi #?(:clj (jvm-ln/record-ctl-latency! 850 st-atom)
                     :cljs (node-main/record-ctl-latency! 850 st-atom))
          rctx #?(:clj (jvm-ln/build-light-runtime-ctx)
                  :cljs (node-main/build-light-runtime-ctx))
          status-res (hub-dispatch/handle-command (assoc @st-atom :runtime-ctx rctx) {"cmd" "status"} nil)
          resp (hub-common/fx-reply status-res)
          lat (get resp "latency")
          ctl-lat (get lat "ctl_latency_ms")]
      (is (empty? effs-ok) "15ms is below 200ms :ctl-ms warn threshold")
      (is (= :ctl-latency-high (:reason (first effs-hi)))
          "850ms exceeds 200ms threshold and emits :ctl-latency-high")
      (is (pos? (get-in @st-atom [:diagnostics :ctl-latency-high] 0)))
      (is (map? lat) "bitecho.status/v1 surfaces live latency map")
      (is (and (= 850 (schema/long0 (get ctl-lat "last")))
               (>= (schema/long0 (get ctl-lat "max")) 850)
               (number? (get ctl-lat "p95"))))
      (is (map? (get resp "storage")) "bitecho.status/v1 surfaces live storage map"))))

;; Graduated from test/bitecho/d93_bip_b_phase1b_kem_directory_and_decrypt_test.cljc (Wave 9B)

(defn- make-mldsa65-id [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        dkp (pqc/mldsa65-keygen-deterministic seed)
        pid-res (principal/derive-principal-id :mldsa65 (:public-key dkp))
        pk-hex (basalt/bytes->hex (:public-key dkp))]
    {:principal-id (:principal-id pid-res)
     :signer-alg :mldsa65
     :signer-pk pk-hex
     :signer-sk (:private-key dkp)
     :pk-hex pk-hex
     :sk-bytes (:private-key dkp)}))

(defspec ^{:doc "Generative (Rule 1, 50 trials): static hybrid :kem-keys provision, idempotency, monotonic :kem/seq rotation, keybox decapsulation, and fail-closed corruption checks"}
  prop-phase1b-keystore-kem-provision-and-rotate-test
  50
  (prop/for-all
   [ed-idx (gen/choose 1 1000)
    kem-idx1 (gen/choose 1 1000)
    kem-idx2 (gen/choose 1001 2000)]
   (let [ed-seed (crypto/sha256 (fressian/utf8->bytes (str "ks-ed-" ed-idx)))
         ed-kp (crypto/pure-ed25519-keypair ed-seed)
         ed-pub (basalt/bytes->hex (:public ed-kp))
         pass "passphrase-bip-b-phase1b!"
         ks0 (kp/seal-keystore-edn {:pubkey ed-pub
                                    :seed-bytes ed-seed
                                    :passphrase pass
                                    :iterations 100
                                    :created-ms 1000
                                    :metadata {:fingerprint "fp-1"}})
         open0 (kp/open-keystore-edn ks0 pass)
         absent-res (kp/open-keystore-kem-keys open0)
         x1 (crypto/sha256 (fressian/utf8->bytes (str "x-1-" kem-idx1)))
         m1 (fressian/concat-bytes
             (crypto/sha256 (fressian/utf8->bytes (str "m-1a-" kem-idx1)))
             (crypto/sha256 (fressian/utf8->bytes (str "m-1b-" kem-idx1))))
         prov1 (kp/provision-keystore-kem-keys
                {:keystore-map ks0
                 :passphrase pass
                 :iterations 100
                 :x25519-seed-bytes x1
                 :mlkem768-seed-bytes m1})
                      ;; Idempotent repeat without :rotate? leaves seq=1 & key identical
         prov-idem (kp/provision-keystore-kem-keys
                    {:keystore-map (:keystore-map prov1)
                     :passphrase pass})
         open1 (kp/open-keystore-edn (:keystore-map prov1) pass)
         kem1 (kp/open-keystore-kem-keys open1)
                      ;; Negative: wrong passphrase, partial seeds, bad digest fail closed
         bad-pass (kp/provision-keystore-kem-keys {:keystore-map (:keystore-map prov1) :passphrase "wrong"})
         partial-meta-open (assoc-in open1 [:metadata] (dissoc (:metadata open1) :mlkem768-seed-hex))
         partial-res (kp/open-keystore-kem-keys partial-meta-open)
         bad-digest-open (assoc-in open1 [:metadata :kem-keys-pub-sha256] "0000000000000000000000000000000000000000000000000000000000000000")
         bad-digest-res (kp/open-keystore-kem-keys bad-digest-open)
                      ;; Positive: seal epoch keybox to provisioned :kem-keys & decapsulate with :member-keys
         steward (make-mldsa65-id (str "stew-" ed-idx))
         mk (crypto/sha256 (fressian/utf8->bytes (str "epoch-mk-" kem-idx1)))
         bundle-res (sb/seal-epoch-keybox-bundle
                     {:subnet-id "bitecho.org/dev"
                      :key-epoch 1
                      :min-key-epoch 1
                      :reason :scheduled
                      :epoch-master-key mk
                      :stewards [steward]
                      :members [(assoc (:kem-keys kem1) :member-id ed-pub)]})
         open-box (sb/open-epoch-keybox-bundle
                   (:bundle bundle-res)
                   (assoc (:member-keys kem1) :member-id ed-pub)
                   {:subnet-id "bitecho.org/dev"
                    :trusted-stewards [(:principal-id steward)]
                    :threshold 1
                    :require-pqc? true})
                      ;; Rotate with explicit second seed -> monotonic :kem/seq = 2 & preserves ed-pub + fingerprint
         x2 (crypto/sha256 (fressian/utf8->bytes (str "x-2-" kem-idx2)))
         m2 (fressian/concat-bytes
             (crypto/sha256 (fressian/utf8->bytes (str "m-2a-" kem-idx2)))
             (crypto/sha256 (fressian/utf8->bytes (str "m-2b-" kem-idx2))))
         rot2 (kp/provision-keystore-kem-keys
               {:keystore-map (:keystore-map prov1)
                :passphrase pass
                :rotate? true
                :x25519-seed-bytes x2
                :mlkem768-seed-bytes m2})
         open2 (kp/open-keystore-edn (:keystore-map rot2) pass)
         kem2 (kp/open-keystore-kem-keys open2)]
     (and (true? (:ok? absent-res))
          (false? (:present? absent-res))
          (true? (:ok? prov1))
          (true? (:modified? prov1))
          (= 1 (get-in prov1 [:kem-keys :kem/seq]))
          (true? (:ok? (sb/validate-kem-keys (:kem-keys prov1))))
          (true? (:ok? prov-idem))
          (false? (:modified? prov-idem))
          (= (:kem-keys prov1) (:kem-keys prov-idem))
          (true? (:ok? kem1))
          (true? (:present? kem1))
          (= (:kem-keys prov1) (:kem-keys kem1))
          (false? (:ok? bad-pass))
          (false? (:ok? partial-res))
          (false? (:ok? bad-digest-res))
          (true? (:ok? bundle-res))
          (true? (:ok? open-box))
          (= (basalt/bytes->hex mk) (basalt/bytes->hex (:epoch-master-key open-box)))
          (true? (:ok? rot2))
          (true? (:modified? rot2))
          (= 2 (get-in kem2 [:kem-keys :kem/seq]))
          (not= (get-in kem1 [:kem-keys :mlkem768-ek])
                (get-in kem2 [:kem-keys :mlkem768-ek]))
          (= "fp-1" (get-in open2 [:metadata :fingerprint]))))))

(deftest test-phase1b-sanitize-state-strips-kem-secrets-and-master-keys
  (testing "sanitize-state-for-persistence preserves public :kem-keys in :directory-cache while stripping :kem-member-keys, seeds, :keybox-keyring, and :epoch-master-key"
    (let [fresh (kp/generate-fresh-kem-keys-metadata)
          _ (is (true? (:ok? fresh)))
          dirty {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 :kem-keys (:kem-keys fresh)
                 :kem-member-keys (:member-keys fresh)
                 :x25519-priv (get-in fresh [:member-keys :x25519-priv])
                 :mlkem768-dk (get-in fresh [:member-keys :mlkem768-dk])
                 :x25519-seed-hex (get-in fresh [:metadata-patch :x25519-seed-hex])
                 :mlkem768-seed-hex (get-in fresh [:metadata-patch :mlkem768-seed-hex])
                 :keybox-keyring {:subnets {"bitecho.org/dev" {:min-key-epoch 1
                                                               :keys {1 {:epoch-master-key (crypto/sha256 (fressian/utf8->bytes "secret-mk"))}}}}}
                 :epoch-master-key (crypto/sha256 (fressian/utf8->bytes "secret-mk"))
                 :directory-cache {"alice" {:pubkey "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                            :kem-keys (:kem-keys fresh)
                                            :kem-member-keys (:member-keys fresh)
                                            :mlkem768-dk (get-in fresh [:member-keys :mlkem768-dk])}}
                 :broadcast-inbox [{:subnet-id "bitecho.org/dev"
                                    :seq 1
                                    :text "hello"
                                    :encrypted? true
                                    :key-epoch 2
                                    :suite-id sb/mti-cipher-suite}]}
          clean (browser/sanitize-state-for-persistence dirty)]
      (is (and (true? (browser/allowed-persistence-key? :kem-keys))
               (true? (browser/allowed-persistence-key? :x25519-pub))
               (true? (browser/allowed-persistence-key? :mlkem768-ek))
               (false? (browser/allowed-persistence-key? :kem-member-keys))
               (false? (browser/allowed-persistence-key? :x25519-priv))
               (false? (browser/allowed-persistence-key? :mlkem768-dk))
               (false? (browser/allowed-persistence-key? :x25519-seed-hex))
               (false? (browser/allowed-persistence-key? :mlkem768-seed-hex))
               (false? (browser/allowed-persistence-key? :keybox-keyring))
               (false? (browser/allowed-persistence-key? :epoch-master-key))
               (= (:kem-keys fresh) (get-in clean [:directory-cache "alice" :kem-keys]))
               (nil? (get-in clean [:directory-cache "alice" :kem-member-keys]))
               (nil? (get-in clean [:directory-cache "alice" :mlkem768-dk]))
               (nil? (:kem-member-keys clean))
               (nil? (:x25519-priv clean))
               (nil? (:mlkem768-dk clean))
               (nil? (:x25519-seed-hex clean))
               (nil? (:mlkem768-seed-hex clean))
               (nil? (:keybox-keyring clean))
               (nil? (:epoch-master-key clean))))
      (is (true? (get-in clean [:broadcast-inbox 0 :encrypted?]))))))

(deftest prop-phase1b-directory-pop-and-descriptor-kem-binding-test
  (testing "Generative (Rule 1, 50 trials): Directory PoP/attestation binds :kem-keys, preserves wire_map parity, preserves N+1 without :kem-keys, and fails closed on tamper or invalid :kem-keys"
    (let [agent (env2-h/make-ed-id "dir-kem-agent")
          dir-auth (env2-h/make-ed-id "dir-kem-auth")
          kem-meta (kp/generate-fresh-kem-keys-metadata)
          _ (is (true? (:ok? kem-meta)))
          base-kem (:kem-keys kem-meta)
          ;; Precompute SPKI variant (44B X25519 SPKI + 1206B ML-KEM-768 SPKI) too
          x-spki-hex (str "302a300506032b656e032100" (:x25519-pub base-kem))
          m-spki-hex (str "308204b2300b0609608648016503040402038204a100" (:mlkem768-ek base-kem))
          res (tc/quick-check
               50
               (prop/for-all
                [with-suites? gen/boolean
                 use-spki? gen/boolean
                 kseq (gen/choose 1 20)
                 ep (gen/choose 10 200)]
                (let [kem-in (if use-spki?
                               {:kem/seq kseq :x25519-pub x-spki-hex :mlkem768-ek m-spki-hex :kem/alg sb/hybrid-kem-keys-alg}
                               (assoc base-kem :kem/seq kseq))
                      suites (when with-suites? ["suite-v2-x25519-mlkem768-chacha20poly1305"])
                      pop-with-kem (hub-identity/create-directory-pop
                                    (:privkey-bytes agent)
                                    (cond-> {:domain "bitecho.org"
                                             :nickname "kem-agent"
                                             :pubkey (:pubkey-hex agent)
                                             :home-set ["ns1" "ns2"]
                                             :epoch ep
                                             :kem-keys kem-in}
                                      with-suites? (assoc :crypto-suites suites)))
                      ;; N+1 legacy PoP without :kem-keys must still work
                      pop-no-kem (hub-identity/create-directory-pop
                                  (:privkey-bytes agent)
                                  (cond-> {:domain "bitecho.org"
                                           :nickname "kem-agent"
                                           :pubkey (:pubkey-hex agent)
                                           :home-set ["ns1"]
                                           :epoch ep}
                                    with-suites? (assoc :crypto-suites suites)))
                      pop-ok? (true? (hub-identity/verify-directory-pop pop-with-kem))
                      pop-legacy-ok? (true? (hub-identity/verify-directory-pop pop-no-kem))
                      ;; Tampering :kem/seq or stripping :kem-keys after signing MUST fail PoP
                      tampered-seq-pop (assoc-in pop-with-kem [:kem-keys :kem/seq] (inc kseq))
                      stripped-kem-pop (dissoc pop-with-kem :kem-keys)
                      malformed-kem-pop (assoc pop-with-kem :kem-keys {:kem/seq 0 :kem/alg "rsa"})
                      tampered-pop-rejected? (and (false? (hub-identity/verify-directory-pop tampered-seq-pop))
                                                  (false? (hub-identity/verify-directory-pop stripped-kem-pop))
                                                  (false? (hub-identity/verify-directory-pop malformed-kem-pop)))
                      ;; Validate directory register request fails closed on malformed/tampered :kem-keys
                      bad-reg (hub-identity/validate-directory-register-request
                               {:net-uri "bitecho.org" :dir-path "kem-agent" :pop malformed-kem-pop :current-epoch ep})
                      good-reg (hub-identity/validate-directory-register-request
                                {:net-uri "bitecho.org" :dir-path "kem-agent" :pop pop-with-kem :current-epoch ep})
                      ;; Countersign & wire roundtrip
                      cs (hub-identity/countersign-directory-pop (:privkey-bytes dir-auth) (:pubkey-hex dir-auth) pop-with-kem ep)
                      wmap (:wire-map cs)
                      v-wire (hub-identity/verify-directory-descriptor wmap (:pubkey-hex dir-auth) ep)
                      ;; Tampered wire descriptor :kem-keys (both value flip and malformed shape) MUST fail verification
                      tampered-wire (assoc-in wmap ["kem_keys" "x25519_pub"] "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                      v-tampered-wire (hub-identity/verify-directory-descriptor tampered-wire (:pubkey-hex dir-auth) ep)
                      malformed-wire (assoc wmap "kem_keys" {"kem_seq" 0 "kem_alg" "rsa"})
                      v-malformed-wire (hub-identity/verify-directory-descriptor malformed-wire (:pubkey-hex dir-auth) ep)
                      ;; Verify normalized output fields
                      norm-kem (get-in v-wire [:descriptor :kem-keys])]
                  (and pop-ok?
                       pop-legacy-ok?
                       tampered-pop-rejected?
                       (false? (:ok? bad-reg))
                       (= 400 (:status bad-reg))
                       (true? (:ok? good-reg))
                       (true? (:ok? cs))
                       (true? (:ok? v-wire))
                       (= kseq (:kem/seq norm-kem))
                       (= (:x25519-pub base-kem) (:x25519-pub norm-kem))
                       (= (:mlkem768-ek base-kem) (:mlkem768-ek norm-kem))
                       (= kseq (get-in wmap ["kem_keys" "kem_seq"]))
                       (false? (:ok? v-tampered-wire))
                       (false? (:ok? v-malformed-wire))
                       (= "invalid-kem-keys" (:error v-malformed-wire))))))]
      (is (true? (:pass? res)) (pr-str res)))

    (testing "exec-directory-register embeds state :kem-keys into :http/post-directory pop"
      (let [agent (env2-h/make-ed-id "dir-exec-agent")
            kem-meta (kp/generate-fresh-kem-keys-metadata)
            st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex agent)
                                               :pubkey-hex (:pubkey-hex agent)
                                               :kem-keys (:kem-keys kem-meta)}
                                              {:subnet-id "bitecho.org/dev" :epoch 50})
                   (assoc :kem-keys (:kem-keys kem-meta)))
            reg-res (hub-dispatch/handle-command
                     st
                     {"cmd" "directory-register"
                      "domain" "bitecho.org"
                      "nickname" "kem-agent"
                      "nodes" ["ns1"]}
                     (:privkey-bytes agent))
            dir-fx (first (hub-common/fx-extras reg-res))
            pop-sent (:pop dir-fx)]
        (is (and (= :post-directory (:action dir-fx))
                 (map? (get pop-sent "kem_keys"))
                 (true? (hub-identity/verify-directory-pop pop-sent))))))))

(defspec ^{:doc "Generative (Rule 1, 50 trials): :p2p-encrypted-broadcast decrypts via keyring, enforces T-ENC-2 outer sig first, triggers bounded keybox fetch on miss, and keeps :p2p-broadcast cleartext unflipped"}
  prop-phase1b-encrypted-broadcast-wire-decrypt-and-fetch-guard-test
  50
  (let [sender (env2-h/make-ed-id "bcast-sender")
        recv-ed (env2-h/make-ed-id "bcast-receiver")
        steward (make-mldsa65-id "bcast-steward")
        recv-kem (kp/generate-fresh-kem-keys-metadata)
        _ (is (true? (:ok? recv-kem)))
        member-keys (assoc (:member-keys recv-kem) :member-id (:pubkey-hex recv-ed))]
    (prop/for-all
     [suite (gen/elements [sb/mti-cipher-suite sb/secondary-cipher-suite])
      sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "bitecho.org/dev"])
      key-ep (gen/choose 1 10)
      seq-n (gen/choose 1 500)
      msg-idx (gen/choose 1 9999)]
     (let [txt (str "secret-payload-" msg-idx)
           mk (crypto/sha256 (fressian/utf8->bytes (str "bcast-mk-" sub "-" key-ep)))
           bundle (:bundle (sb/seal-epoch-keybox-bundle
                            {:subnet-id sub
                             :key-epoch key-ep
                             :min-key-epoch key-ep
                             :reason :scheduled
                             :epoch-master-key mk
                             :stewards [steward]
                             :members [(assoc (:kem-keys recv-kem) :member-id (:pubkey-hex recv-ed))]}))
           verify-opts {:subnet-id sub
                        :trusted-stewards [(:principal-id steward)]
                        :threshold 1
                        :require-pqc? true}
           kr0 (sb/init-keybox-keyring-state)
           kr1 (:state (sb/apply-verified-keybox-bundle kr0 bundle member-keys verify-opts))
           sealed-res (sb/seal-subnet-broadcast
                       {:subnet-id sub
                        :key-epoch key-ep
                        :suite-id suite
                        :sender (:pubkey-hex sender)
                        :privkey (:privkey-bytes sender)
                        :seq seq-n
                        :text txt
                        :epoch 200
                        :burn-amount 0
                        :epoch-master-key mk})
           enc-env (:envelope sealed-res)
           wire-enc enc-env
                      ;; State A: Keyring already has epoch master key
           st-with-key (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-ed)}
                                                      {:subnet-id sub :epoch 200})
                           (assoc :subscribed-subnets #{sub}
                                  :keybox-keyring kr1
                                  :kem-member-keys member-keys))
           r-ok (hub-dispatch/handle-wire-payload st-with-key wire-enc (:privkey-bytes recv-ed) {:now-ms 10000})
                      ;; Replay duplicate must drop cleanly without double-delivering
           r-dup (hub-dispatch/handle-wire-payload (:state r-ok) wire-enc (:privkey-bytes recv-ed) {:now-ms 10001})
                      ;; T-ENC-2: Forged outer signature rejects BEFORE keyring/dedup/fetch
           forged-env (assoc enc-env :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
           r-forged (hub-dispatch/handle-wire-payload st-with-key forged-env (:privkey-bytes recv-ed) {:now-ms 10002})
                      ;; State B: Missing epoch key triggers bounded :http/fetch-keybox-bundle & pending decrypt on bundle commit
           st-cold (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-ed)}
                                                  {:subnet-id sub :epoch 200})
                       (assoc :subscribed-subnets #{sub}
                              :keybox-keyring kr0
                              :kem-member-keys member-keys))
           r-miss (hub-dispatch/handle-wire-payload st-cold wire-enc (:privkey-bytes recv-ed) {:now-ms 10000})
           fetch-eff (first (filter #(= :fetch-keybox-bundle (:action %)) (:effects r-miss)))
           r-commit (hub-dispatch/commit-keybox-bundle-fetch-outcome
                     (:state r-miss)
                     fetch-eff
                     {:ok? true :bundle bundle :verify-opts verify-opts})
                      ;; Phase 1b guarantee: cleartext :p2p-broadcast remains accepted on default policy
           clear-prep (env2/fulfill-deferred-value
                       (:privkey-bytes sender)
                       (hub-common/fx-pending
                        (hub-msg/prepare-broadcast
                         (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex sender)}
                                                        {:subnet-id sub :epoch 200 :economy-enabled? false})
                             (assoc :account {:balance 1000 :spendable 1000 :seq 0}))
                         {"subnet_id" sub "text" "cleartext-ok" "burn" 0}
                         :defer-crypto)))
           r-clear (hub-dispatch/handle-wire-payload (:state r-ok) (fressian/encode-canonical (env2-h/upgrade-env (first (hub-common/fx-envelopes clear-prep)) (:privkey-bytes sender))) (:privkey-bytes recv-ed) {:now-ms 10003})]
       (and (true? (hub-common/fx-reply r-ok "ok"))
            (= txt (get-in r-ok [:state :broadcast-inbox 0 :text]))
            (true? (get-in r-ok [:state :broadcast-inbox 0 :encrypted?]))
            (= "broadcast-received" (get (first (hub-common/fx-stdout-events r-ok)) "event"))
            (true? (get (first (hub-common/fx-stdout-events r-ok)) "encrypted"))
            (= txt (get (first (hub-common/fx-stdout-events r-ok)) "text"))
            (empty? (hub-common/fx-stdout-events r-dup))
            (= 1 (count (get-in r-dup [:state :broadcast-inbox])))
            (= 1 (get-in r-dup [:state :diagnostics :broadcast-duplicates-dropped]))
            (false? (hub-common/fx-reply r-forged "ok"))
            (= 0 (count (get-in r-forged [:state :broadcast-inbox])))
            (pos? (get-in r-forged [:state :diagnostics :broadcast-sig-invalid] 0))
            (some? fetch-eff)
            (= (sb/keybox-bundle-path sub key-ep) (:path fetch-eff))
            (pos? (get-in r-miss [:state :diagnostics :encrypted-broadcast-decrypt-failed] 0))
            (true? (:ok? r-commit))
            (= txt (get-in r-commit [:state :broadcast-inbox 0 :text]))
            (= "broadcast-received" (get (first (hub-common/fx-stdout-events r-commit)) "event"))
            (= "cleartext-ok" (get-in r-clear [:state :broadcast-inbox 1 :text])))))))

(deftest test-phase1b-wire-dispatch-init-state-and-default-kdf
  (testing "init-light-state propagates :kem-keys, dispatch-wire-effects! fulfills :http/fetch-keybox-bundle, and default PBKDF2 iterations succeed once"
    (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "d93-default-kdf-seed"))
          ed-kp (crypto/pure-ed25519-keypair ed-seed)
          ed-pub (basalt/bytes->hex (:public ed-kp))
          pass "default-kdf-passphrase!"
          ks0 (kp/seal-keystore-edn {:pubkey ed-pub
                                     :seed-bytes ed-seed
                                     :passphrase pass
                                     :created-ms 2000})
          prov (kp/provision-keystore-kem-keys {:keystore-map ks0 :passphrase pass})
          open1 (kp/open-keystore-edn (:keystore-map prov) pass)
          kem1 (kp/open-keystore-kem-keys open1)
          _ (is (true? (:ok? prov)))
          _ (is (true? (:ok? kem1)))
          st0 (hub-pers/init-light-state {:pubkey ed-pub :kem-keys (:kem-keys kem1)}
                                         {:subnet-id "bitecho.org/dev" :epoch 200})
          _ (is (= (:kem-keys kem1) (:kem-keys st0)))
          st-with-secrets (assoc st0
                                 :kem-member-keys (:member-keys kem1)
                                 :epoch-master-key (crypto/sha256 (fressian/utf8->bytes "dummy-emk")))
          sanitized (first (hub-pers/sanitize-core-state-for-persistence st-with-secrets))
          _ (is (= (:kem-keys kem1) (:kem-keys sanitized)))
          _ (is (nil? (:kem-member-keys sanitized)))
          _ (is (nil? (:epoch-master-key sanitized)))
          ;; End-to-end dispatch-wire-effects! smoke
          sender (env2-h/make-ed-id "dispatch-sender")
          recv-ed (env2-h/make-ed-id "dispatch-receiver")
          steward (make-mldsa65-id "dispatch-steward")
          member-keys (assoc (:member-keys kem1) :member-id (:pubkey-hex recv-ed))
          sub "bitecho.org/dev"
          key-ep 7
          mk (crypto/sha256 (fressian/utf8->bytes "dispatch-mk-7"))
          bundle (:bundle (sb/seal-epoch-keybox-bundle
                           {:subnet-id sub
                            :key-epoch key-ep
                            :min-key-epoch key-ep
                            :reason :scheduled
                            :epoch-master-key mk
                            :stewards [steward]
                            :members [(assoc (:kem-keys kem1) :member-id (:pubkey-hex recv-ed))]}))
          verify-opts {:subnet-id sub
                       :trusted-stewards [(:principal-id steward)]
                       :threshold 1
                       :require-pqc? true}
          sealed-res (sb/seal-subnet-broadcast
                      {:subnet-id sub
                       :key-epoch key-ep
                       :suite-id sb/mti-cipher-suite
                       :sender (:pubkey-hex sender)
                       :privkey (:privkey-bytes sender)
                       :seq 11
                       :text "dispatch-ok"
                       :epoch 200
                       :burn-amount 0
                       :epoch-master-key mk})
          wire-enc (:envelope sealed-res)
          cold-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-ed)}
                                                 {:subnet-id sub :epoch 200})
                      (assoc :subscribed-subnets #{sub}
                             :keybox-keyring (sb/init-keybox-keyring-state)
                             :kem-member-keys member-keys))
          r-miss (hub-dispatch/handle-wire-payload cold-st wire-enc (:privkey-bytes recv-ed) {:now-ms 30000})
          st-atom (atom (:state r-miss))
          ev-atom (atom [])
          dispatched-atom (atom [])]
      (kernel-exec/step-and-exec!
       st-atom
       (fn [s _] [s (:effects r-miss)])
       :wire/effects
       (ln-shared/wire-effect-handlers
        {:fetch-keybox-bundle!
         (fn [eff id sa _sf eo rurl]
           (swap! dispatched-atom conj [eff id rurl])
           (let [res (atom nil)]
             (swap! sa (fn [s]
                         (let [c (hub-dispatch/commit-keybox-bundle-fetch-outcome
                                  s eff {:ok? true :bundle bundle :verify-opts verify-opts})]
                           (reset! res c)
                           (:state c))))
             (doseq [ev (hub-common/fx-stdout-events @res)]
               (eo ev))))}
        {:pubkey-hex (:pubkey-hex recv-ed) :kem-member-keys member-keys}
        st-atom nil #(swap! ev-atom conj %) "https://devnet.bitecho.org")
       (ln-shared/wire-effect-exec-opts st-atom))
      (is (and (= 1 (count @dispatched-atom))
               (= "dispatch-ok" (get-in @st-atom [:broadcast-inbox 0 :text]))
               (= "broadcast-received" (get-in @ev-atom [0 "event"])))))))

(deftest test-followup-kem-status-and-cli-desugar
  (testing "status.kem_keys renders null when absent and canonical snake_case wire map when present without leaking secret keys"
    (let [ed (env2-h/make-ed-id "kem-status-ed")
          st-empty (hub-pers/init-light-state {:pubkey (:pubkey-hex ed)} {:subnet-id "devnet.bitecho.org"})
          r-empty (status-core/render-status st-empty {:runtime :nodejs})
          e-empty (:payload (first (second (hub-ops/exec-status st-empty 1000))))
          fresh (kp/generate-fresh-kem-keys-metadata)
          _ (is (true? (:ok? fresh)))
          st-with-kem (assoc st-empty
                             :kem-keys (:kem-keys fresh)
                             :kem-member-keys (:member-keys fresh))
          r-with-kem (status-core/render-status st-with-kem {:runtime :nodejs})
          e-with-kem (:payload (first (second (hub-ops/exec-status st-with-kem 1000))))
          b-with-kem (status-core/project-browser-status r-with-kem {})
          wire-kem (sb/kem-keys->wire-map (:kem-keys fresh))]
      (is (and (contains? r-empty "kem_keys")
               (nil? (get r-empty "kem_keys"))
               (contains? e-empty "kem_keys")
               (nil? (get e-empty "kem_keys"))
               (= wire-kem (get r-with-kem "kem_keys"))
               (= wire-kem (get e-with-kem "kem_keys"))
               (= wire-kem (get b-with-kem "kem_keys"))
               (= wire-kem (get b-with-kem "kemKeys"))
               (not (contains? (set (keys (get r-with-kem "kem_keys"))) "x25519_priv"))))
      (is (not (contains? (set (keys (get r-with-kem "kem_keys"))) "mlkem768_dk")))))

  (testing "provision-kem-keys and rotate-kem-keys register in CLI/runtime/browser-cli and parse Stage C flags"
    (doseq [v ["provision-kem-keys" "rotate-kem-keys"]]
      (is (contains? cli/all-recognized-cli-verbs-set v))
      (is (contains? light-rt/stage-c-verbs v))
      (let [desugared (cli/desugar-cli-cmd-map {"cmd" v})]
        (is (= "ctl" (get desugared "canonical_cmd")))
        (is (= v (get desugared "cmd"))))
      (is (contains? browser-cli/browser-cli-verb-inventory v))
      (is (= "ctl" (get-in browser-cli/browser-cli-verb-inventory [v :canonical]))))
    (let [m-prov (cli/build-cmd-map "provision-kem-keys" ["--keystore-passphrase-file" "/tmp/pass" "--rotate" "--kem-seq" "3" "--subnet-id" "bitecho.org/dev"])
          m-rot (cli/build-cmd-map "rotate-kem-keys" ["--passphrase-file" "/tmp/pass2" "--seq" "4"])]
      (is (and (= "provision-kem-keys" (get m-prov "cmd"))
               (= "/tmp/pass" (get m-prov "keystore_passphrase_file"))
               (true? (get m-prov "rotate"))
               (= 3 (get m-prov "kem_seq"))
               (= "bitecho.org/dev" (get m-prov "subnet_id"))
               (= "rotate-kem-keys" (get m-rot "cmd"))
               (= "/tmp/pass2" (get m-rot "passphrase_file"))))
      (is (= 4 (get m-rot "kem_seq"))))))

(deftest normalize-kem-keys-snake-case-keyword-and-directory-lookup-test
  (testing "FIX-KEM-KEYS-SNAKE-CASE-KEYWORD-NORMALIZE: normalize-kem-keys-input accepts JSON-keywordized underscore keys (:kem_seq, :kem_alg, :x25519_pub, :mlkem768_ek) and namespaced keys, unblocking verify-directory-descriptor / directory-lookup"
    (let [owner (env2-h/make-ed-id "prism-dir-owner")
          steward (env2-h/make-ed-id "prism-dir-steward")
          kem-res (kp/generate-fresh-kem-keys-metadata {:kem-seq 1})
          _ (is (true? (:ok? kem-res)))
          canon-kem (:kem-keys kem-res)
          snake-kw-kem {:kem_seq (:kem/seq canon-kem)
                        :kem_alg (:kem/alg canon-kem)
                        :x25519_pub (:x25519-pub canon-kem)
                        :mlkem768_ek (:mlkem768-ek canon-kem)}
          ns-kw-kem {:kem/seq (:kem/seq canon-kem)
                     :kem/alg (:kem/alg canon-kem)
                     :kem/x25519-pub (:x25519-pub canon-kem)
                     :kem/mlkem768-ek (:mlkem768-ek canon-kem)}
          n1 (sb/normalize-kem-keys-input snake-kw-kem)
          n2 (sb/normalize-kem-keys-input ns-kw-kem)]
      (is (and (true? (:ok? n1)) (pr-str n1)
               (= canon-kem (:kem-keys n1))
               (true? (:ok? n2)) (pr-str n2)
               (= canon-kem (:kem-keys n2))))
      ;; Full end-to-end verify-directory-descriptor with JSON-keywordized {:kem_keys {:kem_seq ...}}
      (let [pop (hub-identity/create-directory-pop
                 (:privkey-bytes owner)
                 {:domain "bitecho.org"
                  :nickname "prism"
                  :pubkey (:pubkey-hex owner)
                  :home-set ["ns1" "ns2"]
                  :epoch 296937
                  :kem-keys canon-kem})
            cs (hub-identity/countersign-directory-pop
                (:privkey-bytes steward)
                (:pubkey-hex steward)
                pop
                296937)
            wmap (:wire-map cs)
            ;; Simulate HTTP JSON parse with :keywordize-keys true -> nested :kem_keys {:kem_seq ...}
            json-keywordized (into {}
                                   (map (fn [[k v]]
                                          [(keyword k)
                                           (if (map? v)
                                             (into {} (map (fn [[k2 v2]] [(keyword k2) v2]) v))
                                             v)]))
                                   wmap)
            vres (hub-identity/verify-directory-descriptor
                  json-keywordized
                  (:pubkey-hex steward)
                  296940)]
        (is (true? (:ok? vres)) (pr-str vres))
        (is (= canon-kem (get-in vres [:descriptor :kem-keys]))))))
  (testing "Generative property: all key-style representations (canonical, hyphenated, snake_case keywords, snake_case strings, namespaced) normalize identically"
    (let [kem-base (:kem-keys (kp/generate-fresh-kem-keys-metadata {:kem-seq 1}))
          res (tc/quick-check
               40
               (prop/for-all [kseq (gen/choose 1 1000)
                              style (gen/elements [:canonical :hyphen :snake-kw :snake-str :namespaced])]
                             (let [expected (assoc kem-base :kem/seq kseq)
                                   raw (case style
                                         :canonical expected
                                         :hyphen {:kem-seq kseq
                                                  :kem-alg (:kem/alg kem-base)
                                                  :x25519-pub (:x25519-pub kem-base)
                                                  :mlkem768-ek (:mlkem768-ek kem-base)}
                                         :snake-kw {:kem_seq kseq
                                                    :kem_alg (:kem/alg kem-base)
                                                    :x25519_pub (:x25519-pub kem-base)
                                                    :mlkem768_ek (:mlkem768-ek kem-base)}
                                         :snake-str {"kem_seq" kseq
                                                     "kem_alg" (:kem/alg kem-base)
                                                     "x25519_pub" (:x25519-pub kem-base)
                                                     "mlkem768_ek" (:mlkem768-ek kem-base)}
                                         :namespaced {:kem/seq kseq
                                                      :kem/alg (:kem/alg kem-base)
                                                      :kem/x25519-pub (:x25519-pub kem-base)
                                                      :kem/mlkem768-ek (:mlkem768-ek kem-base)})
                                   out (sb/normalize-kem-keys-input raw)]
                               (and (true? (:ok? out))
                                    (= expected (:kem-keys out))))))]
      (is (:pass? res) (pr-str res)))))

(deftest select-effective-browser-transport-prop-test
  (testing "select-effective-browser-transport switches back from http-relay to webrtc whenever open-peer-count > 0 even when relay-url is set"
    (let [prop (prop/for-all [open-n (gen/choose 0 8)
                              relay-fb? gen/boolean
                              has-relay-url? gen/boolean
                              conn-tr (gen/elements [nil :webrtc "webrtc" :http-relay "http-relay" :datachannel])]
                             (let [out (browser/select-effective-browser-transport
                                        {:open-peer-count open-n
                                         :relay-fallback-active? relay-fb?
                                         :conn-transport conn-tr
                                         :relay-url (when has-relay-url? "https://bitecho.org/relay/v1")})]
                               (cond
                                 (pos? open-n)
                                 (and (not= "http-relay" out)
                                      (or (= out "webrtc") (= out "datachannel")))

                                 relay-fb?
                                 (= "http-relay" out)

                                 :else
                                 (string? out))))]
      (is (:pass? (tc/quick-check 50 prop))))))

#?(:cljs
   (deftest browser-kem-keys-mismatch-self-heal-test
     (testing "hydrate-browser-kem-member-keys! counts :kem-keys-mismatch and self-heals stale ephemeral [:light-state :kem-keys] on an unlocked provider"
       (let [eph-seed (crypto/sha256 (fressian/utf8->bytes "eph-boot-seed-kem-mismatch"))
             yk-seed (crypto/sha256 (fressian/utf8->bytes "yk-prf-seed-kem-mismatch"))
             eph-prov (kp/make-memory-key-provider eph-seed :ephemeral-memory)
             yk-prov (kp/make-memory-key-provider yk-seed :webauthn-prf-non-extractable)
             yk-pk (kp/pubkey-hex->spki-hex (kp/public-key yk-prov))
             eph-kem (:kem-keys (kp/derive-deterministic-kem-keys-from-provider {:key-provider eph-prov}))
             yk-expected (:kem-keys (kp/derive-deterministic-kem-keys-from-provider {:key-provider yk-prov :member-id yk-pk}))
             na (atom {:keypair {:public-key (basalt/hex->bytes yk-pk) :private-key nil}
                       :key-provider yk-prov
                       :webauthn {:hardware-unlocked? true :prf-active? true}
                       :light-state {:pubkey yk-pk
                                     :kem-keys eph-kem
                                     :diagnostics {}}})]
         (let [res (browser-main/hydrate-browser-kem-member-keys! na)]
           (is (true? (:ok? res)) (pr-str res))
           (is (and (= 1 (get-in @na [:light-state :diagnostics :kem-keys-mismatch]))
                    (= yk-expected (get-in @na [:light-state :kem-keys]))
                    (map? (:kem-member-keys @na))))
           (is (= yk-pk (get-in @na [:kem-member-keys :member-id]))))))

     (testing "deferConnect skips relay-poll-timer on init-node; getStatus reports relayFallbackActive/degraded accurately across deferred boot -> connect-mesh (0/6 WebRTC closed) -> disconnect-mesh -> reconnect"
       (let [auth-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "d93-defer-boot-auth")))
             auth-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key auth-kp)))
             signed-boot (boot-codec/sign-bootstrap-descriptor
                          {:signer-alg :mldsa65
                           :signer-pk (:public-key auth-kp)
                           :signer-sk (:private-key auth-kp)}
                          (assoc browser-main/default-bootstrap-descriptor
                                 :authority-pubkey auth-pid
                                 :directory-pubkey auth-pid))
             na (browser-main/init-node #js {:deferConnect true
                                             :restorePersisted false
                                             :relayUrl "https://bitecho.org/relay/v1"
                                             :bootstrap signed-boot})
             _ (swap! na assoc :trusted-authority-pubkeys #{auth-pid})]
         (try
           (is (nil? (:relay-poll-timer @na)))
           (let [st-boot (js->clj (browser-main/get-status na))]
             (is (and (false? (get st-boot "relayFallbackActive"))
                      (false? (get st-boot "degraded"))
                      (not= "open" (get st-boot "phase")))))
           ;; Real connect-mesh (0/6 WebRTC peers fail/closed in Node without RTCPeerConnection)
           (browser-main/connect-mesh #js {:trustedAuthorityPubkeys #js [auth-pid]})
           (is (some? (:relay-poll-timer @na)))
           (let [st-conn (js->clj (browser-main/get-status na))]
             (is (true? (get st-conn "relayFallbackActive")))
             (is (= "http-relay" (get st-conn "transport"))))
           ;; Simulate WebRTC dial failure setting [:conn :phase] :closed while relay poll is active
           (swap! na assoc
                  :redial-state {:peers {"node1" {:attempts 1}}}
                  :mesh-conns {:peers {"node1" {:phase :closed :generation 2 :diagnostics {:ignored-stale 0}}}}
                  :conn {:phase :closed :generation 2 :diagnostics {:phase :closed}})
           (let [st-fb-closed (js->clj (browser-main/get-status na))]
             (is (true? (get st-fb-closed "relayFallbackActive")))
             (is (= "http-relay" (get st-fb-closed "transport"))))
           ;; Disconnect clears timer, marks redial-state disconnected + bumps generation (2 -> 3), clears degraded & relayFallbackActive
           (browser-main/disconnect-mesh na)
           (is (and (nil? (:relay-poll-timer @na))
                    (true? (get-in @na [:redial-state :disconnected?]))
                    (= 2 (get-in @na [:redial-state :timer-generation]))
                    (= :closed (get-in @na [:mesh-conns :peers "node1" :phase]))
                    (= 3 (get-in @na [:mesh-conns :peers "node1" :generation]))))
           (let [st-disc (js->clj (browser-main/get-status na))]
             (is (and (false? (get st-disc "relayFallbackActive"))
                      (false? (get st-disc "degraded"))
                      (= "closed" (get st-disc "phase")))))
           ;; Re-connecting after disconnect re-arms timer and restores relayFallbackActive cleanly
           (browser-main/connect-mesh #js {:trustedAuthorityPubkeys #js [auth-pid]})
           (is (some? (:relay-poll-timer @na)))
           (let [st-reconn (js->clj (browser-main/get-status na))]
             (is (true? (get st-reconn "relayFallbackActive"))))
           (finally
             (browser-main/stop-node na)))))))

(deftest summarize-mesh-diagnostics-recovers-when-all-peers-open-prop-test
  (testing "summarize-mesh-diagnostics clears :degraded? and :last-error once all peers recover to :open (preserving historical counters per Rule 5), and stays :degraded? true while any peer is closed"
    (let [prop (prop/for-all [dial-fails (gen/choose 1 10)
                              ice-disc (gen/choose 1 10)
                              n-peers (gen/choose 1 6)]
                             (let [pids (mapv #(str "node" (inc %)) (range n-peers))
                                   open-peers-map (into {}
                                                        (map (fn [pid]
                                                               [pid {:phase :open
                                                                     :generation 3
                                                                     :diagnostics {:phase :open
                                                                                   :generation 3
                                                                                   :last-error nil
                                                                                   :dial-failures dial-fails
                                                                                   :ice-disconnects ice-disc
                                                                                   :ice-reconnects 0}}]))
                                                        pids)
                                   recovered-mesh {:peers open-peers-map
                                                   :recent-events [{:kind :dial-failed :peer-id "node1" :reason "ice-timeout"}
                                                                   {:kind :ice-disconnected :peer-id "node1" :reason "ice-disconnected"}]}
                                   s-rec (browser/summarize-mesh-diagnostics recovered-mesh)
                                   partial-mesh (assoc-in recovered-mesh [:peers "node1" :phase] :closed)
                                   s-part (browser/summarize-mesh-diagnostics partial-mesh)
                                   idle-mesh (assoc-in recovered-mesh [:peers "node1" :phase] :idle)
                                   s-idle (browser/summarize-mesh-diagnostics idle-mesh)
                                   dial-mesh (assoc-in recovered-mesh [:peers "node1" :phase] :dialing)
                                   s-dial (browser/summarize-mesh-diagnostics dial-mesh)
                                   err-mesh (assoc-in recovered-mesh [:peers "node1" :diagnostics :last-error] "dc-reset")
                                   s-err (browser/summarize-mesh-diagnostics err-mesh)]
                               (and (false? (:degraded? s-rec))
                                    (nil? (:last-error s-rec))
                                    (= (* n-peers dial-fails) (:dial-failures s-rec))
                                    (= (* n-peers ice-disc) (:ice-disconnects s-rec))
                                    (= n-peers (count (:open-peers s-rec)))
                                    (true? (:degraded? s-part))
                                    (true? (:degraded? s-idle))
                                    (true? (:degraded? s-dial))
                                    (true? (:degraded? s-err))
                                    (= "dc-reset" (:last-error s-err)))))]
      (is (:pass? (tc/quick-check 40 prop))))))

(deftest transition-conn-stale-open-and-connection-reconnected-prop-test
  (testing "Lumen M1+M2: stale-generation callback on :open peer never taints :last-error or flips mesh :degraded?, and :connection-state-change \"connected\" recovers :degraded peer to :open"
    (let [prop (prop/for-all [stale-n (gen/choose 1 5)
                              curr-gen (gen/choose 2 10)]
                             (let [c0 {:phase :open
                                       :generation curr-gen
                                       :peer-id "node1"
                                       :channel :mock-dc
                                       :diagnostics {:phase :open
                                                     :generation curr-gen
                                                     :last-error nil
                                                     :ignored-stale 0
                                                     :dial-failures 0
                                                     :ice-disconnects 0
                                                     :ice-reconnects 0}}
                                   ;; M1: N stale-generation callbacks arrive while peer is :open
                                   [c-after-stale stale-effs]
                                   (reduce (fn [[c effs] _]
                                             (let [[nc e] (browser/transition-conn
                                                           c
                                                           {:type :on-close
                                                            :generation (dec curr-gen)
                                                            :peer-id "node1"
                                                            :reason "old-gen-close"})]
                                               [nc (into effs e)]))
                                           [c0 []]
                                           (range stale-n))
                                   s-stale (browser/summarize-mesh-diagnostics {:peers {"node1" c-after-stale}})
                                   ;; M2: peer drops via :connection-state-change "disconnected", then recovers via "connected"
                                   [c-disc _] (browser/transition-conn
                                               c-after-stale
                                               {:type :connection-state-change
                                                :generation curr-gen
                                                :peer-id "node1"
                                                :connection-state "disconnected"})
                                   [c-rec rec-effs] (browser/transition-conn
                                                     c-disc
                                                     {:type :connection-state-change
                                                      :generation curr-gen
                                                      :peer-id "node1"
                                                      :connection-state "connected"})
                                   s-rec (browser/summarize-mesh-diagnostics {:peers {"node1" c-rec}})]
                               (and (= :open (:phase c-after-stale))
                                    (nil? (get-in c-after-stale [:diagnostics :last-error]))
                                    (= stale-n (get-in c-after-stale [:diagnostics :ignored-stale]))
                                    (= stale-n (count stale-effs))
                                    (false? (:degraded? s-stale))
                                    (nil? (:last-error s-stale))
                                    (= :degraded (:phase c-disc))
                                    (= "connection-disconnected" (get-in c-disc [:diagnostics :last-error]))
                                    (= :open (:phase c-rec))
                                    (nil? (get-in c-rec [:diagnostics :last-error]))
                                    (= :connection-reconnected (:kind (first rec-effs)))
                                    (false? (:degraded? s-rec))
                                    (nil? (:last-error s-rec)))))]
      (is (:pass? (tc/quick-check 40 prop))))))

;; Graduated from node18_webcrypto_and_daemon_execargv_test.cljc (Wave 9B)
(defspec ^{:doc "Pure select-webcrypto-subtle respects precedence (global > globalThis > node:crypto.webcrypto) and never throws on nil."}
  prop-select-webcrypto-subtle-precedence 60
  (prop/for-all
   [has-global? gen/boolean
    has-global-this? gen/boolean
    has-node-wc? gen/boolean]
   (let [g-sub (when has-global? :global-subtle)
         gt-sub (when has-global-this? :global-this-subtle)
         nw-sub (when has-node-wc? :node-webcrypto-subtle)
         res (crypto/select-webcrypto-subtle
              (when has-global? {:subtle g-sub})
              (when has-global-this? {:subtle gt-sub})
              (when has-node-wc? {:subtle nw-sub}))
         expected (or g-sub gt-sub nw-sub)]
     (= expected res))))

(defspec ^{:doc "Pure build-node-spawn-args prepends non-blank execArgv flags before script and preserves subcommand args."}
  prop-build-node-spawn-args-invariants 60
  (prop/for-all
   [exec-argv (gen/vector (gen/one-of [(gen/elements ["--experimental-global-webcrypto"
                                                      "--expose-gc"
                                                      "--max-old-space-size=512"])
                                       (gen/return nil)
                                       (gen/return "")
                                       (gen/return "   ")])
                          0 5)
    script (gen/elements ["dist/bitecho-light-node.cjs" "/tmp/bitecho-light-node.cjs"])
    sub-args (gen/vector (gen/elements ["light-node" "serve" "--state-dir" "/tmp/s" "--help" "--self-test"]) 0 6)]
   (let [res (kernel-exec/build-node-spawn-args exec-argv script sub-args)
         expected-exec (vec (remove #(or (nil? %) (str/blank? (str %))) exec-argv))
         expected (into (conj expected-exec script) sub-args)]
     (and (vector? res)
          (= expected res)
          (= script (nth res (count expected-exec)))))))

(deftest node18-missing-globalthis-crypto-never-throws-test
  (testing "select-webcrypto-subtle handles Node 18.20.4 shape (global=nil, globalThis.crypto=nil, node:crypto.webcrypto present)"
    (is (and (= :node-wc-subtle
                (crypto/select-webcrypto-subtle nil nil {:subtle :node-wc-subtle}))
             (nil? (crypto/select-webcrypto-subtle nil nil nil))
             (nil? (crypto/select-webcrypto-subtle {} {} {}))))))

#?(:cljs
   (deftest cljs-make-crypto-boundary-node-webcrypto-fallback-test
     (testing "make-crypto-boundary resolves subtle on Node even when globalThis.crypto is absent"
       (let [cb (crypto/make-crypto-boundary)]
         (is (some? cb))
         (is (some? (.subtle-digest-sha256 cb (js/Uint8Array. #js [1 2 3]))))))))

;; Graduated from p1_2a_single_authority_conn_lifecycle_test.cljc (Wave 9B)
(def ^:private gen-opt-gen
  (gen/one-of [(gen/return ::omit)
               (gen/choose 0 8)]))

(def ^:private gen-event
  (gen/let [ev-type (gen/elements [:dial-started :dial-ok :dial-failed :on-close
                                   :shutdown :send-failed :encode-failed
                                   :persist-failed :disco/floor-loaded :unknown-ev])
            g gen-opt-gen
            node-id (gen/elements [nil :n1 :n2 :n3])
            err (gen/elements ["timeout" "reset" "broken-pipe"])
            fail-close? gen/boolean
            fail-handler? gen/boolean]
    (let [base (cond-> {:type ev-type}
                 (not= g ::omit) (assoc :generation g)
                 (= ev-type :dial-ok) (assoc :node node-id :validator-id :v1)
                 (contains? #{:dial-failed :on-close :send-failed :encode-failed :persist-failed} ev-type)
                 (assoc :error err)
                 (= ev-type :disco/floor-loaded) (assoc :cold? true))]
      {:event base
       :fail-close? fail-close?
       :fail-handler? fail-handler?})))

(defspec ^{:doc "P1-2A: Single :generation authority, single atomic swap-transition!, and zero silent diagnostic drops across arbitrary command sequences with stale callbacks and failure injection."}
  prop-p1-2a-single-authority-conn-lifecycle-model 50
  (prop/for-all [cmds (gen/vector gen-event 1 25)]
                (let [conn-atom (atom (ln-shared/init-conn-state :p1-2a-peer))
                      swap-count (volatile! 0)
                      _ (add-watch conn-atom ::swap-counter (fn [_ _ _ _] (vswap! swap-count inc)))]
                  (loop [remaining cmds
                         prev-gen 0]
                    (if (empty? remaining)
                      true
                      (let [{:keys [event fail-close? fail-handler?]} (first remaining)
                            diags (volatile! [])
                            swaps-before @swap-count
                            close-fn (fn [_node]
                                       (when fail-close?
                                         (throw (ex-info "injected-close-failure" {}))))
                            handlers (when fail-handler?
                                       {:stream (fn [_ _] (throw (ex-info "injected-stream-failure" {})))})
                ;; Capture pure expectation from the single-authority reducer when available
                            c-before @conn-atom
                            next-c (ln-shared/apply-conn-event!
                                    :p1-2a-peer
                                    close-fn
                                    conn-atom
                                    event
                                    {:on-diagnose! #(vswap! diags conj %)
                                     :handlers handlers})
                            swaps-delta (- @swap-count swaps-before)
                            top-gen (:generation next-c)
                            lc-gen (get-in next-c [:shell-lifecycle :generation])
                ;; Expected diagnostic-producing conditions:
                ;; - stale generation (< ev-gen cur-gen)
                ;; - diagnostic-emitting conn-core events
                ;; - omitted or mismatched generation on generation-checked lifecycle events
                            cur-gen (long (:generation c-before 0))
                            ev-gen (:generation event)
                            has-gen? (contains? event :generation)
                            stale? (and has-gen? (some? ev-gen) (< ev-gen cur-gen))
                            diag-event? (contains? #{:dial-failed :on-close :send-failed :encode-failed :persist-failed}
                                                   (:type event))
                            gen-checked-lc? (contains? #{:dial-ok :dial-failed :on-close :shutdown} (:type event))
                            missing-lc-gen? (and gen-checked-lc? (not has-gen?))
                            expect-diag? (or stale? diag-event? missing-lc-gen?)]
                        (if (and (= top-gen lc-gen)
                                 (>= top-gen prev-gen)
                                 (= 1 swaps-delta)
                                 (or (not expect-diag?) (pos? (count @diags))))
                          (recur (rest remaining) top-gen)
                          false)))))))

;; =============================================================================
;; 2. Non-Silent Default Fallback When opts Is nil (Rule 5)
;; =============================================================================

(deftest default-non-silent-diagnose-fallback-test
  (testing "apply-conn-event! with nil opts performs ONE swap and records all diagnostics non-silently"
    (let [conn-atom (atom (ln-shared/init-conn-state :fallback-peer))
          swaps (volatile! 0)]
      (add-watch conn-atom ::cnt (fn [_ _ _ _] (vswap! swaps inc)))
      ;; 1) :dial-started with explicit :generation 3 (1 swap-transition! + 1 non-silent :unknown-effect-type diagnose when :stream handler omitted)
      (let [c1 (ln-shared/apply-conn-event! :fallback-peer (fn [_] nil) conn-atom {:type :dial-started :generation 3})]
        (is (= 2 @swaps) "1 atomic swap-transition! + 1 non-silent :unknown-effect-type diagnose for unhandled :fx/stream")
        (is (and (some #(= :unknown-effect-type (:code %)) (:diagnostics c1))
                 (= 3 (:generation c1))
                 (= 3 (get-in c1 [:shell-lifecycle :generation])))))
      ;; 2) :dial-ok with omitted :generation -> emits :fx/diagnose (:missing-or-stale-generation), recorded in :diagnostics
      (let [c2 (ln-shared/apply-conn-event! :fallback-peer (fn [_] nil) conn-atom {:type :dial-ok})]
        (is (= 3 @swaps) "still ONE atomic swap even when default fallback handles diagnostics")
        (is (= 3 (:generation c2)))
        (is (= 3 (get-in c2 [:shell-lifecycle :generation])))
        (is (some #(= :missing-or-stale-generation (:code %)) (:diagnostics c2))
            "missing-generation :fx/diagnose MUST be recorded in conn :diagnostics even when opts is nil"))
      ;; 3) Stale :dial-started with :generation 1 -> rejected, generation stays 3 on both, diagnostic recorded
      (let [c3 (ln-shared/apply-conn-event! :fallback-peer (fn [_] nil) conn-atom {:type :dial-started :generation 1})]
        (is (and (= 4 @swaps)
                 (= 3 (:generation c3))
                 (= 3 (get-in c3 [:shell-lifecycle :generation]))))
        (is (some #(= :ignore-stale (:code %)) (:diagnostics c3))))))

  (testing "apply-conn-event! with nil opts records :fx/diagnose instead of dropping silently"
    (let [conn-atom (atom {:generation 0 :phase :idle
                           :shell-lifecycle (kernel-exec/init-shell-lifecycle {:peer-id :direct-peer})})]
      (ln-shared/apply-conn-event! :direct-peer (fn [_] nil) conn-atom {:type :dial-started})
      (let [lc (:shell-lifecycle (ln-shared/apply-conn-event! :direct-peer (fn [_] nil) conn-atom {:type :dial-ok}))]
        (is (and (= :dialing (:phase lc))
                 (= 1 (:ignored-stale lc))
                 (= 1 (:dropped lc))))
        (is (some #(= :missing-or-stale-generation (:code %)) (:diagnostics @conn-atom))
            "apply-conn-event! with nil opts MUST record :fx/diagnose non-silently")))))

(defspec ^{:doc "BIP-067 Wave 1 (Vector 2356) Strict TDD: Light-node apply-conn-event! executes transition-conn + transition-shell-lifecycle effects across boot/dial/open/reconnect/close/persist sequences with 0 :unknown-effect-type diagnostics and 0 spurious :dropped increments."}
  prop-light-node-apply-conn-event-zero-unknown-effect-type 40
  (prop/for-all [peer-id (gen/elements [:node-light-node :jvm-light-node])
                 ops (gen/vector
                      (gen/elements [:dial-started :dial-ok :reconnect :on-close :shutdown
                                     :persist-start :persist-ack :dial-failed])
                      1 12)]
                (let [conn-atom (atom (ln-shared/init-conn-state peer-id))
                      closed (atom [])
                      diags (atom [])
                      dials (atom [])
                      emits (atom [])
                      persists (atom [])
                      apply-ev! (ln-shared/make-light-node-apply-conn-event! peer-id #(swap! closed conj %))
                      opts {:on-diagnose! #(swap! diags conj %)
                            :on-dial! #(swap! dials conj %)
                            :on-lifecycle-emit! #(swap! emits conj %)
                            :on-persist! #(swap! persists conj %)}]
                  (loop [rem ops
                         pending-req nil
                         step 0]
                    (if (empty? rem)
                      (let [final-c @conn-atom
                            unknown-diags (filter #(= :unknown-effect-type (:code %)) @diags)
                            unknown-in-conn (filter #(= :unknown-effect-type (:code %)) (:diagnostics final-c))]
                        (and (empty? unknown-diags)
                             (empty? unknown-in-conn)
                             (= (:generation final-c)
                                (get-in final-c [:shell-lifecycle :generation]))))
                      (let [op (first rem)
                            cur-gen (long (:generation @conn-atom 0))
                            req-id (str "req-" step)
                            ev (case op
                                 :dial-started {:type :dial-started :node {:id step}}
                                 :dial-ok {:type :dial-ok :generation cur-gen :validator-id :node1}
                                 :reconnect {:type :reconnect}
                                 :on-close {:type :on-close :generation cur-gen :reason :eof}
                                 :shutdown {:type :shutdown :generation cur-gen}
                                 :persist-start {:type :persist-start :req-id req-id}
                                 :persist-ack {:type :persist-ack :generation cur-gen :req-id (or pending-req req-id)}
                                 :dial-failed {:type :dial-failed :generation cur-gen :error "timeout"})
                            _ (apply-ev! conn-atom ev opts)
                            next-pending (case op
                                           :persist-start req-id
                                           :persist-ack nil
                                           pending-req)]
                        (recur (rest rem) next-pending (inc step))))))))

;; =============================================================================
;; 3. JVM shell/infra.clj Non-Silent apply-shell-event! & Static Invariants
;; =============================================================================

#?(:clj
   (deftest infra-apply-shell-event-non-silent-diagnose-test
     (testing "shell/infra/apply-shell-event! forwards :diagnose effects to default non-silent sink and custom on-diagnose-fn"
       (let [sa (atom (core-infra/init-shell-state))
             captured (volatile! [])]
         ;; Trigger a :diagnose effect via :drop event with custom 4-arity sink
         (shell-infra/apply-shell-event! sa {:type :drop :reason :test-drop} nil #(vswap! captured conj %))
         (is (some #(= :fx/diagnose (:fx/type %)) @captured)
             "4-arity apply-shell-event! must forward :diagnose effects to on-diagnose-fn")
         ;; Trigger with 2-arity default -> must emit non-silently to *err*
         (let [err-buf (java.io.StringWriter.)]
           (binding [*err* err-buf]
             (shell-infra/apply-shell-event! sa {:type :drop :reason :default-sink-check}))
           (is (not (str/blank? (str err-buf)))
               "2-arity apply-shell-event! must use a non-silent default on-diagnose-fn"))))))

;; Graduated from bip059_phase_a_hygiene_test.cljc (Wave 9B)
;; =============================================================================
;; 1. T0-4: `ctl get` / `artifact-get` 60s default timeout ceiling
;; =============================================================================

(defspec ^{:doc "T0-4: get/artifact-get get >= 60000ms default timeout ceiling matching put/artifact-put."}
  prop-ctl-get-timeout-ceiling-test 50
  (prop/for-all
   [verb (gen/elements ["get" "artifact-get" "put" "artifact-put"])
    explicit (gen/one-of [(gen/return nil) (gen/choose 0 120000)])]
   (let [cmd (cond-> {"cmd" verb}
               (some? explicit) (assoc "timeout_ms" explicit))
         got (light-rt/compute-ctl-timeout-ms verb cmd)]
     (if (some? explicit)
       (= got (max 60000 (+ 1000 explicit)))
       (= got 60000)))))

;; =============================================================================
;; 2. T0-2: `status-core/render-status` `binary_sha256` & `build_commit`
;; =============================================================================

(defspec ^{:doc "T0-2 (Prism 145): valid 64-hex :binary-sha256 normalizes to lowercase; invalid values are omitted fail-closed."}
  prop-status-binary-sha256-and-commit-test 50
  (prop/for-all
   [sha gen-hex-64
    bad (gen/elements [nil "" "   " "not-hex" "1234" "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"])]
   (let [st {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
             :connected? true
             :phase :open}
         ok-out (status-core/render-status st {:runtime :nodejs
                                               :binary-sha256 sha
                                               :build-commit "924152e"})
         bad-out (status-core/render-status st {:runtime :nodejs
                                                :binary-sha256 bad
                                                :build-commit "   "})]
     (and (= (str/lower-case sha) (get ok-out "binary_sha256"))
          (= "924152e" (get ok-out "build_commit"))
          (not (contains? bad-out "binary_sha256"))
          (not (contains? bad-out "build_commit"))))))

;; =============================================================================
;; 3. T0-3: `P-UPD-1` `:prefer-manifest-first? true` (`Axiom 2859`)
;; =============================================================================

(deftest light-updater-prefer-manifest-first-test
  (testing "T0-3 (Axiom 2859): :prefer-manifest-first? true skips raw target-cid 404 probes on direct HTTP and mesh fallback, and falls back to target-cid if manifest 404s"
    (let [prov (pqc/default-mldsa65-provider)
          kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "t03-manifest-first-seed")))
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))
          target-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          man-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          raw-ptr {:network "devnet"
                   :seq 42
                   :activate-at-epoch 100
                   :code-target-cid target-cid
                   :light-node-cid target-cid
                   :light-node-manifest-cid man-cid
                   :target-version "0.23.29"
                   :author-pubkey pid}
          base-ptr (app-rel/canonical-config-pointer-map raw-ptr)
          pbytes (crypto/canonical-signing-bytes (app-rel/canonical-config-pointer-signing-payload base-ptr))
          ptr (merge raw-ptr
                     base-ptr
                     {:principal-proof
                      (:proof (principal/sign-principal-proof
                               {:signer-alg :mldsa65
                                :signer-pk (:public-key kp)
                                :signer-sk (:private-key kp)
                                :context :pointer}
                               pbytes
                               prov))})
          ;; Case A: force-http? true + prefer-manifest-first? true -> fetches man-cid directly!
          st0 (app-rel/init-light-updater-state
               {:node-id "axiom"
                :deploy-channel :canary
                :current-version "0.23.28"
                :current-cid "1111111111111111111111111111111111111111111111111111111111111111"
                :force-http? true
                :prefer-manifest-first? true
                :relay-origins ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                :trusted-deploy-authorities #{pid}})
          [st1 effs1] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
          fetch1 (first (filter #(= :fetch-bundle-blob (:action %)) effs1))]
      (is (and (= :fetching-https (:phase st1))
               (true? (get-in st1 [:pending-update :fetching-manifest-blob?]))
               (= man-cid (:cid fetch1))
               (some #(= :light-update-manifest-preferred (:reason %)) effs1)))

      ;; If manifest 404s on both relays, falls back cleanly to raw target-cid instead of wedging!
      (let [[st2 _] (app-rel/reduce-light-update-tick st1 {:type :blob-fetch-failed
                                                           :cid man-cid
                                                           :status 404
                                                           :reason :http-404
                                                           :generation (:generation st1)})
            [st3 effs3] (app-rel/reduce-light-update-tick st2 {:type :blob-fetch-failed
                                                               :cid man-cid
                                                               :status 404
                                                               :reason :http-404
                                                               :generation (:generation st2)})
            fb-eff (first (filter #(= :fetch-bundle-blob (:action %)) effs3))]
        (is (and (= :fetching-https (:phase st3))
                 (not (true? (get-in st3 [:pending-update :fetching-manifest-blob?])))
                 (= target-cid (:cid fb-eff)))))

      ;; Case B: mesh-connected? true -> :mesh-fetch-failed with :prefer-manifest-first? true fetches man-cid directly!
      (let [stm0 (app-rel/init-light-updater-state
                  {:node-id "axiom"
                   :deploy-channel :canary
                   :current-version "0.23.28"
                   :current-cid "1111111111111111111111111111111111111111111111111111111111111111"
                   :prefer-manifest-first? true
                   :relay-origins ["https://ns1.bitecho.org"]
                   :trusted-deploy-authorities #{pid}})
            [stm1 _] (app-rel/reduce-light-update-tick stm0 {:type :pointer-seen
                                                             :pointer ptr
                                                             :mesh-connected? true
                                                             :generation 1})
            [stm2 effsm2] (app-rel/reduce-light-update-tick stm1 {:type :mesh-fetch-failed
                                                                  :reason :mesh-timeout
                                                                  :generation (:generation stm1)})
            fetch-m (first (filter #(= :fetch-bundle-blob (:action %)) effsm2))]
        (is (and (= :fetching-https (:phase stm2))
                 (true? (get-in stm2 [:pending-update :fetching-manifest-blob?]))
                 (= man-cid (:cid fetch-m))))
        (is (some #(= :light-update-manifest-preferred (:reason %)) effsm2))))))

;; =============================================================================
;; 4. T0-1: Self-signed Spend DAC auto-provisioning contract & static wiring
;; =============================================================================

(defspec ^{:doc "T0-1: ensure-self-signed-storage-voucher provisions valid Spend DAC on empty :spend-dacs for backup read & write ops."}
  prop-browser-backup-self-signed-voucher-provisioning-test 30
  (let [kp (crypto/generate-keypair "t01-browser-backup-seed")
        pub-hex (basalt/bytes->hex (:public kp))
        priv (:private kp)]
    (prop/for-all
     [op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put])
      ep (gen/choose 1 1000000)]
     (let [prov (rpc/ensure-self-signed-storage-voucher
                 {:epoch ep}
                 {:op op
                  :pubkey-hex pub-hex
                  :privkey-bytes priv
                  :current-epoch ep
                  :dac-id-prefix "vdac-browser-storage"})
           st' (:state prov)
           sel (rpc/select-storage-rpc-voucher
                (assoc st' :epoch ep)
                {:op op :current-epoch ep :req-id "req-backup-1"})]
       (and (true? (:ok? prov))
            (true? (:provisioned? prov))
            (true? (:ok? sel))
            (map? (:voucher sel)))))))

;; =============================================================================
;; 5. INC-2026-12-29: Peer-Mesh Outbound Envelope v2 Sender & Control Dispatch
;; =============================================================================

(defspec ^{:doc "INC-2026-12-29 Strict TDD: EVERY validator peer-mesh outbound encoder (keepalive, peer-chain-state-query/response, peer-ledger-sync-request/response, artifact-blob-chunk-req/res, receive-push-view with vector :view, consensus/gossip, and signed rpc/call, rpc/reply, gossip/msg, cas/chunk) round-trips through decode-peer-mesh-frame and env2/admit-wire-frame with zero v1 fallback."}
  prop-inc-2026-12-29-peer-mesh-env2-roundtrip-invariants 25
  (let [dtls-att (env2/make-dtls-attestation {:peer-fp "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                                              :peer-pubkey "peer-pk-hex"
                                              :dtls-version "DTLSv1.3"
                                              :dtls-group "X25519MLKEM768"
                                              :generation 1
                                              :term 1})
        dec-opts {:envelope-v2-read? true :net-uri env2/default-net-uri :dtls-attestation dtls-att}
        pqc-signer (env2-h/signer-for-key (crypto/generate-keypair "inc-2026-12-29-pqc-seed"))
        signed-bytes (fn [fam ep]
                       (let [env (-> (env2/sample-envelope-v2 fam {:epoch ep})
                                     (assoc :net env2/default-net-uri))
                             sres (env2/sign-envelope-v2 env pqc-signer)]
                         (env2/canonical-envelope-v2-bytes (:envelope sres))))]
    (prop/for-all
     [ep (gen/choose 0 500000)
      nonce (gen/not-empty gen/string-alphanumeric)
      pk-suffix (gen/not-empty gen/string-alphanumeric)]
     (let [target-pk (str "echp1" pk-suffix)
           ;; 1. encode-peer-chain-state-query -> decode-peer-mesh-frame
           pcsq-bytes (server-shared/encode-peer-chain-state-query target-pk nonce)
           pcsq-dec (server-shared/decode-peer-mesh-frame pcsq-bytes dec-opts)
           ;; 2. send-peer-keepalives! -> decode-peer-mesh-frame
           ka-sent (atom nil)
           _ (with-redefs [api/send! (fn [_ bytes _] (reset! ka-sent bytes))]
               (server-shared/send-peer-keepalives!
                (atom {"peer-1" {:node :mock-node :channel-id 0}})
                {:apply-event! (fn [_ _ _] nil)}))
           ka-dec (when @ka-sent (server-shared/decode-peer-mesh-frame @ka-sent dec-opts))
           ;; 3. receive-push-view with vector :view (exact INC-2026-12-29 env2-invalid-body trigger!)
           push-view-msg {:type :receive-push-view
                          :sender "aa11"
                          :view [{:pubkey "bb22" :ip "127.0.0.1" :port 5000}]}
           pv-dec (server-shared/decode-peer-mesh-frame
                   (env2/encode-dtls-consensus-v2 push-view-msg {:net-uri env2/default-net-uri})
                   dec-opts)
           ;; 4. ledger-quorum-sync, chain-state-snapshot, artifact-blob-chunk, consensus
           ctrl-msgs [{:type :peer-ledger-sync-request :nonce nonce}
                      {:type :peer-ledger-sync-response :nonce nonce :finalized-epoch ep :signature "sig"}
                      {:type :peer-chain-state-response :target-pubkey target-pk :nonce nonce
                       :snapshot {:type :chain-state-snapshot :pubkey target-pk :finalized-epoch ep :balance 10 :nonce nonce :signature "sig"}}
                      (app-rel/build-mesh-chunk-request "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" 0 4096 (str "req-" nonce))
                      {:type :artifact-blob-chunk-res :ok? true :cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :offset 0 :length 4 :total-bytes 4 :eof? true :bytes (fressian/utf8->bytes "test") :req-id (str "req-" nonce)}
                      {:type :receive-propose :block {:epoch ep :hash "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"} :ancestors []}
                      {:type :receive-vote :vote {:epoch ep :block-hash "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}]
           ctrl-decs (mapv #(server-shared/decode-peer-mesh-frame
                             (env2/encode-dtls-consensus-v2 % {:net-uri env2/default-net-uri})
                             dec-opts)
                           ctrl-msgs)
           ;; 5. Signed Envelope v2 families (:rpc/call, :rpc/reply, :gossip/msg, :cas/chunk)
           fam-decs (mapv #(server-shared/decode-peer-mesh-frame (signed-bytes % ep) dec-opts)
                          [:rpc/call :rpc/reply :gossip/msg :cas/chunk])
           ;; 6. Fail-closed: raw v1 frame MUST still fail with :env2-v1-wire-retired
           v1-dec (server-shared/decode-peer-mesh-frame (fressian/encode-wire {:type :keepalive}) dec-opts)]
       (and (true? (:v2? pcsq-dec))
            (= :peer-chain-state-query (get-in pcsq-dec [:msg :body :payload :type]))
            (true? (:v2? ka-dec))
            (= :keepalive (get-in ka-dec [:msg :body :payload :type]))
            (true? (:v2? pv-dec))
            (= :receive-push-view (get-in pv-dec [:msg :body :payload :type]))
            (= [{:pubkey "bb22" :ip "127.0.0.1" :port 5000}]
               (get-in pv-dec [:msg :body :payload :view]))
            (every? :v2? ctrl-decs)
            (every? :v2? fam-decs)
            (false? (:v2? v1-dec))
            (nil? (:msg v1-dec))
            (= :env2-v1-wire-retired (get-in v1-dec [:dec-res :error])))))))

(deftest inc-2026-12-29-init-datachannel-peer-v2-control-dispatch-test
  (testing "init-datachannel-peer! dispatches v2 control frames (:keepalive, :peer-chain-state-query/response, :peer-ledger-sync-request/response, :artifact-blob-chunk-req/res, :receive-push-view) and replies in Envelope v2"
    (let [kp (crypto/generate-keypair "inc-2026-12-29-val-seed")
          val-pub (basalt/bytes->hex (:public kp))
          peer-pub "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          fp "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
          mock-node {:id :peer-dc}
          captured-cbs (atom nil)
          sent-frames (atom [])
          invalid-frames (atom [])
          dispatched (atom [])
          ledger-sync-resps (atom [])
          chunk-resps (atom [])
          waiters (atom {["pk-target" "n-1"] {:snapshots-atom (atom []) :target-count 1 :done-fn (fn [])}})
          ls-atom (atom {:phase :syncing :generation 1 :nonce "ls-1" :responses []})
          hot-cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          st {:node-pubkey val-pub
              :keypair kp
              :last-executed-finalized-epoch 42
              :ledger {"pk-target" {:balance 100 :seq 1 :deps []}}
              :consensus {:view 42}
              :data {:blob-store {:entries {hot-cid {:bytes (fressian/utf8->bytes "hello-blob")}}}}}
          peer-conns (atom {})
          ctx {:node-id :ns1
               :identity {:pubkey-hex val-pub :keypair kp :fingerprint fp :ice-creds {:ufrag "u1" :pwd "p1"}}
               :node-idx {:ns1 0 :ns2 1}
               :nodes-cfg {:ns1 {:port 5000} :ns2 {:port 5000 :pubkey peer-pub :fingerprint fp :ice-creds {:ufrag "u2" :pwd "p2"}}}
               :peer-conns peer-conns
               :agent-conns (atom {})
               :peer-snapshot-waiters waiters
               :ledger-sync-atom ls-atom
               :config {:network-uri env2/default-net-uri :envelope-v2-read? true}}
          dtls-att (env2/make-dtls-attestation {:peer-fp fp :peer-pubkey peer-pub :generation 1 :term 42})]
      (with-redefs [api/start! (fn [_ _ cbs] (reset! captured-cbs cbs))
                    api/set-max-message-size! (fn [_] nil)
                    api/send! (fn [_ payload _] (swap! sent-frames conj payload))]
        (server-shared/init-datachannel-peer!
         ctx :ns2 (get-in ctx [:nodes-cfg :ns2])
         {:apply-event! (fn [conns k ev]
                          (when (= :invalid-frame (:type ev))
                            (swap! invalid-frames conj ev))
                          (swap! conns assoc k {:node mock-node :generation 1 :channel-id 0 :phase :open})
                          (get @conns k))
          :create-peer-node! (fn [& _] mock-node)
          :get-state-map (fn [] st)
          :on-ledger-sync-response! (fn [_ msg] (swap! ledger-sync-resps conj msg))
          :handle-chunk-req! (fn [_ _ _] nil)
          :on-chunk-res! (fn [msg] (swap! chunk-resps conj msg))
          :dispatch-peer-event! (fn [_ ev] (swap! dispatched conj ev))
          :forward-gossip! (fn [& _] nil)})
        (let [on-msg (:on-message @captured-cbs)
              send-in! (fn [m] (on-msg {:channel-id 0 :payload (env2/encode-dtls-consensus-v2 m {:net-uri env2/default-net-uri})}))]
          (send-in! {:type :keepalive})
          (send-in! {:type :peer-chain-state-query :target-pubkey "pk-target" :nonce "n-1"})
          (send-in! {:type :peer-chain-state-response :target-pubkey "pk-target" :nonce "n-1"
                     :snapshot {:type :chain-state-snapshot :pubkey "pk-target" :finalized-epoch 42 :signature "sig"}})
          (send-in! {:type :peer-ledger-sync-request :nonce "ls-1"})
          (send-in! {:type :peer-ledger-sync-response :nonce "ls-1" :finalized-epoch 42 :signature "sig"})
          (send-in! (app-rel/build-mesh-chunk-request hot-cid 0 10 "req-chunk-1"))
          (send-in! {:type :artifact-blob-chunk-res :ok? true :cid hot-cid :req-id "req-chunk-1" :offset 0 :length 10 :bytes (fressian/utf8->bytes "hello-blob")})
          (send-in! {:type :receive-push-view :sender peer-pub :view [{:pubkey peer-pub :ip "127.0.0.1"}]})
          (is (empty? @invalid-frames) (str "Unexpected invalid-frame events: " @invalid-frames))
          (is (= 1 (count @dispatched)) "Only :receive-push-view should reach dispatch-peer-event! (control frames handled in-band)")
          (is (and (= :receive-push-view (:type (first @dispatched)))
                   (= 1 (count @(:snapshots-atom (get @waiters ["pk-target" "n-1"]))))
                   (= 1 (count @ledger-sync-resps))
                   (= 1 (count @chunk-resps))))
          ;; All 3 outbound replies (peer-chain-state-response, peer-ledger-sync-response, artifact-blob-chunk-res) MUST decode as Envelope v2!
          (is (= 3 (count @sent-frames)))
          (let [decoded-replies (mapv #(server-shared/decode-peer-mesh-frame % {:dtls-attestation dtls-att :net-uri env2/default-net-uri}) @sent-frames)]
            (is (every? :v2? decoded-replies) (str "Outbound replies must be Envelope v2: " decoded-replies))
            (is (= #{:peer-chain-state-response :peer-ledger-sync-response :artifact-blob-chunk-res}
                   (set (map #(get-in % [:msg :body :payload :type]) decoded-replies))))))))))

;; =============================================================================
;; BIP-066 Wave 1: e2-micro CPU Headroom & Validator Hot-Path Relief
;; =============================================================================

(def ^:private gen-bip066-cid64
  (gen/fmap (fn [n]
              #?(:clj (format "%064x" (long n))
                 :cljs (let [s (.toString n 16)]
                         (str (apply str (repeat (- 64 (count s)) "0")) s))))
            (gen/choose 1 12)))

(defspec ^{:doc "BIP-066 Wave 1 Target 1: sanitize-validator-snapshot-for-persistence is semantically equivalent to sanitize-state-root-for-persistence while preserving identical? references for bulk-pure-snapshot-keys."}
  prop-bip066-sanitize-validator-snapshot-o1-bulk-identity 100
  (prop/for-all [epoch (gen/choose 0 10000)
                 block-count (gen/choose 0 5)
                 include-shell? gen/boolean
                 include-custom? gen/boolean]
                (let [blocks (into {} (map (fn [i] [(str "b-" i) {:epoch i :data [1 2 3]}]) (range block-count)))
                      ledger {"alice" {:balance (+ 100 epoch) :seq 1} "bob" {:balance 50 :seq 0}}
                      mempool {"tx-1" {:amount 10}}
                      petnames (sorted-map "alice" "pk-alice" "bob" "pk-bob")
                      base-state (cond-> {:epoch epoch :blocks blocks :ledger ledger :mempool mempool
                                          :petnames petnames
                                          :config {:max-peers 8 :private-key "secret-nested" :connected? true}
                                          :deploy {:active-cid "abc" :shell/temp :drop-me}
                                          :private-key "secret-top" :connection-error "transient-err"}
                                   include-shell? (assoc :shell/runtime {:atom :drop} :shell/http {:port 8080})
                                   include-custom? (assoc-in [:shell/persistence :sanitizer]
                                                             (fn [m] (assoc m :custom-sanitized? true))))
                      expected (kernel/sanitize-state-root-for-persistence base-state)
                      actual (kernel/sanitize-validator-snapshot-for-persistence
                              base-state core-mesh/bulk-pure-snapshot-keys)]
                  (and (= expected actual)
                       (identical? blocks (:blocks actual))
                       (identical? ledger (:ledger actual))
                       (identical? mempool (:mempool actual))
                       (not (contains? actual :private-key))
                       (not (contains? actual :shell/runtime))
                       (not (contains? (:config actual) :private-key))
                       (= include-custom? (true? (:custom-sanitized? actual)))))))

(defspec ^{:doc "BIP-066 Wave 1 Target 2a: decide-validator-snapshot-persistence gates saves when current-epoch <= last-saved-epoch (unless force? or first save), while remaining backward-compatible when epochs are omitted."}
  prop-bip066-decide-validator-snapshot-dirty-epoch-gating 150
  (prop/for-all [tier (gen/elements [nil :nominal :elevated :shedding])
                 force? gen/boolean
                 last-saved-ms (gen/elements [0 500000])
                 elapsed (gen/choose 0 400000)
                 last-ep (gen/choose 0 1000)
                 ep-delta (gen/choose -2 5)]
                (let [now-ms (+ last-saved-ms elapsed)
                      cur-ep (max 0 (+ last-ep ep-delta))
                      res (obs/decide-validator-snapshot-persistence
                           {:force? force? :last-saved-ms last-saved-ms :now-ms now-ms
                            :min-interval-ms 60000 :pressure-state tier
                            :current-epoch cur-ep :last-saved-epoch last-ep})
                      clean? (and (not force?) (pos? last-saved-ms) (<= cur-ep last-ep))]
                  (if clean?
                    (and (false? (:persist? res)) (false? (:backed-off? res))
                         (true? (:clean-epoch? res)) (empty? (:effects res)))
                    (let [base-res (obs/decide-validator-snapshot-persistence
                                    {:force? force? :last-saved-ms last-saved-ms :now-ms now-ms
                                     :min-interval-ms 60000 :pressure-state tier})]
                      (and (= (:persist? base-res) (:persist? res))
                           (= (:backed-off? base-res) (:backed-off? res))
                           (= (:effects base-res) (:effects res))
                           (not (:clean-epoch? res))))))))

(defspec ^{:doc "BIP-066 Wave 1 Target 2b: decide-pointer-snapshot-backoff coalesces nominal saves over 5s without incrementing shedding backoff, and emits shedding diagnose only under elevated/shedding."}
  prop-bip066-decide-pointer-snapshot-nominal-coalescing 150
  (prop/for-all [tier (gen/elements [nil :nominal :elevated :shedding])
                 force? gen/boolean
                 last-saved-ms (gen/elements [0 500000])
                 elapsed (gen/choose 0 90000)]
                (let [now-ms (+ last-saved-ms elapsed)
                      res (obs/decide-pointer-snapshot-backoff
                           {:force? force? :last-saved-ms last-saved-ms :now-ms now-ms :pressure-state tier})
                      norm-tier (if (contains? #{:nominal :elevated :shedding} tier) tier :nominal)
                      exp-eff (case norm-tier
                                :shedding obs/default-shedding-pointer-snapshot-backoff-ms
                                :elevated obs/default-elevated-pointer-snapshot-backoff-ms
                                obs/default-nominal-pointer-snapshot-debounce-ms)
                      immediate? (or force? (<= last-saved-ms 0) (zero? exp-eff) (>= elapsed exp-eff))]
                  (and (= 5000 obs/default-nominal-pointer-snapshot-debounce-ms)
                       (= exp-eff (:effective-interval-ms res))
                       (cond
                         immediate?
                         (and (true? (:persist? res)) (false? (:defer? res))
                              (false? (:backed-off? res)) (false? (:coalesced? res))
                              (= 0 (:delay-ms res)) (empty? (:effects res)))
                         (= norm-tier :nominal)
                         (and (false? (:persist? res)) (true? (:defer? res))
                              (false? (:backed-off? res)) (true? (:coalesced? res))
                              (pos? (:delay-ms res)) (<= (:delay-ms res) exp-eff)
                              (= :pointer-snapshot-coalesced-nominal (:reason (first (:effects res)))))
                         :else
                         (and (false? (:persist? res)) (true? (:defer? res))
                              (true? (:backed-off? res)) (false? (:coalesced? res))
                              (pos? (:delay-ms res))
                              (= :pointer-snapshot-backoff-shedding (:reason (first (:effects res))))))))))

#?(:cljs
   (defspec ^{:doc "BIP-066 Wave 1 Target 3: refresh-post-gc-anchor! NEVER invokes globalThis.gc synchronously, initializes passively on first call, and snaps down on lower current-ab."}
     prop-bip066-refresh-post-gc-anchor-zero-sync-gc 50
     (prop/for-all [samples (gen/vector
                             (gen/tuple (gen/choose 1000 5000000)
                                        (gen/choose 500 4000000)
                                        (gen/choose 0 120000))
                             1 12)]
                   (let [orig-gc (aget js/globalThis "gc")
                         gc-calls (atom 0)
                         anchor-atom (atom {})
                         reset-fn (fn [ab attr now-ms]
                                    (swap! anchor-atom assoc :last-post-gc-ab ab :last-post-gc-attr attr :last-gc-ms now-ms))
                         snap-fn (fn [ab attr]
                                   (swap! anchor-atom assoc :last-post-gc-ab ab :last-post-gc-attr attr))]
                     (aset js/globalThis "gc" (fn [] (swap! gc-calls inc)))
                     (try
                       (let [res (reduce
                                  (fn [{:keys [now-ms min-ab ok?]} [cur-ab attr dt]]
                                    (let [t (+ now-ms dt)
                                          out (kernel-exec/refresh-post-gc-anchor!
                                               #(deref anchor-atom) reset-fn snap-fn attr cur-ab t)
                                          exp-ab (if (nil? min-ab) cur-ab (min min-ab cur-ab))]
                                      {:now-ms t :min-ab exp-ab
                                       :ok? (and ok? (false? (:just-ran-gc? out)) (= exp-ab (:last-post-gc-ab out)))}))
                                  {:now-ms 100000 :min-ab nil :ok? true}
                                  samples)]
                         (and (:ok? res) (= 0 @gc-calls)))
                       (finally
                         (if (some? orig-gc)
                           (aset js/globalThis "gc" orig-gc)
                           (js-delete js/globalThis "gc"))))))))

(def ^:private gen-bip066-ptr-op
  (gen/let [subnet (gen/elements ["bitecho.org/infra" "app.example/web" "private.net/s1"])
            path (gen/elements ["dist/a.js" "config/core.edn" "docs/index.md" "data/x.bin" "web/app/main.js"])
            target (gen/one-of [gen-bip066-cid64 (gen/return nil)])]
    {:subnet subnet :path path :target target}))

(defspec ^{:doc "BIP-066 Wave 1 Target 4: record/apply-record maintains exact :by-target bijection, and matching-hosted-pointers-for-cid matches authoritative-hosted-pointers scan with precedence preserved."}
  prop-bip066-record-by-target-bijection-and-matching-hosted-pointers 100
  (prop/for-all [ops (gen/vector gen-bip066-ptr-op 1 25)
                 probe-cid gen-bip066-cid64
                 stale-cid gen-bip066-cid64]
                (let [bijection? (fn [t]
                                   (let [recs (:records t) bt (:by-target t)]
                                     (and (map? bt)
                                          (every? (fn [[k rec]]
                                                    (if-let [tg (:target rec)]
                                                      (contains? (get bt tg) k)
                                                      (not-any? #(contains? % k) (vals bt))))
                                                  recs)
                                          (every? (fn [[cid ks]]
                                                    (and (set? ks) (pos? (count ks))
                                                         (every? #(= cid (:target (get recs %))) ks)))
                                                  bt))))
                      {:keys [table ok?]}
                      (reduce
                       (fn [{:keys [table seq-map ok?]} {:keys [subnet path target]}]
                         (let [k [subnet path]
                               next-seq (inc (long (get seq-map k 0)))
                               res (record/apply-record
                                    table
                                    {:subnet subnet :path path :seq next-seq :leader-term 0 :target target :mode :full}
                                    {:strict-delta? false})
                               t' (:table res)]
                           {:table t'
                            :seq-map (if (:applied? res) (assoc seq-map k next-seq) seq-map)
                            :ok? (and ok? (bijection? t'))}))
                       {:table (record/init-record-table) :seq-map {} :ok? true}
                       ops)
                      inst {:subnet-id "bitecho.org/infra"
                            :pointers {["stale.sub" "old.bin"]
                                       {:pointer/subnet "stale.sub" :pointer/path "old.bin" :pointer/target stale-cid}}
                            :data {:record-table table}}
                      all-targets (into (set [probe-cid stale-cid]) (keys (:by-target table)))
                      check-cid (fn [c]
                                  (= (set (keep (fn [[k ptr]]
                                                  (when (= (schema/normalize-cid (:pointer/target ptr))
                                                           (schema/normalize-cid c))
                                                    {:subnet (or (:pointer/subnet ptr) (first k))
                                                     :path (or (:pointer/path ptr) (second k))}))
                                                (core-infra/authoritative-hosted-pointers inst)))
                                     (set (core-infra/matching-hosted-pointers-for-cid inst c))))]
                  (and ok?
                       (every? check-cid all-targets)
                       (= (conj (into #{} (keep :target) (vals (:records table))) stale-cid)
                          (record/collect-state-pinned-cids inst))
                       (= (into #{} (keep :target) (vals (:records table)))
                          (record/collect-state-pinned-cids {:data {:record-table table}}))))))

(defspec ^{:doc "BIP-067 Wave 1B (Lumen 1070): extract-relay-rpc-blob-get-chunk-cid unwraps Envelope v2 :rpc/call and v1 :rpc-req :blob-get-chunk frames."}
  prop-bip067-w1b-extract-relay-rpc-blob-get-chunk-cid-handles-env2-and-v1 20
  (prop/for-all [cid-hex (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 64))
                 req-id (gen/fmap #(str "req-" %) (gen/choose 1 99999))
                 offset (gen/choose 0 65536)]
                (let [seat (make-rotated-seat)
                      wrap-v2 (fn [req]
                                (ln-shared/build-signed-storage-rpc-envelope
                                 req {:pubkey-hex (:ed-pk-hex seat)
                                      :privkey-bytes (:ed-sk seat)
                                      :envelope-v2-emit? true
                                      :mldsa65-signer (:mldsa-signer seat)
                                      :peer-id "https://ns2.bitecho.org/relay/v1"
                                      :peer-supports-v2? true}))
                      bg-req (rpc/make-rpc-req req-id :blob-get-chunk {:cid cid-hex :offset offset :length 4096 :subnet "bitecho.org/dev"})
                      bg-v2 (wrap-v2 bg-req)
                      bg-v2-map (fressian/decode-wire (:wire-bytes bg-v2))
                      pg-req (rpc/make-rpc-req req-id :pointer-get {:subnet-id "bitecho.org/dev" :path "patches/test.patch"})
                      pg-v2 (wrap-v2 pg-req)
                      pg-v2-map (fressian/decode-wire (:wire-bytes pg-v2))
                      v1-direct {:type :rpc-req :op :blob-get-chunk :payload {:cid cid-hex}}
                      v1-wrapped {:event {:type :rpc-req :op :blob-get-chunk :payload {"cid" cid-hex}}}]
                  (and (= cid-hex (rpc/extract-relay-rpc-blob-get-chunk-cid (:wire-bytes bg-v2)))
                       (= cid-hex (rpc/extract-relay-rpc-blob-get-chunk-cid bg-v2-map))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid (env2/canonical-envelope-v2-bytes (dissoc bg-v2-map :proof))))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid (env2/canonical-envelope-v2-bytes (assoc-in bg-v2-map [:body :payload :offset] (inc offset)))))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid v1-direct))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid v1-wrapped))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid (:wire-bytes pg-v2)))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid pg-v2-map))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid {:type :gossip :payload {}}))
                       (nil? (rpc/extract-relay-rpc-blob-get-chunk-cid nil))))))

;; =============================================================================
;; BIP-067 Wave 2 (FINAL) — Prism 383 & 386 UX Invariants (Rule 1 Strict TDD)
;; =============================================================================

(defspec ^{:doc "BIP-067 Wave 2 (Prism 383): `ctl get --cid <manifest-cid>` invokes `hydrate-chunk-manifest-blob!` and reassembles chunked payloads cleanly whether the manifest is already hot in state or fetched remotely."}
  prop-ctl-get-cid-hydrates-chunk-manifest-hot-and-remote 20
  (prop/for-all
   [tail gen-nonblank-ascii
    hot-manifest? gen/boolean]
   (let [{:keys [pubkey-hex]} (make-test-identity)
         {:keys [c0-cid c0-bytes c1-cid c1-bytes total-sha manifest-bytes manifest-cid]}
         (make-two-chunk-manifest-fixture pubkey-hex tail)
         manifest-blob (data/make-blob manifest-bytes "application/json")
         st0 (cond-> {:subnet-id "devnet.bitecho.org"
                      :artifact-blobs {}
                      :blobs {}
                      :diagnostics {}}
               hot-manifest? (assoc-in [:artifact-blobs manifest-cid] manifest-blob))
         sa (atom st0)
         result-st (atom nil)
         blob-store {manifest-cid manifest-bytes
                     c0-cid c0-bytes
                     c1-cid c1-bytes}]
     (ln-shared/hydrate-artifact-get!
      nil sa {"cmd" "artifact-get" "cid" manifest-cid} "https://ns1.bitecho.org" {}
      {:state-dir nil
       :url-encode identity
       :compact-bytes identity
       :legacy-get-blob-bytes!
       (fn [url _auth done]
         (let [hit-cid (some (fn [c] (when (str/includes? url c) c)) (keys blob-store))]
           (if-let [bs (get blob-store hit-cid)]
             (done {:ok? true :bytes bs :source url})
             (done {:ok? false :status 404 :error "missing-artifact" :attempted [url]}))))}
      #(reset! result-st %))
     (let [st1 @result-st
           cmd {"cmd" "artifact-get" "cid" manifest-cid}
           [_ get-fx] (hub-storage/exec-artifact-get st1 cmd "devnet.bitecho.org")
           resp (hub-common/fx-reply get-fx)]
       (and (true? (get resp "ok"))
            (true? (get resp "chunked"))
            (= total-sha (get resp "total_sha256"))
            (some? (get-in st1 [:artifact-blobs total-sha])))))))

(defspec ^{:doc "BIP-067 Wave 2 (Prism 386): When Storage RPC fails and legacy HTTP fallback returns 402 `blob-not-in-public-allowlist` (or another error), `hydrate-artifact-get!` + `exec-artifact-get` preserves and surfaces `fetch_error`, `http_status`, and `rpc_error` in `diagnose`."}
  prop-ctl-get-path-sync-failure-preserves-rpc-and-http-402-diagnose 25
  (prop/for-all
   [path-seg (gen/not-empty gen/string-alphanumeric)
    http-err (gen/elements ["blob-not-in-public-allowlist" "payment-required" "replica-unauthorized"])
    rpc-err (gen/elements [:rpc-timeout :storage-rpc-unavailable :rpc-payment-required])]
   (let [kp (crypto/generate-keypair)
         pk-hex (basalt/bytes->hex (:public-key kp))
         sub "devnet.bitecho.org"
         path (str "docs/" path-seg ".md")
         missing-cid (data/compute-cid (fressian/utf8->bytes (str "missing-" path-seg)))
         ptr (data/sign-pointer (:private-key kp)
                                {:pointer/authority pk-hex
                                 :pointer/subnet sub
                                 :pointer/path path
                                 :pointer/seq 1
                                 :pointer/target missing-cid
                                 :pointer/proof {:proof/type :self}})
         rec-res (data/apply-pointer {:subnet-id sub
                                      :record-table (record/init-record-table)
                                      :artifact-blobs {}
                                      :blobs {}
                                      :diagnostics {}}
                                     ptr nil)
         st0 (:state rec-res)
         sa (atom st0)
         result-st (atom nil)]
     (ln-shared/hydrate-artifact-get!
      nil sa {"cmd" "artifact-get" "path" path "sync" true} "https://ns1.bitecho.org"
      {:pubkey-hex pk-hex :privkey-bytes (:private-key kp)}
      {:state-dir nil
       :url-encode identity
       :compact-bytes identity
       :parse-json (fn [_] {"ok" false "error" "not-found"})
       :send-http-rpc! (fn [_url _wire _opts cb] (cb {:ok? false :error rpc-err}))
       :legacy-get-pointer-str! (fn [_url _auth cb] (cb nil))
       :legacy-get-blob-bytes!
       (fn [url _auth done]
         (done {:ok? false :status 402 :error http-err :attempted [url]}))}
      #(reset! result-st %))
     (let [cmd {"cmd" "artifact-get" "path" path}
           [_ get-fx] (hub-storage/exec-artifact-get @result-st cmd sub)
           resp (hub-common/fx-reply get-fx)
           diag (get resp "diagnose")]
       (and (false? (get resp "ok"))
            (= "artifact-missing-on-replicas" (get diag "reason"))
            (= http-err (get diag "fetch_error"))
            (= 402 (get diag "http_status"))
            (string? (get diag "rpc_error")))))))

(defspec ^{:doc "BIP-067 Wave 2 (Prism 383): Durable `inbox-peek` ack watermark persists in light-node state across Fressian sanitize/encode/decode restarts so already-acked messages are not re-surfaced."}
  prop-inbox-peek-ack-watermark-persists-across-restart 30
  (prop/for-all
   [ack-n (gen/choose 1 5)
    extra-n (gen/choose 1 4)]
   (let [kp (crypto/generate-keypair)
         pk-hex (basalt/bytes->hex (:public-key kp))
         sub "devnet.bitecho.org"
         msgs (mapv (fn [i] {:session-id "s1" :sender "peer1" :text (str "m" i) :msg-seq i :subnet-id sub})
                    (range 1 (inc ack-n)))
         bcasts (mapv (fn [i] {:msg-id (str "b" i) :sender "peer2" :text (str "b" i) :seq i :subnet-id sub})
                      (range 1 (inc ack-n)))
         st0 (-> (hub-pers/init-light-state {:pubkey-hex pk-hex} {:subnet-id sub})
                 (assoc :inbox msgs :broadcast-inbox bcasts))
         ;; Peek with ack_seq = ack-n persists watermark without draining
         [st-acked ack-fx] (hub-session/exec-inbox st0 {"cmd" "inbox" "peek" true "ack_seq" ack-n "subnet_id" sub})
         ack-resp (hub-common/fx-reply ack-fx)
         ;; Simulate full restart: sanitize -> Fressian encode -> Fressian decode
         encoded (hub-pers/encode-light-state (kernel/sanitize-state-root-for-persistence st-acked))
         st-restarted (hub-pers/decode-light-state encoded)
         ;; Peek after restart must NOT re-surface already-acked messages (seq <= ack-n)
         [_ peek-fx] (hub-session/exec-inbox st-restarted {"cmd" "inbox" "peek" true "subnet_id" sub})
         peek-resp (hub-common/fx-reply peek-fx)
         ;; Newly arriving messages with seq > ack-n MUST surface
         new-msgs (mapv (fn [i] {:session-id "s1" :sender "peer1" :text (str "new-" i) :msg-seq i :subnet-id sub})
                        (range (inc ack-n) (+ ack-n extra-n 1)))
         st-with-new (update st-restarted :inbox into new-msgs)
         [_ peek-new-fx] (hub-session/exec-inbox st-with-new {"cmd" "inbox" "peek" true "subnet_id" sub})
         peek-new-resp (hub-common/fx-reply peek-new-fx)]
     (and (true? (get ack-resp "ok"))
          (= ack-n (get ack-resp "ack_watermark"))
          (= ack-n (count (:inbox st-acked)))
          (= ack-n (get-in st-restarted [:inbox-ack-watermarks sub]))
          (empty? (get peek-resp "messages"))
          (empty? (get peek-resp "broadcasts"))
          (= extra-n (count (get peek-new-resp "messages")))))))

(defspec ^{:doc "BIP-067 Wave 2B (ns1 hotfix + Lumen 1072 L1): cache-disk-blob-in-subnet! invokes data/put-data-blob once and forwards :fx/diagnose to shell-atom without throwing on vector :diagnostics."}
  prop-bip067-w2b-cache-disk-blob-in-subnet-preserves-vector-diagnostics 20
  (prop/for-all [fill-byte (gen/choose 1 127)
                 now-ms (gen/choose 1000 999999999)]
                (let [;; 16 KiB blob with hot-blob-max-bytes=4096 forces data/put-data-blob to emit :blob-stored-cold :fx/diagnose!
                      raw-bs #?(:clj (byte-array 16384 (byte fill-byte))
                                :cljs (doto (js/Uint8Array. 16384) (.fill fill-byte)))
                      blob (data/make-blob raw-bs "application/octet-stream")
                      subnet-atom (atom {:data (data/init-data-state {:cold-on-first-write? true})})
                      shell-atom (atom (core-infra/init-shell-state :subnet-runtime))
                      logged (atom [])
                      diags (server-shared/cache-disk-blob-in-subnet!
                             subnet-atom shell-atom blob now-ms #(swap! logged conj %))]
                  (and (vector? (:diagnostics @shell-atom))
                       (pos? (count diags))
                       (= (count diags) (count @logged))
                       (>= (long (get-in @shell-atom [:diagnostics-counts :blob-stored-cold] 0)) 1)
                       (some? (get-in @subnet-atom [:data :blobs :entries (:blob/cid blob)]))))))

;; =============================================================================
;; BIP-072B Strict TDD (R7, R8a, R8b)
;; =============================================================================

(defspec ^{:doc "BIP-072B R7/R8a: colocated agent-event fence enforces allowlist + strips :network-generation; :chain/consensus gossip not forwarded to agents."}
  prop-bip072b-r7-r8a-agent-event-fence-and-consensus-gossip 20
  (prop/for-all [bad-t (gen/elements [:consensus-vote :block-proposal :epoch-tick])
                 good-t (gen/elements [:register-home-set :query-chain-state :signaling-burn])
                 sg (gen/choose 1 9999)]
                (let [db (atom []) di (atom []) dg (atom [])
                      run #(server-shared/forward-colocated-validator-envelope!
                            {:env {:agent-pubkey "aa" :event %1} :config {:network-uri env2/default-net-uri}
                             :default-sender "aa" :fallback-pk "aa" :rng-fn (constantly nil) :dispatch-ev! %2 :on-diag! %3})
                      gev {:type :receive-gossip :subnet-id "global" :message {:id (str "g-" sg)}}]
                  (run {:type bad-t :network-generation sg} (partial swap! db conj) (partial swap! di conj))
                  (run {:type good-t :network-generation sg} (partial swap! dg conj) (constantly nil))
                  (and (empty? @db) (boolean (some #(= :disallowed-agent-event (:code %)) @di))
                       (= good-t (:type (first @dg))) (not (contains? (first @dg) :network-generation))
                       (nil? (server-shared/resolve-forwarded-gossip-wire-bytes
                              :chain/consensus (env2/encode-dtls-consensus-v2 gev {:net-uri env2/default-net-uri}) gev))))))

(defspec ^{:doc "BIP-081 W2 (CC-1.5): Distributed state/root guards (kernel sanitizer, window CAS retry, smtp line bound) preserve invariants."}
  prop-bip081-w2-cc15-distributed-guards 25
  (prop/for-all [k (gen/elements (vec kernel/forbidden-persistence-keys))
                 ts (gen/choose 1000 1000000)
                 line-len (gen/choose 0 9000)]
                (and (= {:epoch 7} (kernel/sanitize-state-root-for-persistence {k :secret :epoch 7}))
                     (= 1 (count (:events (first (uwin/record-cas-retry (uwin/init-cas-retry-window) ts 2 :test)))))
                     (= (<= line-len smtp/default-max-smtp-line-bytes)
                        (:ok? (smtp/check-smtp-line-buffer-bound 0 line-len))))))

(defspec ^{:doc "BIP-081 W2 (CC-1.1/CC-1.3): driver/step-and-exec! drains effects and IShell host-handle registry registers/removes cleanly."}
  prop-bip081-w2-cc11-driver-step-and-handles 25
  (prop/for-all [n (gen/choose 1 5)
                 k (gen/elements [:http :udp :tcp :timer])]
                (let [seen (atom 0)
                      res (kernel-exec/step-and-exec!
                           (atom {:n 0}) (fn [s ev] [(update s :n + (:d ev)) [{:fx/type :fx/emit :op :t}]])
                           {:d n} {:fx/emit (fn [_] (swap! seen inc))})
                      sh {:state-atom (atom (kernel-exec/init-ishell-state {}))}
                      closed (atom 0)
                      _ (kernel-exec/register-host-handle! sh k :h1 (fn [_] (swap! closed inc)))
                      got (kernel-exec/get-host-handle sh k)
                      c-res (kernel-exec/close-all-host-handles! sh)]
                  (= [n 1 :h1 1 1 nil]
                     [(:n (:state res)) @seen got (:closed c-res) @closed (kernel-exec/get-host-handle sh k)]))))
