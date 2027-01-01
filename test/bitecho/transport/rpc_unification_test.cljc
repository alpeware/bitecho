(ns bitecho.transport.rpc-unification-test
  "Consolidated generative & property test suite for Single-Root Runtime, 13 Canonical CLI Verbs,
   and Unified RPC Transport (`bitecho.transport.rpc` + `bitecho.kernel` `:conn/*`):
   - `node_main.cljs` <= 3 atom budget gate & kernel `:conn/*` monotonic generation lifecycle (`defspec`)
   - 13 canonical CLI verbs, public help surface, legacy desugaring with `:legacy-verb-used` (`defspec`),
     `query` dispatch, `connect --leave`, bearer `lock-intent`, `ctl --cmd-file`, browser legacy counter
   - 15 RPC ops validation & 192 KiB `:blob-get-chunk` MTU bounds (`defspec`)
   - Tier 2 cryptographic Ed25519 Spend-DAC `:voucher` parity across `:wire` & `:http` (`defspec`)
   - Generation-tagged `reduce-rpc-client` command-sequence model (`defspec`)
   - Legacy HTTP 410 sunset enforcement & Tier 1 exemptions (`defspec`)
   - Fressian `:wire` roundtrip, JVM loopback `HttpServer` `POST /rpc/v1` integration & runtime telemetry."
  (:require #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            #?(:clj [clojure.data.json :as json])
            [bitecho.browser-cli :as browser-cli]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as read-index]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as light-rt]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
                   [java.net InetSocketAddress URI]
                   [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
                   [java.nio.charset StandardCharsets])))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(def ^:private expected-13-canonical-verbs
  ["connect" "ctl" "get" "inbox" "list" "lock" "put" "query" "send" "serve" "spend" "transfer" "wait"])

(def ^:private expected-15-rpc-ops
  #{:relay-send :relay-poll :relay-ack :chain-state :statusz
    :blob-put :blob-put-chunk :blob-get-chunk :pointer-put :pointer-get :pointer-list
    :directory-register :directory-lookup :datalog-query :capability-invoke})

(def ^:private sample-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- make-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (fressian/bytes->hex (:public kp))]
    {:pubkey-hex pk :pubkey pk :pub pk :privkey-bytes (:private kp) :priv (:private kp)}))

;; =============================================================================
;; Generative Properties (8 defspecs)
;; =============================================================================

(defspec ^{:doc "Single root kernel conn lifecycle invariants."}
  prop-single-root-kernel-conn-lifecycle-invariants 60
  (let [gen-cmd (gen/one-of [(gen/tuple (gen/return :conn/dial-started) (gen/choose 1 6))
                             (gen/tuple (gen/return :conn/dial-ok) (gen/choose 0 6))
                             (gen/tuple (gen/return :conn/dial-failed) (gen/choose 0 6))
                             (gen/tuple (gen/return :conn/closed) (gen/choose 0 6))])]
    (prop/for-all [cmds (gen/vector gen-cmd 1 35)]
                  (loop [st (kernel/init-runtime-state {:genesis-cid "g-w4b"}) remaining cmds]
                    (if (empty? remaining)
                      (let [d (:diagnostics st)]
                        (and (= (long (:dropped d 0)) (reduce + 0 (vals (:causes d))))
                             (map? (light-rt/runtime-atom-summary (light-rt/init-node-runtime {:core {:pubkey "pk-test"}})))))
                      (let [[op g] (first remaining)
                            prev-gen (kernel/current-generation st)
                            [st' _] (kernel/step-one st {:op op :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation g :peer-id "ns1"})]
                        (if (>= (long (kernel/current-generation st')) (long prev-gen))
                          (recur st' (rest remaining))
                          false)))))))

(defspec ^{:doc "Legacy verb desugaring emits diagnose."}
  prop-legacy-verb-desugaring-emits-diagnose 50
  (let [legacy-verbs (vec (remove cli/canonical-cli-verbs-set (keys cli/verb-alias-desugar-table)))]
    (prop/for-all [lv (gen/elements legacy-verbs)]
                  (let [parsed (cli/parse-cli-command [lv])
                        entry (get cli/verb-alias-desugar-table lv)]
                    (and (:ok? parsed) (true? (:deprecated? parsed))
                         (contains? cli/canonical-cli-verbs-set (:canonical entry))
                         (= (:canonical entry) (get-in parsed [:cmd-map "canonical_cmd"]))
                         (some #(and (= :fx/diagnose (:fx/type %)) (= :legacy-verb-used (:reason %))
                                     (= lv (:legacy-verb %)) (= (:canonical entry) (:canonical-verb %)))
                               (:diagnostics parsed)))))))

(defspec ^{:doc "All 15 rpc ops validate."}
  prop-all-15-rpc-ops-validate 50
  (let [sample-bytes #?(:clj (byte-array [1 2 3 4]) :cljs (js/Uint8Array. #js [1 2 3 4]))
        sample-bytes-cid (crypto/sha256-hex sample-bytes)]
    (prop/for-all [op (gen/elements (vec expected-15-rpc-ops))
                   req-id (gen/not-empty gen/string-alphanumeric)]
                  (let [payload (case op
                                  :blob-get-chunk {:cid sample-cid :offset 0 :length 4096}
                                  :blob-put-chunk {:cid sample-bytes-cid :bytes sample-bytes}
                                  :pointer-put {:pointer {:pointer/subnet "bitecho.org/dev" :pointer/path "plans/test.md" :pointer/seq 1}}
                                  :pointer-get {:subnet "bitecho.org/dev" :path "plans/test.md"}
                                  {:subnet-id "bitecho.org/dev"})
                        req (rpc/make-rpc-req req-id op payload)]
                    (and (true? (:ok? (rpc/validate-rpc-req req)))
                         (= [:rpc-req op req-id] [(:type req) (:op req) (:req-id req)]))))))

(defspec ^{:doc "Blob get chunk mtu bounds."}
  prop-blob-get-chunk-mtu-bounds 60
  (prop/for-all [offset (gen/choose 0 1000000)
                 ok-len (gen/choose 1 196608)
                 bad-len (gen/one-of [(gen/choose -100 0) (gen/choose 196609 2000000)])]
                (let [v-ok (rpc/validate-rpc-req (rpc/make-rpc-req "r-ok" :blob-get-chunk {:cid sample-cid :offset offset :length ok-len}))
                      v-bad (rpc/validate-rpc-req (rpc/make-rpc-req "r-bad" :blob-get-chunk {:cid sample-cid :offset 0 :length bad-len}))]
                  (and (true? (:ok? v-ok)) (false? (:ok? v-bad)) (some? (:diagnose v-bad))))))

(defspec ^{:doc "Rpc voucher policy wire http parity."}
  prop-rpc-voucher-policy-wire-http-parity 80
  (prop/for-all [op (gen/elements (vec expected-15-rpc-ops))
                 paid-reads? gen/boolean
                 has-voucher? gen/boolean
                 voucher-valid? gen/boolean]
                (let [voucher (when has-voucher? {:type :spend-dac :amount (if voucher-valid? 100 0) :sig (when voucher-valid? "deadbeef")})
                      payload (if (= op :blob-get-chunk) {:cid sample-cid :offset 0 :length 1024} {:subnet-id "bitecho.org/dev"})
                      req (rpc/make-rpc-req "r-v" op payload voucher)
                      opts {:paid-reads-enabled? paid-reads?}]
                  (= (rpc/enforce-rpc-voucher-policy :wire req opts)
                     (rpc/enforce-rpc-voucher-policy :http req opts)))))

(defspec ^{:doc "Rpc client lifecycle command sequence."}
  prop-rpc-client-lifecycle-command-sequence 60
  (let [cmd-gen (gen/one-of [(gen/tuple (gen/return :send) (gen/elements (vec expected-15-rpc-ops)) (gen/choose 100 5000))
                             (gen/tuple (gen/return :recv-current) gen/boolean)
                             (gen/return [:recv-stale])
                             (gen/return [:recv-unknown])
                             (gen/tuple (gen/return :tick) (gen/choose 50 6000))
                             (gen/return [:reset])])]
    (prop/for-all [cmds (gen/vector cmd-gen 5 40)]
                  (loop [remaining cmds st (rpc/init-rpc-client-state) now-ms 1000 seq-n 0]
                    (if (empty? remaining)
                      (let [d (:diagnostics st)]
                        (= (:sent d) (+ (count (:pending st)) (:completed d) (:timed-out d) (:reset-failed d))))
                      (let [[kind a b] (first remaining)]
                        (case kind
                          :send
                          (let [[st' _] (rpc/reduce-rpc-client st {:type :send-req :req-id (str "req-" (inc seq-n)) :op a :route :wire :now-ms now-ms :timeout-ms b})]
                            (recur (rest remaining) st' (+ now-ms 10) (inc seq-n)))
                          :recv-current
                          (if-let [rid (first (keys (:pending st)))]
                            (let [[st' _] (rpc/reduce-rpc-client st {:type :recv-res :gen (:generation st) :res (rpc/make-rpc-res rid a {} (when-not a :err))})]
                              (recur (rest remaining) st' (+ now-ms 10) seq-n))
                            (recur (rest remaining) st (+ now-ms 10) seq-n))
                          :recv-stale
                          (let [rid (or (first (keys (:pending st))) "req-stale")
                                before (get-in st [:diagnostics :stale-ignored])
                                [st' effs] (rpc/reduce-rpc-client st {:type :recv-res :gen (dec (:generation st)) :res (rpc/make-rpc-res rid true {} nil)})]
                            (if (and (= (inc before) (get-in st' [:diagnostics :stale-ignored])) (some #(= :stale-rpc-response (:reason %)) effs))
                              (recur (rest remaining) st' (+ now-ms 10) seq-n) false))
                          :recv-unknown
                          (let [before (get-in st [:diagnostics :dropped])
                                [st' effs] (rpc/reduce-rpc-client st {:type :recv-res :gen (:generation st) :res (rpc/make-rpc-res "never-sent" true {} nil)})]
                            (if (and (= (inc before) (get-in st' [:diagnostics :dropped])) (some #(= :unknown-rpc-req-id (:reason %)) effs))
                              (recur (rest remaining) st' (+ now-ms 10) seq-n) false))
                          :tick
                          (let [[st' _] (rpc/reduce-rpc-client st {:type :tick-timeout :now-ms (+ now-ms a)})]
                            (recur (rest remaining) st' (+ now-ms a) seq-n))
                          :reset
                          (let [[st' _] (rpc/reduce-rpc-client st {:type :transport-reset :reason :link-closed})]
                            (if (and (empty? (:pending st')) (= (inc (:generation st)) (:generation st')))
                              (recur (rest remaining) st' (+ now-ms 10) seq-n) false)))))))))

(defspec ^{:doc "Legacy http sunset returns 410."}
  prop-legacy-http-sunset-returns-410 40
  (let [legacy-paths ["/relay/v1/chain-state" "/artifact/v1/pointer/sub/p" "/artifact/v1/list"
                      "/artifact/v1/blob/deadbeef" "/directory/v1/bitecho.org/nexus"]]
    (prop/for-all [p (gen/elements legacy-paths)
                   ep (gen/choose 200 500)]
                  (let [r (rpc/http-protocol-route-allowed? p {:legacy-http-sunset-epoch 200 :current-epoch ep})]
                    (and (false? (:allowed? r)) (= 410 (:status r)) (= :legacy-http-sunset (:error r))
                         (= :fx/diagnose (get-in r [:diagnose :fx/type])))))))

(defspec ^{:doc "Tier1 core asset routes exempt from sunset."}
  prop-tier1-core-asset-routes-exempt-from-sunset 40
  (let [tier1-exempt ["/" "/docs/index.html" "/plans/bip-039.md" "/git/bitecho"
                      "/dist/bitecho-light-node.cjs" "/config/devnet/active.edn"
                      "/healthz" "/statusz" "/status"
                      "/relay/v1/send" "/relay/v1/poll" "/relay/v1/ack"
                      "/.well-known/acme-challenge/tok"]]
    (prop/for-all [p (gen/elements tier1-exempt)]
                  (true? (:allowed? (rpc/http-protocol-route-allowed? p {:legacy-http-sunset-enforced? true}))))))

;; =============================================================================
;; Single-Root Runtime, 13 Canonical Verbs & DX Contracts
;; =============================================================================

#?(:clj
   (deftest node-main-atom-budget-gate-test
     (testing "src/bitecho/node_main.cljs has <= 3 (atom ...) constructors"
       (let [ctors (vec (re-seq #"\(atom\b" (slurp "src/bitecho/node_main.cljs")))]
         (is (<= (count ctors) 3) (str "Found " (count ctors) " atom constructors"))))))

(deftest single-root-and-13-canonical-verbs-test
  (testing "Single-root edge cases, step-shutdown-once idempotency, control FIFO, and exec-status :runtime-root"
    (let [st0 (kernel/init-runtime-state {:genesis-cid "g-w4b"})
          [st1 _] (kernel/step-one st0 {:op :conn/dial-started :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 1 :peer-id "ns1"})
          [st2 _] (kernel/step-one st1 {:op :conn/dial-ok :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 1 :peer-id "ns1"})
          [st3 eff3] (kernel/step-one st2 {:op :conn/closed :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 0 :peer-id "ns1"})
          [st4 _] (kernel/step-one st3 {:op :conn/closed :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 1 :peer-id "ns1"})
          rt0 (light-rt/init-node-runtime {:core {:pubkey "pk-ctrl"}})
          rt-sum (light-rt/runtime-atom-summary rt0)
          [rt-s1 f1?] (light-rt/step-shutdown-once rt0)
          [rt-s2 f2?] (light-rt/step-shutdown-once rt-s1)
          [rt1 n1] (light-rt/step-control-enqueue rt0 "c1")
          [rt2 n2] (light-rt/step-control-enqueue rt1 "c2")
          [rt3 n3] (light-rt/step-control-enqueue rt2 "c3")
          [rt4 c1] (light-rt/step-control-complete rt3)
          [rt5 c2] (light-rt/step-control-complete rt4)
          [rt6 c3] (light-rt/step-control-complete rt5)
          id (make-id "l3-status")
          status-resp (:payload (first (second (hub-ops/exec-status (hub-pers/init-light-state id {:subnet-id "bitecho.org/dev"})
                                                                    1000 {:runtime-root {:atom-count 2 :phase :open :generation 3}}))))]
      (is (and (= [1 1 1 :idle false] [(kernel/current-generation st1) (kernel/current-generation st2) (kernel/current-generation st4)
                                       (:phase rt-sum) (:shutting_down rt-sum)])
               (and (some #(= :fx/diagnose (:fx/type %)) eff3)
                    (= [true false true true] [f1? f2? (= rt-s1 rt-s2) (get-in rt-s1 [:control :shutting-down?])])
                    (= ["c1" nil nil ["c2" "c3"]] [n1 n2 n3 (get-in rt3 [:control :queue])])
                    (= ["c2" "c3" nil false] [c1 c2 c3 (get-in rt6 [:control :processing?])]))
               (= {:atom-count 2 :phase :open :generation 3} (get status-resp "runtime_root"))))))

  (testing "13 canonical verbs, query dispatch, spend --amount, connect --leave, bearer lock-intent, ctl --cmd-file & legacy diagnostics"
    (let [hp (cli/public-help-payload)
          id (make-id "verbs-1")
          st0 (-> (hub-pers/init-light-state id {:subnet-id "bitecho.org/dev" :subscribed-subnets #{"bitecho.org/dev" "bitecho.org/lab-01"}})
                  (assoc :account {:balance 50000 :spendable 50000 :epoch 10} :epoch 100))
          r-sub (hub-dispatch/handle-command st0 {"cmd" "subscribe-subnets" "subnets" ["bitecho.org/welcome-01" "bitecho.org/dev"]} (:privkey-bytes id))
          unsub-p (cli/parse-cli-command ["connect" "--subnet" "bitecho.org/welcome-01" "--leave"])
          r-unsub (hub-dispatch/handle-command (:state r-sub) (:cmd-map unsub-p) (:privkey-bytes id))
          r-lock (hub-dispatch/handle-command st0 {"cmd" "lock-intent" "amount" 10000 "puzzle_source" "(fn [env sol] true)" "expires_epoch" 200} (:privkey-bytes id))
          posted (atom nil) emitted (atom nil)
          ctl-res (ln-shared/run-ctl! {:state-dir "/tmp/fake-ctl" :ctl-subverb nil :ctl-cmd-map {"cmd" "status"}}
                                      {:control-exists? (constantly true) :read-control-json (constantly {"port" 59999 "token" "tok-1"})
                                       :build-cmd-map (fn [_ _] (throw (ex-info "unexpected" {})))
                                       :http-post-ctl! (fn [p t m _ cb] (reset! posted {:port p :token t :cmd-map m}) (cb {:ok? true :status 200 :body "{\"ok\":true}"}))
                                       :parse-json-or-raw (fn [_] {"ok" true}) :emit-raw! (fn [_] nil) :emit! #(reset! emitted %) :finish! (fn [r c] {:resp r :code c})})
          dl-res (hub-dispatch/handle-command st0 (:cmd-map (args/parse-light-node-args ["query" "--datalog" "[:find ?s :where [?e :subnet/id ?s]]"] {})) (:privkey-bytes id))
          bad-dl (hub-dispatch/handle-command st0 {"cmd" "query" "datalog" "[:find ?s :where ("} (:privkey-bytes id))
          emp-dl (hub-dispatch/handle-command st0 {"cmd" "query"} (:privkey-bytes id))
          ph-res (hub-dispatch/handle-command st0 (:cmd-map (args/parse-light-node-args ["query" "--state-dir" "/tmp/f" "--puzzle-hash" "(fn [e s] true)"] {})) (:privkey-bytes id))
          pe-res (hub-dispatch/handle-command st0 (:cmd-map (args/parse-light-node-args ["query" "--state-dir" "/tmp/f" "--puzzle-eval" "(fn [e s] true)" "--solution" "{}"] {})) (:privkey-bytes id))
          pr-res (hub-dispatch/handle-command st0 (:cmd-map (args/parse-light-node-args ["query" "--protocols"] {})) (:privkey-bytes id))
          cs-res (hub-dispatch/handle-command st0 (:cmd-map (args/parse-light-node-args ["query" "--chain-state"] {})) (:privkey-bytes id))
          hp-res (hub-dispatch/handle-command st0 {"cmd" "help"} (:privkey-bytes id))
          retired (args/parse-light-node-args ["status" "--state-dir" "/tmp/f"] {})
          leg-res (hub-dispatch/handle-command st0 (cli/build-cmd-map "status" ["--state-dir" "/tmp/f"]) (:privkey-bytes id))
          can-res (hub-dispatch/handle-command st0 (:cmd-map (args/parse-light-node-args ["get" "--state-dir" "/tmp/f"] {})) (:privkey-bytes id))
          ;; Browser legacy counter accumulation
          b0 {:light-state st0 :mesh-conns {}}
          br1 (browser/exec-browser-cli b0 "status" (:privkey-bytes id))
          br2 (browser/exec-browser-cli (:state br1) "status" (:privkey-bytes id))
          br3 (browser/exec-browser-cli (:state br2) "get" (:privkey-bytes id))
          bd1 (browser-cli/dispatch-browser-cli b0 "status" {} (:privkey-bytes id))
          bd2 (browser-cli/dispatch-browser-cli (:state bd1) "status" {} (:privkey-bytes id))
          bd3 (browser-cli/dispatch-browser-cli (:state bd2) "get" {} (:privkey-bytes id))]
      (is (and (and (= expected-13-canonical-verbs cli/canonical-cli-verbs (get hp "verbs") (hub-common/fx-reply hp-res "verbs"))
                    (= 13 (count cli/canonical-cli-verbs)) (contains? cli/canonical-cli-verbs-set "query")
                    (true? (get hp "ok")) (true? (get hp "help")))
               (= ["datalog-query" "puzzle-hash" "puzzle-eval" "discover" "directory-verify" "verify-subnet-anchor"]
                  (mapv #(get-in (cli/parse-cli-command %) [:cmd-map "cmd"])
                        [["query" "--datalog" "[:find ?e :where [?e :entity/type :howto/guide]]"]
                         ["query" "--puzzle-hash" "(fn [e s] true)"]
                         ["query" "--puzzle-eval" "(fn [e s] true)" "--solution" "{}"]
                         ["query" "--discover"]
                         ["query" "--verify-name" "alice"]
                         ["query" "--verify-anchor" "--parent-subnet" "bitecho.org"]]))
               (= [10000 "release-intent" 10000]
                  [(get-in (cli/parse-cli-command ["release-intent" "--escrow-id" "e1" "--amount" "10000" "--solution" "{}"]) [:cmd-map "amount"])
                   (get-in (cli/parse-cli-command ["spend" "--escrow-id" "e1" "--amount" "10000" "--solution" "{}"]) [:cmd-map "cmd"])
                   (get-in (cli/parse-cli-command ["spend" "--escrow-id" "e1" "--amount" "10000" "--solution" "{}"]) [:cmd-map "amount"])])
               (and (= "unsubscribe-subnets" (get-in unsub-p [:cmd-map "cmd"])) (true? (hub-common/fx-reply r-unsub "ok"))
                    (not (contains? (set (hub-common/fx-reply r-unsub "subscribed_subnets")) "bitecho.org/welcome-01"))
                    (contains? (set (hub-common/fx-reply r-unsub "subscribed_subnets")) "bitecho.org/dev"))
               (and (and (true? (hub-common/fx-reply r-lock "ok")) (string? (hub-common/fx-reply r-lock "escrow_id")) (not= (:pubkey id) (hub-common/fx-reply r-lock "receiver")))
                    (and (= 0 (:code ctl-res)) (= {"cmd" "status"} (:cmd-map @posted)) (true? (get @emitted "ok")))
                    (= #{"bitecho.org/dev" "bitecho.org/lab-01"} (set (map first (hub-common/fx-reply dl-res "results")))))
               (and (= "invalid-datalog-query" (hub-common/fx-reply bad-dl "error")) (= 1 (get-in bad-dl [:state :diagnostics :invalid-datalog-query]))
                    (= "missing-datalog-query" (hub-common/fx-reply emp-dl "error"))
                    (string? (hub-common/fx-reply ph-res "puzzle_hash")) (true? (hub-common/fx-reply pe-res "ok"))
                    (true? (hub-common/fx-reply pr-res "ok")) (true? (hub-common/fx-reply cs-res "ok")))
               (and (= :invalid-cli-flags (:mode retired)) (= "deprecated-top-level-verb" (get-in retired [:cli-flag-error "error"]))
                    (= "get" (get-in retired [:cli-flag-error "canonical_replacement"]))
                    (= 1 (get-in leg-res [:state :diagnostics :legacy-verb-used]) (get-in (hub-common/fx-reply leg-res) ["diagnostics" :legacy-verb-used]))
                    (some #(= :legacy-verb-used (:reason %)) (:effects leg-res))
                    (nil? (get-in can-res [:state :diagnostics :legacy-verb-used])))
               (= [1 2 2 1 2 2] (mapv #(get-in % [:state :light-state :diagnostics :legacy-verb-used]) [br1 br2 br3 bd1 bd2 bd3])))))))

;; =============================================================================
;; RPC Transport, Cryptographic Spend-DAC Verification & Loopback Integration
;; =============================================================================

(deftest rpc-transport-spend-dac-and-wire-roundtrip-test
  (testing "15 ops, Tier 1 allowlist, route selection, client edge cases, JSON wire parity & cryptographic Spend-DAC"
    (is (= expected-15-rpc-ops rpc/supported-rpc-ops))
    (is (= 196608 rpc/max-blob-chunk-bytes))
    (let [bad-op (rpc/validate-rpc-req {:type :rpc-req :req-id "r1" :op :not-a-real-op :payload {}})
          r-wire (rpc/select-transport-route {:wire-open? true :http-url "https://ns1.bitecho.org" :relay-only? false})
          r-http (rpc/select-transport-route {:wire-open? false :http-url "https://ns1.bitecho.org" :relay-only? false})
          r-ro (rpc/select-transport-route {:wire-open? true :http-url "https://ns1.bitecho.org" :relay-only? true})
          r-none (rpc/select-transport-route {:wire-open? false :http-url nil :relay-only? false})
          [c1 _] (rpc/reduce-rpc-client (rpc/init-rpc-client-state) {:type :send-req :req-id "dup-1" :op :chain-state :route :wire :now-ms 100 :timeout-ms 5000})
          [c2 dup-effs] (rpc/reduce-rpc-client c1 {:type :send-req :req-id "dup-1" :op :chain-state :route :wire :now-ms 110 :timeout-ms 5000})
          [c3 nogen-effs] (rpc/reduce-rpc-client c2 {:type :recv-res :res (rpc/make-rpc-res "dup-1" true {} nil)})
          issuer (make-id "rpc-dac-issuer")
          other-issuer (make-id "rpc-dac-untrusted")
          holder (make-id "rpc-dac-holder")
          valid-dac (spend-dac/issue-spend-dac (:pub issuer) (:priv issuer) {:dac-id "dac-1" :holder (:pub holder) :cap 1000 :issued-epoch 10 :expiry-epoch 100 :spent 0})
          untrusted-dac (spend-dac/issue-spend-dac (:pub other-issuer) (:priv other-issuer) {:dac-id "dac-u" :holder (:pub holder) :cap 1000 :issued-epoch 10 :expiry-epoch 100})
          v-opts {:paid-reads-enabled? true :current-epoch 50 :trusted-dac-anchors #{(:pub issuer)} :revocation-ids #{}}
          req-base {:cid sample-cid :offset 0 :length 1024}
          ctx (assoc v-opts :handlers {:directory-lookup (fn [p] (if (= "bitecho.org/nexus" (:name p)) {:ok? true :data {:path "dir/bitecho.org/nexus" :pubkey "302a...nexus"}} {:ok? false :error :not-found}))
                                       :pointer-get (fn [{:keys [path]}] {:ok? true :data {:path path :pointer {:pointer/seq 7 :pointer/target sample-cid}}})
                                       :blob-get-chunk (fn [{:keys [offset length]}] {:ok? true :data {:offset offset :length length :bytes_hex "deadbeef"}})})
          ptr-json (rpc/rpc-res->json-map (rpc/dispatch-rpc-request :http (rpc/json-map->rpc-req {"type" "rpc-req" "req_id" "ptr-1" "op" "pointer-get" "payload" {"path" "plans/test.md"}}) ctx))
          ptr-back (rpc/json-map->rpc-res ptr-json)
          dir-json-res (rpc/dispatch-rpc-request :http (rpc/json-map->rpc-req {"type" "rpc-req" "req_id" "d1" "op" "directory-lookup" "payload" {"domain" "bitecho.org" "nickname" "nexus" "name" "bitecho.org/nexus"}}) ctx)
          chk-json-res (rpc/dispatch-rpc-request :http (rpc/json-map->rpc-req {"type" "rpc-req" "req_id" "c1" "op" "blob-get-chunk" "payload" {"cid" sample-cid "offset" 0 "length" 1024}
                                                                               "voucher" {"dac_id" (:dac-id valid-dac) "type" "spend-dac" "issuer" (:issuer valid-dac) "holder" (:holder valid-dac)
                                                                                          "cap" (:cap valid-dac) "issued_epoch" (:issued-epoch valid-dac) "expiry_epoch" (:expiry-epoch valid-dac)
                                                                                          "spent" 0 "revoked" false "signature" (:signature valid-dac)}}) ctx)]
      (is (and (and (false? (:ok? bad-op)) (= :unsupported-rpc-op (:error bad-op)) (= :fx/diagnose (get-in bad-op [:diagnose :fx/type])))
               (and (true? (rpc/tier-1-legacy-http-allowed? "/relay/v1/poll" {:paid-reads-enabled? true}))
                    (true? (rpc/tier-1-legacy-http-allowed? "/directory/v1/lookup" {:paid-reads-enabled? true}))
                    (false? (rpc/tier-1-legacy-http-allowed? "/artifact/v1/blob/deadbeef" {:paid-reads-enabled? true}))
                    (true? (rpc/tier-1-legacy-http-allowed? "/artifact/v1/blob/deadbeef" {:paid-reads-enabled? false})))
               (and (= :wire (:route r-wire)) (= 0 (:http-sockets-opened r-wire))
                    (= :http (:route r-http) (:route r-ro)) (= "https://ns1.bitecho.org/relay/v1/send" (:endpoint r-http))
                    (= :none (:route r-none)) (= :no-transport-available (:error r-none)))
               (and (= 1 (get-in c2 [:diagnostics :duplicate-req-id])) (some #(= :duplicate-rpc-req-id (:reason %)) dup-effs)
                    (= 1 (get-in c3 [:diagnostics :dropped])) (some #(= :missing-rpc-gen (:reason %)) nogen-effs) (contains? (:pending c3) "dup-1"))
               (= (rpc/enforce-rpc-voucher-policy :wire (rpc/make-rpc-req "ok" :blob-get-chunk req-base valid-dac) v-opts)
                  (rpc/enforce-rpc-voucher-policy :http (rpc/make-rpc-req "ok" :blob-get-chunk req-base valid-dac) v-opts))
               (and (true? (:ok? (rpc/enforce-rpc-voucher-policy :wire (rpc/make-rpc-req "ok" :blob-get-chunk req-base valid-dac) v-opts)))
                    (false? (:ok? (rpc/enforce-rpc-voucher-policy :wire (rpc/make-rpc-req "f" :blob-get-chunk req-base {:type :spend-dac :amount 100 :sig "deadbeef"}) v-opts)))
                    (false? (:ok? (rpc/enforce-rpc-voucher-policy :wire (rpc/make-rpc-req "t" :blob-get-chunk req-base (assoc valid-dac :cap 999999)) v-opts)))
                    (false? (:ok? (rpc/enforce-rpc-voucher-policy :http (rpc/make-rpc-req "e" :blob-get-chunk req-base valid-dac) (assoc v-opts :current-epoch 101))))
                    (false? (:ok? (rpc/enforce-rpc-voucher-policy :http (rpc/make-rpc-req "r" :blob-get-chunk req-base valid-dac) (assoc v-opts :revocation-ids #{"dac-1"}))))
                    (false? (:ok? (rpc/enforce-rpc-voucher-policy :http (rpc/make-rpc-req "u" :blob-get-chunk req-base untrusted-dac) v-opts))))
               (and (true? (:ok? dir-json-res)) (= "302a...nexus" (get-in dir-json-res [:data :pubkey]))
                    (true? (:ok? chk-json-res)) (= 1024 (get-in chk-json-res [:data :length]))
                    (= 7 (get-in ptr-json ["data" "pointer" "pointer_seq"]) (get-in ptr-back [:res :data :pointer :pointer-seq])))))))

  (testing "Fressian :wire roundtrip through wrap-v2 -> unwrap-authenticated-agent-event -> dispatch-rpc-request -> reduce-rpc-client"
    (let [agent (make-id "wire-rt")
          req (rpc/make-rpc-req "wire-rt-1" :directory-lookup {:domain "bitecho.org" :nickname "nexus" :name "bitecho.org/nexus"})
          decoded-req (:event (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/encode-wire (env2-h/wrap-v2 req (:pub agent) (:priv agent)))))
          [st1 _] (rpc/reduce-rpc-client (rpc/init-rpc-client-state) {:type :send-req :req-id "wire-rt-1" :op :directory-lookup :route :wire :now-ms 1000 :timeout-ms 5000})
          res (rpc/dispatch-rpc-request :wire decoded-req {:handlers {:directory-lookup (fn [{:keys [name]}] {:ok? true :data {:path (str "dir/" name) :pubkey "302a...nexus"}})}})
          decoded-res (fressian/decode-wire (fressian/encode-wire res))
          [st2 effs] (rpc/reduce-rpc-client st1 {:type :recv-res :gen 1 :res decoded-res})]
      (is (and (contains? core-mesh/allowed-agent-events :rpc-req) (contains? core-mesh/ephemeral-agent-rpc-types :rpc-req)
               (= :rpc-req (:type decoded-req)) (true? (:ok? decoded-res)) (= "302a...nexus" (get-in decoded-res [:data :pubkey]))
               (empty? (:pending st2)) (= 1 (get-in st2 [:diagnostics :completed])) (some #(= :complete-rpc (:kind %)) effs))))))

#?(:clj
   (deftest loopback-http-rpc-and-jvm-telemetry-test
     (testing "Real 127.0.0.1 HttpServer POST /rpc/v1 + Spend-DAC 402/200 + MTU 400 + 410 sunset + JVM runtime-root telemetry"
       (let [issuer (make-id "http-issuer")
             holder (make-id "http-holder")
             valid-dac (spend-dac/issue-spend-dac (:pub issuer) (:priv issuer) {:dac-id "dac-http-1" :holder (:pub holder) :cap 500 :issued-epoch 1 :expiry-epoch 1000})
             rpc-ctx {:paid-reads-enabled? true :current-epoch 50 :trusted-dac-anchors #{(:pub issuer)}
                      :handlers {:directory-lookup (fn [{:keys [name]}] {:ok? true :data {:path (str "dir/" name) :pubkey (:pub holder)}})
                                 :blob-get-chunk (fn [{:keys [cid offset length]}] {:ok? true :data {:cid cid :offset offset :length length :bytes_hex "cafebabe"}})}}
             server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)]
         (try
           (.createContext server "/rpc/v1"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     raw (json/read-str (String. (.readAllBytes (.getRequestBody ex)) StandardCharsets/UTF_8))
                                     rpc-res (rpc/dispatch-rpc-request :http (rpc/json-map->rpc-req raw) rpc-ctx)
                                     code (cond (:ok? rpc-res) 200 (= :voucher-required (:error rpc-res)) 402 :else 400)
                                     out (.getBytes (json/write-str (rpc/rpc-res->json-map rpc-res)) StandardCharsets/UTF_8)]
                                 (.add (.getResponseHeaders ex) "Content-Type" "application/json")
                                 (.sendResponseHeaders ex code (alength out))
                                 (with-open [os (.getResponseBody ex)] (.write os out))))))
           (.createContext server "/relay/v1/chain-state"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     chk (rpc/http-protocol-route-allowed? "/relay/v1/chain-state" {:legacy-http-sunset-enforced? true})
                                     out (.getBytes (json/write-str {"ok" false "error" (name (:error chk))}) StandardCharsets/UTF_8)]
                                 (.sendResponseHeaders ex (:status chk) (alength out))
                                 (with-open [os (.getResponseBody ex)] (.write os out))))))
           (.start server)
           (let [port (.getPort (.getAddress server))
                 client (HttpClient/newHttpClient)
                 post-rpc (fn [m]
                            (let [resp (.send client (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/rpc/v1")))
                                                         (.header "Content-Type" "application/json")
                                                         (.POST (HttpRequest$BodyPublishers/ofString (json/write-str m) StandardCharsets/UTF_8)) (.build))
                                              (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                              {:status (.statusCode resp) :body (json/read-str (.body resp))}))
                 r-dir (post-rpc {"type" "rpc-req" "req_id" "h1" "op" "directory-lookup" "payload" {"domain" "bitecho.org" "nickname" "nexus" "name" "bitecho.org/nexus"}})
                 r-402 (post-rpc {"type" "rpc-req" "req_id" "h2" "op" "blob-get-chunk" "payload" {"cid" sample-cid "offset" 0 "length" 1024} "voucher" {"type" "spend-dac" "amount" 100 "sig" "deadbeef"}})
                 r-200 (post-rpc {"type" "rpc-req" "req_id" "h3" "op" "blob-get-chunk" "payload" {"cid" sample-cid "offset" 0 "length" 1024}
                                  "voucher" {"dac_id" (:dac-id valid-dac) "type" "spend-dac" "issuer" (:issuer valid-dac) "holder" (:holder valid-dac)
                                             "cap" (:cap valid-dac) "issued_epoch" (:issued-epoch valid-dac) "expiry_epoch" (:expiry-epoch valid-dac)
                                             "spent" 0 "revoked" false "signature" (:signature valid-dac)}})
                 r-mtu (post-rpc {"type" "rpc-req" "req_id" "h4" "op" "blob-get-chunk" "payload" {"cid" sample-cid "offset" 0 "length" 200000}})
                 r-410 (.send client (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/relay/v1/chain-state"))) (.GET) (.build))
                              (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
             (is (and (and (= 200 (:status r-dir)) (= (:pub holder) (get-in r-dir [:body "data" "pubkey"])))
                      (and (= 402 (:status r-402)) (= "voucher-required" (get-in r-402 [:body "error"])))
                      (and (= 200 (:status r-200)) (= "cafebabe" (get-in r-200 [:body "data" "bytes_hex"])))
                      (and (= 400 (:status r-mtu)) (= "chunk-length-exceeds-mtu" (get-in r-mtu [:body "error"])))))
             (is (= 410 (.statusCode r-410))))
           (finally (.stop server 0))))
       (jvm-ln/record-jvm-runtime-root-telemetry! {:conn-phase :open :conn-generation 4 :pending-rpc-count 2})
       (let [rctx (jvm-ln/build-light-runtime-ctx)]
         (is (= [:open 4 2] [(get-in rctx [:runtime-root :phase]) (get-in rctx [:runtime-root :generation]) (get-in rctx [:runtime-root :pending_rpc_count])]))))))
