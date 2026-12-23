(ns bitecho.wave23b-light-node-shared-and-l1-test
  "Wave 23B (Northstar S4/S6 + 22B L1): RED-first `clojure.test.check` generative
   invariants, cross-platform parity tests, and static ratchets for:
   1. Shared light-node helpers lifted into `bitecho.shell.light-node-shared`:
      `init-conn-state`, `apply-conn-event!`, `send-all-envelopes!`, `dispatch-auto-reply!`,
      `check-fd-pressure!`, `parse-cmd-file-chunk`, `prepare-daemon-delegation`,
      `daemon-control-unreachable-error`, `verify-inband-quorum-snaps`,
      `resolve-inband-quorum-from-fetcher`, `emit-events-out-with-diagnostics!`,
      and `cleanup-partial-serve-startup!`.
   2. Wave 22B L1 fix: `shell/light_node.clj:run-serve!` early-throw cleanup stops any
      partially started resources (`ctrl-svc`, `mdns-svc`, `ingress-listener`, `stop-updater!`),
      sets `daemon-running?` false, releases `serve.lock`, and dissocs `[:serve-conn-atoms state-atom]`.
   3. Static Northstar ratchets: zero new standalone atoms and duplicate thin `defn` wrappers
      collapsed cleanly across `node_main.cljs` & `shell/light_node.clj`."
  (:require [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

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

#?(:clj
   (deftest wave23b-static-ratchets-test
     (let [count-atoms (fn [p] (count (re-seq #"\(atom\b" (slurp p))))
           node-src (slurp "src/bitecho/node_main.cljs")
           jvm-src (slurp "src/bitecho/shell/light_node.clj")
           shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")]
       (testing "zero new standalone atoms across all 3 Wave 23B files"
         (is (<= (count-atoms "src/bitecho/node_main.cljs") 2))
         (is (<= (count-atoms "src/bitecho/shell/light_node.clj") 8))
         (is (<= (count-atoms "src/bitecho/shell/light_node_shared.cljc") 18)))
       (testing "all lifted helpers exist in light_node_shared.cljc and are wired in both shells"
         (doseq [sym ["defn init-conn-state"
                      "defn apply-conn-event!"
                      "defn send-all-envelopes!"
                      "defn dispatch-auto-reply!"
                      "defn check-fd-pressure!"
                      "defn parse-cmd-file-chunk"
                      "defn daemon-control-unreachable-error"
                      "defn prepare-daemon-delegation"
                      "defn verify-inband-quorum-snaps"
                      "defn resolve-inband-quorum-from-fetcher"
                      "defn emit-events-out-with-diagnostics!"
                      "defn cleanup-partial-serve-startup!"]]
           (is (str/includes? shared-src sym) (str "Missing in light_node_shared: " sym)))
         (doseq [call ["ln-shared/init-conn-state"
                       "ln-shared/apply-conn-event!"
                       "ln-shared/send-all-envelopes!"
                       "ln-shared/dispatch-auto-reply!"
                       "ln-shared/check-fd-pressure!"
                       "ln-shared/parse-cmd-file-chunk"
                       "ln-shared/prepare-daemon-delegation"
                       "ln-shared/resolve-inband-quorum-from-fetcher"
                       "ln-shared/emit-events-out-with-diagnostics!"]]
           (is (str/includes? node-src call) (str "Missing in node_main.cljs: " call))
           (is (str/includes? jvm-src call) (str "Missing in shell/light_node.clj: " call)))
         (is (str/includes? jvm-src "ln-shared/cleanup-partial-serve-startup!")))
       (testing "duplicate thin wrapper defns eliminated from both shells"
         (doseq [pat ["(defn init-conn-state"
                      "(defn apply-conn-event!"
                      "(defn send-all-envelopes!"
                      "(defn- dispatch-auto-reply!"
                      "(defn conn-diagnostics-summary"
                      "(defn- sync-conn-diagnostics!"
                      "(defn record-ctl-latency!"
                      "(defn- enrich-artifact-cmd-map"]]
           (is (not (str/includes? node-src pat)) (str "Still a defn in node_main.cljs: " pat))
           (is (not (str/includes? jvm-src pat)) (str "Still a defn in shell/light_node.clj: " pat)))))))
