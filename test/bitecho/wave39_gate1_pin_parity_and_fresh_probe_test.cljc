(ns bitecho.wave39-gate1-pin-parity-and-fresh-probe-test
  "Gate G-A (Wave 49b) updated suite (formerly Wave 39 Gate 1 pin-parity & fresh-probe tests):
   1. Server Envelope v2 metrics unconditionally reject `:rx-v1` with `:env2-v1-wire-retired`
      and count authenticated `:rx-v2`.
   2. Fresh node relay capability probe & unconditional `:v 2` outbound wire selection.
   3. `unwrap-server-agent-event-and-track` rejects `:v 1` agent wire frames fail-closed with
      `:env2-v1-wire-retired`.
   4. Cross-repo Hive caller retention (`bitecho.core.circle/validate-advisory-twin-registry-transition`)
      and shell wiring checks (confirming `env2-shadow-pins.edn` is hard-deleted).
   5. Wave 39a hotfix regression: live `handle-serve-line!` without `(:now-ms io)`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.circle :as circle]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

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
                      fired2? (ln-shared/maybe-probe-relay-env2-cap! st-atom cli-opts rurl 1005000 probe-fn)
                      norm-key (ln-shared/normalize-env2-peer-key rurl)
                      sel (env2/select-outbound-wire-version
                           (or (:env2-state @st-atom) {})
                           {:family :gossip/msg
                            :peer-id norm-key
                            :subnet-subscriber-ids [norm-key]})]
                  (and fired?
                       (not fired2?)
                       (= 1 @probe-calls)
                       (= :v2 sel)))))

(deftest ^:fast unwrap-server-agent-event-rejects-v1-retired-test
  (testing "Gate G-A: unwrap-server-agent-event-and-track rejects :v 1 agent wire frames with :env2-v1-wire-retired"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          v1-bytes (fressian/encode-wire
                    {:agent-pubkey pub-hex
                     :event {:type :receive-gossip :subnet-id "bitecho.org/welcome-01" :text "retired-v1" :seq 1}
                     :signature (basalt/hex->bytes (apply str (repeat 128 "0")))})
          u-res (server-shared/unwrap-server-agent-event-and-track v1-bytes {})]
      (is (nil? (:event u-res)))
      (is (= :v1 (:wire-version u-res)))
      (is (= :env2-v1-wire-retired (:error u-res)))
      (is (= :rejected-v2 (get-in u-res [:metric-event :type]))))))

(deftest ^:fast hive-cross-repo-caller-retained-and-shell-wiring-test
  (testing "Vector 1904 H1-keep: circle/validate-advisory-twin-registry-transition remains live for Hive"
    (is (fn? circle/validate-advisory-twin-registry-transition)))
  #?(:clj
     (testing "Gate G-A shell wiring: env2-shadow-pins.edn deleted, fresh-node relay cap probes intact, Wave 39a now-ms fix intact"
       (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
             ln-clj (slurp "src/bitecho/shell/light_node.clj")
             nm-cljs (slurp "src/bitecho/node_main.cljs")
             ln-sh (slurp "src/bitecho/shell/light_node_shared.cljc")]
         (is (not (str/includes? fn-src "env2-shadow-pins.edn"))
             "Gate G-A: full_node_main.cljs must hard-delete env2-shadow-pins.edn")
         (is (not (str/includes? fn-src "auth-src->v1-metric-event"))
             "Gate G-A: full_node_main.cljs must hard-delete auth-src->v1-metric-event")
         (is (>= (count (re-seq #"maybe-probe-relay-env2-cap!" ln-clj)) 2)
             "axiom-210: JVM light_node.clj must probe relay cap on serve boot outside auto-update-pointer")
         (is (>= (count (re-seq #"maybe-probe-relay-env2-cap!" nm-cljs)) 2)
             "axiom-210: Node node_main.cljs must probe relay cap on serve boot outside auto-update-pointer")
         (is (str/includes? ln-sh ":probe-relay-env2-cap!")
             "axiom-210: light_node_shared.cljc must trigger non-blocking relay cap probe on outbound send")
         (is (not (str/includes? ln-sh "(or (get effective-map-with-now \"now_ms\") ((:now-ms io)))"))
             "Wave 39a hotfix: handle-serve-line! must never invoke nonexistent ((:now-ms io))")
         (is (str/includes? fn-src ":state-dir state-dir")
             "Lumen 704 L-ctx-statedir: start-validator-mesh-node! ctx must carry :state-dir")))))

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
                      :env2-state (env2/init-peer-wire-caps {:emit-v2? true})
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
        (is (= 0 (count @probe-calls))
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
