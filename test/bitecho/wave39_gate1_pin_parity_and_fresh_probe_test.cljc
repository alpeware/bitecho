(ns bitecho.wave39-gate1-pin-parity-and-fresh-probe-test
  "Wave 39 Gate 1 Strict TDD Suite (Rule 1):
   1. Gate 2 N-1 vs Circle/Pinned downgrade counter split conservation (`envelope_v2.cljc`,
      `hub/persistence.cljc`, `hub/ops.cljc`, `shell/server_shared.cljc`).
   2. Full-node pin-persist shadow parity, durable sidecar export/hydrate, Wave 36 legacy
      snapshot compat (`:unpinned-v1-rx-count` defaults to `0`), and `M1` flip-off
      non-resurrection (`full_node_main.cljs`, `shell/server_shared.cljc`, `shell/http.clj`).
   3. `axiom-210` fresh CLI-emit node relay v2 capability discovery without `--auto-update-pointer`
      and strict N-1 v1-only relay safety (`shell/light_node_shared.cljc`, `shell/light_node.clj`,
      `node_main.cljs`).
   4. Cross-repo Hive caller retention (`bitecho.core.circle/validate-advisory-twin-registry-transition`)
      and shell wiring checks."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.circle :as circle]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Property: N-1 vs Circle/Pinned Downgrade Counter Split
;; =============================================================================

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
           :doc "Shadow pin counter split conservation: auth_v1 == would_reject + unpinned_v1_rx; unauth frames never mutate pins or counters."}
  prop-shadow-pin-n1-vs-circle-counter-split-conservation 60
  (prop/for-all [obs-seq (gen/vector gen-obs 1 30)]
                (let [res (reduce
                           (fn [{:keys [st pinned expected-downgrade expected-unpinned]} {:keys [peer-id wire-version authenticated?]}]
                             (let [[st' fx] (env2/record-shadow-pin-observation
                                             st
                                             {:peer-id peer-id
                                              :wire-version wire-version
                                              :authenticated? authenticated?
                                              :epoch 360000
                                              :pin-persist? true
                                              :transport-tag :wire})
                                   dg-fx? (boolean (some #(= :env2-would-reject-downgrade (:code %)) fx))]
                               (cond
                                 (and (= :v2 wire-version) authenticated?)
                                 {:st st'
                                  :pinned (conj pinned peer-id)
                                  :expected-downgrade expected-downgrade
                                  :expected-unpinned expected-unpinned
                                  :ok? (not dg-fx?)}

                                 (and (= :v1 wire-version) authenticated? (contains? pinned peer-id))
                                 {:st st'
                                  :pinned pinned
                                  :expected-downgrade (inc expected-downgrade)
                                  :expected-unpinned expected-unpinned
                                  :ok? dg-fx?}

                                 (and (= :v1 wire-version) authenticated?)
                                 {:st st'
                                  :pinned pinned
                                  :expected-downgrade expected-downgrade
                                  :expected-unpinned (inc expected-unpinned)
                                  :ok? (not dg-fx?)}

                                 :else
                                 {:st st'
                                  :pinned pinned
                                  :expected-downgrade expected-downgrade
                                  :expected-unpinned expected-unpinned
                                  :ok? (not dg-fx?)})))
                           {:st (env2/init-peer-wire-caps {:pin-persist? true})
                            :pinned #{}
                            :expected-downgrade 0
                            :expected-unpinned 0
                            :ok? true}
                           obs-seq)
                      summary (env2/shadow-pin-status-summary (:st res))]
                  (and (:ok? res)
                       (= (count (:pinned res)) (:persisted-count summary))
                       (= (:expected-downgrade res) (:would-reject-downgrade-count summary))
                       (= (:expected-unpinned res) (:unpinned-v1-rx-count summary))
                       (= (+ (:expected-downgrade res) (:expected-unpinned res))
                          (+ (:would-reject-downgrade-count summary)
                             (:unpinned-v1-rx-count summary)))))))

;; =============================================================================
;; 2. Generative Property: Full-Node Server Pin-Persist Parity & M1 Non-Resurrection
;; =============================================================================

(defspec ^{:fast true
           :doc "server-shared/record-server-env2-metric + export/hydrate enforce pin-persist parity, Wave 36 legacy compat, and M1 flip-off non-resurrection."}
  prop-server-env2-pin-persist-parity-and-m1-non-resurrection 50
  (prop/for-all [obs-seq (gen/vector gen-obs 1 20)
                 ep (gen/choose 350000 370000)]
                (let [;; 1. Default-OFF (pin-persist? false) stays strictly 0 pins & 0 split counters
                      m-off (reduce (fn [acc {:keys [peer-id wire-version authenticated?]}]
                                      (server-shared/record-server-env2-metric
                                       acc
                                       {:type (if (= :v2 wire-version) :rx-v2 :rx-v1)
                                        :peer-id peer-id
                                        :authenticated? authenticated?}
                                       {:pin-persist? false :epoch ep}))
                                    (server-shared/init-server-env2-metrics)
                                    obs-seq)
                      sz-off (server-shared/server-env2-metrics->statusz-map m-off)
                      ;; 2. Shadow-ON (pin-persist? true) records pins & splits N-1 vs pinned downgrades
                      m-on (reduce (fn [acc {:keys [peer-id wire-version authenticated?]}]
                                     (server-shared/record-server-env2-metric
                                      acc
                                      {:type (if (= :v2 wire-version) :rx-v2 :rx-v1)
                                       :peer-id peer-id
                                       :authenticated? authenticated?}
                                      {:pin-persist? true :epoch ep}))
                                   (server-shared/init-server-env2-metrics)
                                   obs-seq)
                      sz-on (server-shared/server-env2-metrics->statusz-map m-on)
                      exported (server-shared/export-server-env2-pins m-on {:pin-persist? true})
                      ;; 3. Hydrate with pin-persist? true restores exact counts
                      hyd-on (server-shared/hydrate-server-env2-pins
                              (server-shared/init-server-env2-metrics)
                              exported
                              {:pin-persist? true :current-epoch ep})
                      sz-hyd-on (server-shared/server-env2-metrics->statusz-map hyd-on)
                      ;; 4. M1 rollback: hydrate with pin-persist? false MUST NOT resurrect pins
                      hyd-off (server-shared/hydrate-server-env2-pins
                               (server-shared/init-server-env2-metrics)
                               exported
                               {:pin-persist? false :current-epoch ep})
                      sz-hyd-off (server-shared/server-env2-metrics->statusz-map hyd-off)
                      ;; 5. Legacy Wave 36 snapshot (missing :unpinned-v1-rx-count) hydrates with default 0
                      legacy-snap (dissoc exported :unpinned-v1-rx-count)
                      hyd-legacy (server-shared/hydrate-server-env2-pins
                                  (server-shared/init-server-env2-metrics)
                                  legacy-snap
                                  {:pin-persist? true :current-epoch ep})
                      sz-legacy (server-shared/server-env2-metrics->statusz-map hyd-legacy)]
                  (and (= 0 (get sz-off "env2_pin_persisted_count"))
                       (= 0 (get sz-off "env2_would_reject_downgrade_count"))
                       (= 0 (get sz-off "env2_unpinned_v1_rx_count"))
                       (= :env2-peer-pins/v1 (:schema exported))
                       (nil? (server-shared/export-server-env2-pins m-on {:pin-persist? false}))
                       (= (get sz-on "env2_pin_persisted_count")
                          (get sz-hyd-on "env2_pin_persisted_count"))
                       (= (get sz-on "env2_would_reject_downgrade_count")
                          (get sz-hyd-on "env2_would_reject_downgrade_count"))
                       (= (get sz-on "env2_unpinned_v1_rx_count")
                          (get sz-hyd-on "env2_unpinned_v1_rx_count"))
                       (= 0 (get sz-hyd-off "env2_pin_persisted_count"))
                       (= 0 (get sz-hyd-off "env2_would_reject_downgrade_count"))
                       (= 0 (get sz-hyd-off "env2_unpinned_v1_rx_count"))
                       (= 0 (get sz-legacy "env2_unpinned_v1_rx_count"))))))

;; =============================================================================
;; 3. Generative Property: Fresh CLI-Emit Node Relay Cap Probe (axiom-210)
;; =============================================================================

(defspec ^{:fast true
           :doc "axiom-210: Fresh CLI-emit node with NO config pointer probes relay cap; emits v2 iff relay advertises env2_read=true, else v1 fallback; default-OFF fires 0 probes."}
  prop-fresh-node-relay-cap-probe-without-config-pointer-and-n1-safety 40
  (prop/for-all [emit? gen/boolean
                 relay-v2-read? gen/boolean
                 rurl (gen/elements ["https://ns1.bitecho.org/relay/v1"
                                     "https://ns2.bitecho.org/relay/v1"
                                     "https://bitecho.org/relay/v1"])]
                (let [st-atom (atom {:envelope-v2-emit? emit?
                                     :envelope-v2-read? true
                                     :epoch 360000})
                      cli-opts {:envelope-v2-emit? emit? :relay-url rurl}
                      probe-calls (atom 0)
                      probe-fn (fn [url cb]
                                 (swap! probe-calls inc)
                                 (let [statusz {:ok? true
                                                :security-flags {:env2-read? relay-v2-read?}}]
                                   (when relay-v2-read?
                                     (ln-shared/record-peer-env2-capability! st-atom url true))
                                   (cb statusz)))
                      fired? (ln-shared/maybe-probe-relay-env2-cap! st-atom cli-opts rurl 1000000 probe-fn)
                      ;; Second call inside 60s cooldown must NOT re-probe
                      fired2? (ln-shared/maybe-probe-relay-env2-cap! st-atom cli-opts rurl 1005000 probe-fn)
                      norm-key (ln-shared/normalize-env2-peer-key rurl)
                      sel (env2/select-outbound-wire-version
                           (assoc (or (:env2-state @st-atom) {}) :emit-v2? emit?)
                           {:family :gossip/msg
                            :peer-id norm-key
                            :subnet-subscriber-ids [norm-key]})]
                  (and (not fired2?)
                       (if-not emit?
                         (and (not fired?)
                              (= 0 @probe-calls)
                              (= :v1 sel))
                         (and fired?
                              (= 1 @probe-calls)
                              (if relay-v2-read?
                                (= :v2 sel)
                                (= :v1 sel))))))))

;; =============================================================================
;; 4. Unit Tests: Unwrap v1 Metric Event, Hub Persistence & Ops Parity
;; =============================================================================

(deftest ^:fast unwrap-server-agent-event-emits-authenticated-v1-metric-test
  (testing "unwrap-server-agent-event-and-track emits :rx-v1 with :authenticated? true for valid signed v1 agent envelopes"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          ev {:type :receive-gossip :subnet-id "bitecho.org/welcome-01" :text "n1-client" :seq 1}
          wrapped (core-mesh/wrap-agent-event ev pub-hex (:private kp))
          u-res (server-shared/unwrap-server-agent-event-and-track wrapped {:envelope-v2-read? true})]
      (is (= :v1 (:wire-version u-res)))
      (is (= :rx-v1 (get-in u-res [:metric-event :type])))
      (is (true? (get-in u-res [:metric-event :authenticated?])))
      (is (= pub-hex (get-in u-res [:metric-event :peer-id]))))))

(deftest ^:fast hub-persistence-and-ops-unpinned-v1-parity-test
  (testing "hub/persistence persists/hydrates :unpinned-v1-rx-count (defaulting Wave 36 legacy snapshots to 0) and hub/ops exposes env2_unpinned_v1_rx_count"
    (let [peer-n1 "302a300506032b6570032100eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
          [e2-st _] (env2/record-shadow-pin-observation
                     (env2/init-peer-wire-caps {:pin-persist? true})
                     {:peer-id peer-n1 :wire-version :v1 :authenticated? true :epoch 360010 :pin-persist? true})
          st {:envelope-v2-pin-persist? true
              :epoch 360010
              :env2-state e2-st
              :diagnostics {}}
          [persisted _] (hub-pers/sanitize-core-state-for-persistence st)
          hydrated (hub-pers/hydrate-persisted-env2-pins
                    (assoc persisted :envelope-v2-pin-persist? true :epoch 360011))
          ;; Legacy Wave 36 snapshot missing :unpinned-v1-rx-count defaults cleanly to 0
          legacy-persisted (update persisted :env2-persisted-pins dissoc :unpinned-v1-rx-count)
          legacy-hyd (hub-pers/hydrate-persisted-env2-pins
                      (assoc legacy-persisted :envelope-v2-pin-persist? true :epoch 360011))
          ops-res (hub-ops/exec-status hydrated 1000000 {})]
      (is (= 1 (get-in persisted [:env2-persisted-pins :unpinned-v1-rx-count])))
      (is (= 1 (get-in hydrated [:env2-state :shadow-pin-stats :unpinned-v1-rx-count])))
      (is (= 0 (get-in legacy-hyd [:env2-state :shadow-pin-stats :unpinned-v1-rx-count])))
      (is (= 1 (get-in ops-res [:response "envelope_v2" "env2_unpinned_v1_rx_count"]))))))

(deftest ^:fast http-relay-send-v2-then-v1-observation-test
  (testing "H2: POST /relay/v1/send extract-authenticated-relay-send-source tags :wire-version 1/2 so authenticated v1 observes BOTH unpinned N-1 and pinned v2->v1 downgrade without double-counting v2"
    (let [kp-circle (crypto/generate-keypair)
          pub-circle (basalt/bytes->hex (:public kp-circle))
          kp-n1 (crypto/generate-keypair)
          pub-n1 (basalt/bytes->hex (:public kp-n1))
          pol {:pin-persist? true :epoch 360100}
          ;; 1. Signed v1 frame from unpinned N-1 peer (e.g. Browser /app/ seq 133)
          v1-n1-env (core-mesh/wrap-agent-event
                     {:type :receive-gossip :subnet-id "bitecho.org/welcome-01" :text "browser-n1" :seq 1}
                     pub-n1 (:private kp-n1))
          v1-n1-bytes (fressian/encode-wire v1-n1-env)
          auth-n1 (relay/extract-authenticated-relay-send-source v1-n1-bytes "198.51.100.10" {})
          ;; 2. Simulate pinned v2 peer via :rx-v2, then signed v1 downgrade over HTTP /relay/v1/send
          v1-circle-env (core-mesh/wrap-agent-event
                         {:type :receive-gossip :subnet-id "bitecho.org/welcome-01" :text "downgrade" :seq 2}
                         pub-circle (:private kp-circle))
          v1-circle-bytes (fressian/encode-wire v1-circle-env)
          auth-circle-v1 (relay/extract-authenticated-relay-send-source v1-circle-bytes "198.51.100.11" {})
          ;; 3. Simulate v2 frame via :verify-v2-fn -> :wire-version 2 -> auth-src->v1-metric-event MUST be nil
          v2-stub-bytes (fressian/encode-wire {:v 2 :t :gossip/msg :from pub-circle})
          auth-circle-v2 (relay/extract-authenticated-relay-send-source
                          v2-stub-bytes "198.51.100.11"
                          {:verify-v2-fn (fn [_] {:ok? true :wire-version 2 :verified-sender pub-circle})})
          m0 (server-shared/init-server-env2-metrics)
          m1 (server-shared/record-server-env2-metric m0 (server-shared/auth-src->v1-metric-event auth-n1) pol)
          m2 (server-shared/record-server-env2-metric m1 {:type :rx-v2 :peer-id pub-circle :authenticated? true} pol)
          m3 (server-shared/record-server-env2-metric m2 (server-shared/auth-src->v1-metric-event auth-circle-v2) pol)
          m4 (server-shared/record-server-env2-metric m3 (server-shared/auth-src->v1-metric-event auth-circle-v1) pol)
          sz (server-shared/server-env2-metrics->statusz-map m4)]
      (is (true? (:authenticated? auth-n1)))
      (is (= 1 (:wire-version auth-n1)))
      (is (= 2 (:wire-version auth-circle-v2)))
      (is (nil? (server-shared/auth-src->v1-metric-event auth-circle-v2))
          "v2 auth-src must not emit a duplicate :rx-v1 event")
      (is (= 1 (get sz "env2_pin_persisted_count")))
      (is (= 1 (get sz "env2_unpinned_v1_rx_count")))
      (is (= 1 (get sz "env2_would_reject_downgrade_count"))))))

;; =============================================================================
;; 5. Cross-Repo Hive Retention & Shell Wiring Checks
;; =============================================================================

(deftest ^:fast hive-cross-repo-caller-retained-and-shell-wiring-test
  (testing "Vector 1904 H1-keep: circle/validate-advisory-twin-registry-transition remains live for Hive"
    (is (fn? circle/validate-advisory-twin-registry-transition)))
  #?(:clj
     (testing "Shell wiring: full_node_main.cljs pin-persist parity, H1 post-vnode boot hydrate, H2 HTTP relay v1 observation, async sidecar, and fresh-node boot/send relay cap probes"
       (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
             ln-clj (slurp "src/bitecho/shell/light_node.clj")
             nm-cljs (slurp "src/bitecho/node_main.cljs")
             ln-sh (slurp "src/bitecho/shell/light_node_shared.cljc")
             idx-vnode (.indexOf fn-src "(swap! rt-atom assoc :validator-node vnode)")
             idx-infra-hyd (.lastIndexOf fn-src "(hydrate-env2-shadow-pins-on-boot! (resolve-shadow-pin-policy rt))")]
         (is (not (str/includes? fn-src ":envelope-v2-pin-persist? false"))
             "full_node_main.cljs must resolve :envelope-v2-pin-persist? dynamically rather than hardcoding false")
         (is (str/includes? fn-src "env2-shadow-pins.edn")
             "full_node_main.cljs must wire durable sidecar env2-shadow-pins.edn")
         (is (str/includes? fn-src "atomic-write-file-async!")
             "Lumen 702 L1: periodic shadow-pin persistence must use async atomic-write-file-async!")
         (is (and (pos? idx-vnode) (> idx-infra-hyd idx-vnode))
             "Vector 1905 H1: start-infra-node! must hydrate env2-shadow-pins AFTER attaching :validator-node to rt-atom")
         (is (str/includes? fn-src "auth-src->v1-metric-event")
             "Vector 1905 H2: POST /relay/v1/send must record authenticated :v 1 observations via auth-src->v1-metric-event")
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

;; =============================================================================
;; 6. Wave 39a Hotfix Regression: Live `handle-serve-line!` Without `(:now-ms io)`
;; =============================================================================

(deftest ^:fast handle-serve-line-relay-cap-probe-without-io-now-ms-test
  (testing "Wave 39a hotfix: handle-serve-line! with :probe-relay-env2-cap! non-nil and production io map (NO :now-ms key) never crashes on status or non-status verbs without now_ms"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          identity {:pubkey-hex pub-hex :pubkey pub-hex :privkey-bytes (:private kp)}
          relay-url "https://bitecho.org/relay/v1"
          probe-calls (atom [])
          make-io (fn [resp-box]
                    ;; Mirrors production node_main.cljs / light_node.clj io map: NO :now-ms key!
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
                      :env2-state (env2/init-peer-wire-caps {:emit-v2? true :pin-persist? true})
                      :diagnostics {}}]
      ;; 1. Local-only "status" verb (no "now_ms" in cmd-map): must succeed without crashing AND skip relay probe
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
      ;; 2. Non-status verb lacking "now_ms" ("inbox") with default lexical (now-ms): must not crash and MUST probe once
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
      ;; 3. Optional (:now-ms-fn conn-opts) override is honored when provided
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
