(ns bitecho.wave25b-light-node-shared-test
  "Wave 25B RED-first TDD & generative property tests (`clojure.test.check`) for
   lifting OS-atomic `serve.lock` acquire/release, STUN `probe-stun-srflx!`,
   `run-light-node-cli!`, `dial-validator-oneshot-dc!`, `build-base-storage-telemetry`,
   and `read-verified-disk-cache-blob` into `bitecho.shell.light-node-shared`."
  (:require [bitecho.core.data :as data]
            [bitecho.fressian :as fressian]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (Rule 1: Strict TDD)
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

#?(:clj
   (deftest wave25b-static-northstar-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")]
       (testing "Wave 25B lifted helpers are wired in both shells and no longer duplicate defns"
         (doseq [sym ["dial-validator-oneshot-dc!"
                      "acquire-serve-lock!"
                      "release-serve-lock!"
                      "probe-stun-srflx!"
                      "run-light-node-cli!"
                      "build-one-shot-cmd-map"
                      "parse-light-node-args"
                      "make-client-callbacks"
                      "connect-validators!"
                      "maybe-sync-account-state!"
                      "run-daemon!"
                      "build-light-runtime-ctx"
                      "hydrate-cache-blob!"
                      "query-validator-chain-state!"
                      "fetch-inband-chain-state-quorum!"
                      "query-validator-statusz!"]]
           (let [pat (re-pattern (str "(?m)^\\(defn-?\\s+" (java.util.regex.Pattern/quote sym) "\\b"))]
             (is (not (re-find pat nm)) (str sym " must not be a defn in node_main.cljs"))
             (is (not (re-find pat ln)) (str sym " must not be a defn in shell/light_node.clj")))))

       (testing "both shells wire ln-shared/server-shared lock/stun/cli/oneshot-dc/quorum helpers"
         (let [node-sh (slurp "src/bitecho/shell/node.cljs")
               srv-sh (slurp "src/bitecho/shell/server_shared.cljc")]
           (is (or (str/includes? nm "ln-shared/acquire-serve-lock!")
                   (and (str/includes? nm "node-shell/acquire-node-serve-lock!")
                        (str/includes? node-sh "server-shared/acquire-serve-lock!")
                        (str/includes? srv-sh "defn acquire-serve-lock!")))
               "Missing acquire-serve-lock! wiring in node_main.cljs")
           (is (or (str/includes? nm "ln-shared/release-serve-lock!")
                   (and (str/includes? nm "node-shell/release-node-serve-lock!")
                        (str/includes? node-sh "server-shared/release-serve-lock!")
                        (str/includes? srv-sh "defn release-serve-lock!")))
               "Missing release-serve-lock! wiring in node_main.cljs")
           (is (str/includes? ln "ln-shared/acquire-serve-lock!") "Missing in shell/light_node.clj: ln-shared/acquire-serve-lock!")
           (is (str/includes? ln "ln-shared/release-serve-lock!") "Missing in shell/light_node.clj: ln-shared/release-serve-lock!")
           (doseq [call ["ln-shared/probe-stun-srflx!"
                         "ln-shared/run-light-node-cli!"
                         "ln-shared/dial-validator-oneshot-dc!"
                         "ln-shared/read-verified-disk-cache-blob"
                         "ln-shared/build-base-storage-telemetry"
                         "ln-shared/fetch-inband-chain-state-quorum!"]]
             (is (str/includes? nm call) (str "Missing in node_main.cljs: " call))
             (is (str/includes? ln call) (str "Missing in shell/light_node.clj: " call)))))

       (testing "zero new atoms across light-node shells and shared helper"
         (is (<= (count (re-seq #"\(atom(?![-a-zA-Z0-9_*+!?])" nm)) 2))
         (is (<= (count (re-seq #"\(atom(?![-a-zA-Z0-9_*+!?])" ln)) 8))
         (is (<= (count (re-seq #"\(atom(?![-a-zA-Z0-9_*+!?])" sh)) 18))))))
