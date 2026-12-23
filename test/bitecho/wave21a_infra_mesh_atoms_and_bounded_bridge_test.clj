(ns bitecho.wave21a-infra-mesh-atoms-and-bounded-bridge-test
  "Wave 21A (Northstar S4/S6): RED-first `test.check` generative invariants & static
   ratchets for:
   1. Wave 20A L1 fix: bounded `<= 1024` FIFO `:sent-msg-ids` in `shell/mesh.clj`
      `forward-relay-agent-effect!` (both reducer-managed conns and legacy IAtom conns)
      and clean reconnect reset in `shell/http.clj` colocated bridge.
   2. `dev/bitecho/sim/vopr.clj` stale `bitecho.light-node.core` require cleanup.
   3. Single-authority atom collapse in `shell/infra.clj` (`27 -> <= 6`) and
      `shell/mesh.clj` (`24 -> <= 8`) via `bitecho.shell.server-shared/make-atom-cursor`."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.fressian :as fressian]
            [bitecho.shell.mesh :as mesh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest prop-forward-relay-agent-effect-bounds-sent-msg-ids
  (testing "forward-relay-agent-effect! enforces <= 1024 cap on both reducer-managed and legacy IAtom :sent-msg-ids"
    (let [res (tc/quick-check
               15
               (prop/for-all [n-msgs (gen/choose 1030 1120)
                              legacy-atom? gen/boolean]
                             (let [pk "peer-test-1"
                                   delivered (volatile! 0)
                                   init-conn (if legacy-atom?
                                               {:channel-id 0
                                                :on-message (fn [_] (vswap! delivered inc))
                                                :node nil
                                                :generation 1
                                                :sent-msg-ids (atom #{})}
                                               (assoc (core-mesh/init-mesh-conn-state {:generation 1 :channel-id 0})
                                                      :phase :open
                                                      :ok? true
                                                      :on-message (fn [_] (vswap! delivered inc))))
                                   agent-conns (atom {pk init-conn})]
                               (doseq [i (range n-msgs)]
                                 (let [mid (str "msg-" i)]
                                   (mesh/forward-relay-agent-effect!
                                    agent-conns
                                    {:effect :forward-to-agents
                                     :wire-bytes (fressian/encode-wire {:type :dm :msg-id mid :text (str "wire-" i)})
                                     :msg-id mid
                                     :envelope-id mid
                                     :recipient pk
                                     :broadcast? false})))
                               (let [conn (get @agent-conns pk)
                                     sent-set (core-mesh/conn-sent-msg-ids conn)]
                                 (and (= n-msgs @delivered)
                                      (<= (count sent-set) 1024)
                                      (contains? sent-set (str "msg-" (dec n-msgs)))
                                      (not (contains? sent-set "msg-0")))))))]
      (is (:pass? res) (pr-str res)))))

(deftest vopr-no-stale-light-node-core-require-test
  (testing "dev/bitecho/sim/vopr.clj and dev/bitecho/experiments/runner.clj no longer require deleted bitecho.light-node.core"
    (let [vopr-src (slurp "dev/bitecho/sim/vopr.clj")
          runner-src (slurp "dev/bitecho/experiments/runner.clj")]
      (is (not (str/includes? vopr-src "bitecho.light-node.core"))
          "dev/bitecho/sim/vopr.clj must not require deleted bitecho.light-node.core")
      (is (str/includes? vopr-src "bitecho.hub.persistence"))
      (is (str/includes? vopr-src "bitecho.hub.ops"))
      (is (not (str/includes? runner-src "bitecho.light-node.core"))
          "dev/bitecho/experiments/runner.clj must not require deleted bitecho.light-node.core")
      (is (str/includes? runner-src "bitecho.hub.persistence"))
      (is (str/includes? runner-src "bitecho.hub.dispatch")))))

(deftest wave21a-shell-atom-collapse-and-bounded-bridge-ratchet-test
  (let [infra-src (slurp "src/bitecho/shell/infra.clj")
        mesh-src (slurp "src/bitecho/shell/mesh.clj")
        http-src (slurp "src/bitecho/shell/http.clj")
        infra-atoms (count (re-seq #"\(atom\b" infra-src))
        mesh-atoms (count (re-seq #"\(atom\b" mesh-src))
        http-atoms (count (re-seq #"\(atom\b" http-src))]
    (testing "shell/infra.clj collapses standalone atoms from 27 -> 3 and drains coalesced snapshot writes inline"
      (is (<= infra-atoms 3)
          (str "Expected <= 3 (atom ...) in shell/infra.clj, got " infra-atoms))
      (is (str/includes? infra-src "(recur next-write)")
          "schedule-async-pointers-save! must drain coalesced :write-snapshot effects inline instead of re-entering :request-write"))
    (testing "shell/mesh.clj collapses standalone atoms from 24 -> 5"
      (is (<= mesh-atoms 5)
          (str "Expected <= 5 (atom ...) in shell/mesh.clj, got " mesh-atoms)))
    (testing "shell/http.clj stays <= 4 atoms and no longer passes an unbounded IAtom :sent-msg-ids on colocated bridge"
      (is (<= http-atoms 4)
          (str "Expected <= 4 (atom ...) in shell/http.clj, got " http-atoms))
      (is (not (str/includes? http-src "bridge-sent-msg-ids"))
          "shell/http.clj must register colocated bridge with pure core-mesh/init-mesh-conn-state (bounded + reset on reconnect)"))))
