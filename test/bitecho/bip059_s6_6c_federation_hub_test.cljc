(ns bitecho.bip059-s6-6c-federation-hub-test
  (:require [bitecho.hub.airgap :as hub-airgap]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.light-node.core :as light-core]
            [clojure.test :refer [deftest is testing]]))

(deftest ^:fast hub-federation-fail-closed-callbacks-test
  (testing "direct hub/federation calls fail closed without core callbacks"
    (let [mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                  (hub-fed/register-subnet-instance "sub-a" {:subnet-id "sub-a"}))
          wire-res (hub-fed/route-multiplexed-envelope mux {:subnet-id "sub-a"} nil)
          cmd-res (hub-fed/dispatch-multiplexed-command mux "sub-a" {"cmd" "status"} nil)
          unroutable (hub-fed/route-multiplexed-envelope mux {:subnet-id "missing"} nil)]
      (is (= :missing-handle-wire-payload-fn (-> wire-res :stdout-events first (get "reason"))))
      (is (false? (get-in cmd-res [:response "ok"])))
      (is (= "missing-handle-command-fn" (get-in cmd-res [:response "error"])))
      (is (= 1 (get-in unroutable [:mux :diagnostics :unroutable-dropped])))
      (is (= {:ok? false :error :missing-demo-callbacks}
             (hub-fed/run-zero-burn-team-subnet-demo)))
      (is (= {:ok? false :error :missing-init-light-state-fn}
             (hub-fed/run-two-domain-federation-demo)))
      (is (= {:ok? false :error :missing-demo-callbacks}
             (hub-fed/run-three-way-p2p-broadcast-demo "chat/test"))))))

(deftest ^:fast hub-federation-shim-parity-and-diag-bump-test
  (testing "core shims delegate cleanly to hub/federation and bump :subnet-mismatch-dropped"
    (let [mux (-> (light-core/init-multi-subnet-multiplexer {})
                  (light-core/register-subnet-instance "sub-a" {:subnet-id "sub-a" :diagnostics {:subnet-mismatch-dropped 1}}))
          fake-wire (fn [st _ _]
                      {:state (assoc-in st [:diagnostics :subnet-mismatch-dropped] 4)
                       :net-envelopes []
                       :stdout-events []})
          routed (hub-fed/route-multiplexed-envelope mux {:subnet-id "sub-a"} nil
                                                     {:handle-wire-payload fake-wire})]
      (is (= 3 (get-in routed [:mux :diagnostics :subnet-mismatch-dropped])))
      (is (identical? hub-fed/init-multi-subnet-multiplexer light-core/init-multi-subnet-multiplexer))
      (is (identical? hub-fed/parse-bootstrap-descriptor-pure light-core/parse-bootstrap-descriptor-pure))
      (is (identical? hub-fed/anchor-dashboard-view light-core/anchor-dashboard-view)))))

(deftest ^:fast hub-airgap-exec-export-send-nil-env-guard-test
  (testing "Prism 160 L2: exec-export-send tolerates empty :net-envelopes without throwing"
    (let [res (hub-airgap/exec-export-send
               {}
               {"cmd" "export-send"}
               nil
               {:exec-send (fn [st _ _]
                             {:state st
                              :response {"ok" true}
                              :net-envelopes []
                              :stdout-events []})})]
      (is (true? (get-in res [:response "ok"])))
      (is (not (contains? (:response res) "envelope_hex"))))))
