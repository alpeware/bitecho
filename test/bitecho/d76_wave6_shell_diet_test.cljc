(ns bitecho.d76-wave6-shell-diet-test
  "Unification IV Wave 6 §B (§A4 Shell Diet) — Generative & Contract Verification
   Suite for shared pure `.cljc` light-node argument parsing (`bitecho.light-node.args`)
   and shared runtime lifecycle helpers (`bitecho.light-node.runtime`)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.core.infra :as core-infra]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.sync.core :as sync-core]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (str/lower-case (fressian/bytes->hex (:public kp)))]
    {:pubkey-hex pk :pubkey pk :privkey-bytes (:private kp)}))

(deftest prop-wave6-args-parsing-invariants-test
  (testing "Generative (Rule 1): parse-light-node-args preserves mode, ports, transport, and CSV pubkey sets deterministically"
    (let [res (tc/quick-check
               40
               (prop/for-all [port (gen/choose 1024 65000)
                              skew (gen/choose 1 120)
                              tr (gen/elements ["udp" "tcp" "connect"])
                              mode-spec (gen/elements [["serve" :serve]
                                                       ["get" :one-shot]
                                                       ["ctl" :ctl]
                                                       ["wait" :wait-event "--events-out" "/tmp/w6.jsonl"]
                                                       ["help" :help]
                                                       ["mcp" :mcp]])]
                             (let [[mode-verb expected-mode & extra] mode-spec
                                   args (into [mode-verb "--control-port" (str port) "--max-epoch-skew" (str skew)
                                               "--transport" tr "--relay-url" "https://ns1.bitecho.org/relay/v1"
                                               "--trusted-directory-pubkeys" "none"]
                                              extra)
                                   parsed (light-args/parse-light-node-args
                                           args
                                           {:getenv (constantly nil)
                                            :default-state-dir "/tmp/test-ln"
                                            :default-verb "get"})]
                               (and (= expected-mode (:mode parsed))
                                    (= port (:control-port parsed))
                                    (= skew (:max-epoch-skew parsed))
                                    (= (keyword tr) (:transport parsed))
                                    (= "https://ns1.bitecho.org" (:relay-url parsed))
                                    (= #{} (:trusted-directory-pubkeys parsed))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-wave6-runtime-startup-hydration-and-classification-test
  (testing "Generative (Rule 1): hydrate-startup-state initializes fresh or loaded state cleanly and emits startup-security-flags"
    (let [res (tc/quick-check
               25
               (prop/for-all [seed (gen/choose 1 500)
                              skew (gen/choose 5 60)
                              auto? gen/boolean]
                             (let [ident (make-id (str "w6-hyd-" seed))
                                   boot {:domain "bitecho.org"
                                         :economy-enabled? true
                                         :burn-floor 100
                                         :min-signaling-burn 100
                                         :nodes {:ns1 {:ip "127.0.0.1" :port 5000}}}
                                   opts {:subnet-id "devnet.bitecho.org"
                                         :autonomous? auto?
                                         :max-epoch-skew skew}
                                   fresh (light-rt/hydrate-startup-state nil ident boot opts)
                                   reloaded (light-rt/hydrate-startup-state (:state fresh) ident boot opts)]
                               (and (true? (:ok? fresh))
                                    (true? (:ok? reloaded))
                                    (= "devnet.bitecho.org" (get-in fresh [:state :subnet-id]))
                                    (= skew (get-in fresh [:state :max-epoch-skew]))
                                    (= auto? (get-in fresh [:state :autonomous?]))
                                    (= "startup-security-flags" (get-in fresh [:security-flags-event "event"]))
                                    (= "devnet.bitecho.org" (get-in reloaded [:state :subnet-id]))))))]
      (is (:pass? res) (pr-str res))))
  (testing "classify-command-execution routes shuttle, sync, poll, stage-c, storage-put, and artifact-put consistently"
    (let [c-store-net (light-rt/classify-command-execution "storage-put" {"cmd" "storage-put"} {} "https://ns1.bitecho.org")
          c-store-loc (light-rt/classify-command-execution "storage-put" {"cmd" "storage-put" "local_only" true} {} "https://ns1.bitecho.org")
          c-shuttle (light-rt/classify-command-execution "export-offer" {"cmd" "export-offer"} {:auto-sync? true} "https://ns1.bitecho.org")
          c-stage-c (light-rt/classify-command-execution "backup-put" {"cmd" "backup-put"} {} "https://ns1.bitecho.org")]
      (is (true? (:storage-put-net? c-store-net)))
      (is (false? (:storage-put-net? c-store-loc)))
      (is (true? (:shuttle-verb? c-shuttle)))
      (is (false? (:sync-wanted? c-shuttle)))
      (is (true? (:stage-c-verb? c-stage-c))))))

(deftest prop-wave6-runtime-p2p-and-routing-test
  (testing "filter-p2p-candidates drops proxy-connect candidates when no proxy-url and normalizes https relay URLs"
    (let [cands ["tcp://1.2.3.4:5011"
                 "connect://node1.ingress.bitecho.org:443"
                 "https://ns1.bitecho.org:443/relay/v1"]
          no-proxy (light-rt/filter-p2p-candidates cands nil nil)
          with-proxy (light-rt/filter-p2p-candidates cands nil "http://proxy:8080")]
      (is (= 2 (count no-proxy)))
      (is (= 3 (count with-proxy)))
      (is (= "https://ns1.bitecho.org:443"
             (light-rt/normalize-p2p-https-relay-url {:host "ns1.bitecho.org" :port 443 :transport :https})))))
  (testing "plan-net-envelope-route selects direct P2P > ingress peer > mesh > relay fallback deterministically"
    (let [peer-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          env {:to peer-pk :type :sealed}
          r-p2p (light-rt/plan-net-envelope-route env {peer-pk {:send-fn :p2p}} {} {} nil)
          r-ing (light-rt/plan-net-envelope-route env {} {peer-pk {:send-fn :ing}} {} nil)
          r-mesh (light-rt/plan-net-envelope-route env {} {} {:ns1 {:send-fn :mesh}} nil)
          r-relay (light-rt/plan-net-envelope-route env {} {} {} "https://ns1.bitecho.org")]
      (is (= :p2p (:route r-p2p)))
      (is (= :ingress (:route r-ing)))
      (is (= :mesh (:route r-mesh)))
      (is (= :relay (:route r-relay))))))

(deftest wave6-shared-shell-orchestrators-and-stale-gen-test
  (testing "Rule 1 + Rule 4 + Rule 5: make-p2p-on-close-fn ignores stale generations with counted :ignored-stale diagnostic"
    (let [ident (make-id "w6-stale-p2p")
          st0 (hub-pers/init-light-state ident {:subnet-id "devnet.bitecho.org"})
          state-atom (atom st0)
          peer-pk (:pubkey-hex (make-id "w6-peer"))
          p2p-peers-atom (atom {peer-pk {:generation 3 :session-id "s-1"}})
          stale-gen (atom 1)
          stale-fired (atom false)
          cur-gen (atom 3)
          cur-fired (atom false)
          stale-close (ln-shared/make-p2p-on-close-fn
                       state-atom p2p-peers-atom peer-pk "s-1" (:privkey-bytes ident)
                       nil stale-gen stale-fired nil nil)
          cur-close (ln-shared/make-p2p-on-close-fn
                     state-atom p2p-peers-atom peer-pk "s-1" (:privkey-bytes ident)
                     nil cur-gen cur-fired nil nil)]
      (stale-close {:type :on-close})
      (is (= 1 (get-in @state-atom [:diagnostics :ignored-stale])))
      (is (contains? @p2p-peers-atom peer-pk) "stale close must not evict current generation peer")
      (cur-close {:type :on-close})
      (is (not (contains? @p2p-peers-atom peer-pk)) "current generation close evicts peer")))

  (testing "Rule 1 + Failure Injection: run-auto-sync-tick! updates sync state and emits auto-sync-failed on failure"
    (let [ident (make-id "w6-sync")
          st0 (hub-pers/init-light-state ident {:subnet-id "devnet.bitecho.org"})
          state-atom (atom st0)
          sync-atom (atom (sync-core/init-sync-state {:interval-ms 1000 :stall-threshold-ms 60000}))
          conn-atom (atom {:phase :connected :generation 1})
          conn-events (atom [])
          emitted (atom [])
          res (ln-shared/run-auto-sync-tick!
               state-atom {} ident nil
               {:conn-atom conn-atom :event-out #(swap! emitted conj %) :now-ms-fn (constantly 5000)}
               sync-atom
               {:sync-account! (fn [_ _ _ _ _ on-res] (on-res {:ok? false :error "injected-timeout"}))
                :apply-conn-event! (fn [_ ev _] (swap! conn-events conj ev))
                :sync-conn-diagnostics! (fn [_ _] nil)
                :save-state-async! (fn [_ _] nil)})]
      (is (false? (:ok? res)))
      (is (= "injected-timeout" (:auto-sync-last-error @state-atom)))
      (is (= :auto-sync-failed (:type (first @conn-events))))))

  (testing "ln-shared/route-net-envelope! routes direct P2P and falls back to mesh on failure"
    (let [peer-pk (:pubkey-hex (make-id "w6-route-peer"))
          p2p-peers (atom {peer-pk {:send-fn (fn [_] false)}})
          mesh-sent (atom 0)
          out (ln-shared/route-net-envelope!
               {:p2p-direct? true :p2p-peer peer-pk :p2p-session-id "s-r"}
               (fn [_] (swap! mesh-sent inc) true)
               p2p-peers (atom {}) nil nil)]
      (is (true? (:mesh-submitted? out)))
      (is (false? (:p2p-direct? out)))
      (is (= 1 @mesh-sent))))

  (testing "core-infra/hydrate-infra-subnet-instance & build-infra-state-root-specs build valid infra runtime structures"
    (let [ident (make-id "w6-infra")
          hyd (core-infra/hydrate-infra-subnet-instance
               {:cluster {:nodes {:ns1 {:pubkey (:pubkey-hex ident)}}}}
               :ns1 (:pubkey-hex ident) nil)
          specs (core-infra/build-infra-state-root-specs
                 {:max-waiters 64 :max-agent-conns 128 :max-chunk-handlers 32 :max-smtp-line-bytes 4096}
                 {})]
      (is (= #{:ns1} (:all-nodes hyd)))
      (is (some? (:instance hyd)))
      (is (= 7 (count specs)))
      (is (= :shell/http-waiters (:registry/name (first specs)))))))

(deftest wave6-b-m1-m2-l3-regression-test
  (testing "Axiom M1 + L3: run-one-shot! executes :execute-planned-effects! unconditionally for directory-register (even with nil relay) and emits committed outcome"
    (let [ident (make-id "w6-m1-oneshot")
          emitted (atom [])
          planned-calls (atom [])
          res (ln-shared/run-one-shot!
               {:state-dir "/tmp/w6-m1"
                :cmd-map {"cmd" "directory-register" "nickname" "alice" "domain" "bitecho.org"}}
               {:emit! #(swap! emitted conj %)
                :emit-stderr! (fn [_] nil)
                :finish-exit! (fn [r _] r)
                :try-delegate! (fn [_ _ _ on-done] (on-done nil))
                :state-file-path (fn [_] nil)
                :load-identity! (fn [_ _] ident)
                :load-bootstrap! (fn [_ on-done] (on-done {:ok? true :descriptor {:nodes {}}}))
                :load-state! (fn [_ _] nil)
                :on-subnet-blocked! (fn [_] nil)
                :apply-startup-diagnostics! (fn [st _] st)
                :save-state! (fn [_ _] nil)
                :make-state-atom atom
                :resolve-relay-url (fn [_ _] nil)
                :enrich-artifact-cmd-map (fn [_ m _] m)
                :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                :execute-planned-effects! (fn [_sa verb _m _r rurl on-done]
                                            (swap! planned-calls conj {:verb verb :relay-url rurl})
                                            (on-done {:response {"ok" false "error" "no-relay-configured"}
                                                      :net-envelopes []}))})]
      (is (= [{:verb "directory-register" :relay-url nil}] @planned-calls))
      (is (false? (get res "ok")))
      (is (= "no-relay-configured" (get res "error")))
      (is (= res (last @emitted)))))

  (testing "Axiom L3: handle-serve-line! invokes :execute-planned-effects! even when art-relay is nil"
    (let [ident (make-id "w6-l3-serve")
          st0 (hub-pers/init-light-state ident {:subnet-id "devnet.bitecho.org"})
          state-atom (atom st0)
          conn-atom (atom {:phase :disconnected :generation 0})
          planned-calls (atom [])
          resp (ln-shared/handle-serve-line!
                {"cmd" "directory-register" "nickname" "alice" "domain" "bitecho.org"}
                {:state-atom state-atom :conn-atom conn-atom :identity ident :bootstrap {} :conn-opts {}}
                {:emit! (fn [_] nil)
                 :parse-json (fn [_] nil)
                 :resolve-relay-url (fn [_ _] nil)
                 :enrich-artifact-cmd-map (fn [_ m _] m)
                 :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                 :execute-planned-effects! (fn [_sa verb _m _r rurl on-done]
                                             (swap! planned-calls conj {:verb verb :relay-url rurl})
                                             (on-done {:response {"ok" false "error" "directory-post-failed"}
                                                       :net-envelopes []}))
                 :connection-live? (fn [_ _] false)
                 :sync-conn-diagnostics! (fn [_ _] nil)
                 :save-state-async! (fn [_ _] nil)})]
      (is (= [{:verb "directory-register" :relay-url nil}] @planned-calls))
      (is (false? (get resp "ok")))
      (is (= "directory-post-failed" (get resp "error")))))

  (testing "Axiom M2: maybe-auto-restore-corrupt-state! handles no-relay, backup-not-found, and restored branches with counted diagnostics"
    (let [diags1 (atom [])
          sa1 (atom {:pending-corrupt-auto-restore? true :diagnostics {}})
          _ (ln-shared/maybe-auto-restore-corrupt-state!
             sa1 {} {}
             {:emit-stderr-diagnose! #(swap! diags1 conj %)
              :backup-restore! (fn [_ _] (throw (ex-info "should-not-call" {})))})
          diags2 (atom [])
          sa2 (atom {:pending-corrupt-auto-restore? true :diagnostics {}})
          _ (ln-shared/maybe-auto-restore-corrupt-state!
             sa2 {:domain "bitecho.org"} {}
             {:emit-stderr-diagnose! #(swap! diags2 conj %)
              :backup-restore! (fn [_ on-res] (on-res {:ok? false :response {"error" "backup-not-found"}}))})
          diags3 (atom [])
          saved3 (atom 0)
          sa3 (atom {:pending-corrupt-auto-restore? true :diagnostics {}})
          _ (ln-shared/maybe-auto-restore-corrupt-state!
             sa3 {:domain "bitecho.org"} {}
             {:emit-stderr-diagnose! #(swap! diags3 conj %)
              :save-state-async! (fn [_] (swap! saved3 inc))
              :backup-restore! (fn [_ on-res] (on-res {:ok? true :response {"cid" "abc123"}}))})]
      (is (not (contains? @sa1 :pending-corrupt-auto-restore?)))
      (is (= 1 (get-in @sa1 [:diagnostics :local-state-corrupt-auto-restore-failed])))
      (is (= :local-state-corrupt-auto-restore-failed (:reason (first @diags1))))
      (is (not (contains? @sa2 :pending-corrupt-auto-restore?)))
      (is (= 1 (get-in @sa2 [:diagnostics :local-state-corrupt-no-backup])))
      (is (= :local-state-corrupt-no-backup (:reason (first @diags2))))
      (is (not (contains? @sa3 :pending-corrupt-auto-restore?)))
      (is (= 1 (get-in @sa3 [:diagnostics :local-state-corrupt-auto-restored])))
      (is (= 1 @saved3))
      (is (= :local-state-corrupt-auto-restored (:reason (first @diags3)))))))
