(ns bitecho.bip053-pr2-e2ee-peer-rpc-and-shells-test
  "BIP-053 PR 2 Strict TDD tests:
   - End-to-end E2EE session `:peer-rpc-req` / `:peer-rpc-res` dispatch in `light-node/core`
   - Default-deny, policy grant/revoke, pure built-in ops, sandboxed SCI REPL over E2EE
   - Non-termination defense over E2EE session (`M1`)
   - Unsolicited/spoofed `:peer-rpc-res` rejection (`Rule 5`)
   - Open namespaced op (`:mealy/*`) async request + `rpc-respond` round-trip
   - CLI parsing for `rpc`, `repl`, `rpc-policy`, `rpc-respond` (`Rule 6`)"
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.sci-repl]
            [clojure.test :refer [deftest is testing]]))

(defn- make-node
  [seed-byte epoch]
  (let [seed #?(:clj (byte-array 32 (byte seed-byte))
                :cljs (let [a (js/Uint8Array. 32)] (.fill a seed-byte) a))
        kp (crypto/pure-ed25519-keypair seed)
        pk (basalt/bytes->hex (:public kp))
        sk (:private kp)
        st (assoc (hub-pers/init-light-state {:pubkey-hex pk} {:epoch epoch :economy-enabled? false})
                  :finalized-epoch epoch
                  :epoch epoch)]
    {:state st :pk pk :sk sk}))

(defn- deliver-envelopes
  "Unwraps `:net-envelopes` emitted by sender and delivers them via `hub-dispatch/handle-wire-payload` to receiver."
  ([recv-state recv-sk envs]
   (deliver-envelopes recv-state recv-sk envs {:now-ms 1000050}))
  ([recv-state recv-sk envs transport-opts]
   (reduce (fn [{:keys [state net-envelopes stdout-events]} env]
             (let [res (hub-dispatch/handle-wire-payload state (fressian/encode-wire (env2-h/upgrade-env env)) recv-sk transport-opts)]
               {:state (:state res)
                :net-envelopes (into net-envelopes (:net-envelopes res))
                :stdout-events (into stdout-events (:stdout-events res))}))
           {:state recv-state :net-envelopes [] :stdout-events []}
           envs)))

(defn- establish-e2ee-session
  "Establishes an open E2EE session between `alice` and `bob` purely via `hub-dispatch/handle-command` + `core/process-wire-event`."
  [alice bob]
  (let [r-offer (hub-dispatch/handle-command (:state alice) {"cmd" "offer" "to" (:pk bob) "now_ms" 1000000} (:sk alice))
        a1 (:state r-offer)
        sid (get-in r-offer [:response "session_id"])
        d1 (deliver-envelopes (:state bob) (:sk bob) (:net-envelopes r-offer))
        b1 (:state d1)
        r-acc (hub-dispatch/handle-command b1 {"cmd" "accept" "session_id" sid "now_ms" 1000001} (:sk bob))
        b2 (:state r-acc)
        d2 (deliver-envelopes a1 (:sk alice) (:net-envelopes r-acc))
        a2 (:state d2)]
    {:session-id sid
     :alice (assoc alice :state a2)
     :bob (assoc bob :state b2)}))

(deftest e2ee-session-peer-rpc-and-sci-repl-end-to-end-test
  (let [alice0 (make-node 41 100)
        bob0 (make-node 42 100)
        {:keys [session-id alice bob]} (establish-e2ee-session alice0 bob0)]
    (is (string? session-id))
    (is (= "open" (get-in (:state alice) [:sessions session-id :state])))
    (is (= "open" (get-in (:state bob) [:sessions session-id :state])))

    (testing "Default-deny: unauthorized peer-RPC returns sealed denied response and zero chat inbox pollution"
      (let [r-send (hub-dispatch/handle-command (:state alice)
                                                {"cmd" "rpc"
                                                 "session_id" session-id
                                                 "op" "status"
                                                 "req_id" "req-deny-1"
                                                 "now_ms" 1000010}
                                                (:sk alice))
            _ (is (true? (get-in r-send [:response "ok"])))
            _ (is (= "req-deny-1" (get-in r-send [:response "req_id"])))
            b-deliv (deliver-envelopes (:state bob) (:sk bob) (:net-envelopes r-send))
            _ (is (empty? (:inbox (:state b-deliv))) "Peer-RPC must not pollute chat inbox")
            _ (is (some #(= "peer-rpc-denied" (get % "event")) (:stdout-events b-deliv)))
            a-deliv (deliver-envelopes (:state r-send) (:sk alice) (:net-envelopes b-deliv))
            rpc-res-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a-deliv))]
        (is (some? rpc-res-evt))
        (is (= "req-deny-1" (get rpc-res-evt "req_id")))
        (is (false? (get rpc-res-evt "ok")))
        (is (= "peer-rpc-op-denied" (get rpc-res-evt "error")))
        (is (empty? (:inbox (:state a-deliv))) "Peer-RPC response must not pollute chat inbox")))

    (testing "Policy grant + pure :status + sandboxed :sci-eval + M1 non-termination + revoke over E2EE"
      (let [b-grant (hub-dispatch/handle-command (:state bob)
                                                 {"cmd" "rpc-policy"
                                                  "peer" (:pk alice)
                                                  "allow" "status,sci-eval,mealy/spawn"
                                                  "tier" "readonly"
                                                  "now_ms" 1000020}
                                                 (:sk bob))
            _ (is (true? (get-in b-grant [:response "ok"])))
            ;; 1. Pure built-in :status
            r-stat (hub-dispatch/handle-command (:state alice)
                                                {"cmd" "rpc"
                                                 "session_id" session-id
                                                 "op" "status"
                                                 "req_id" "req-status-1"
                                                 "now_ms" 1000030}
                                                (:sk alice))
            b1 (deliver-envelopes (:state b-grant) (:sk bob) (:net-envelopes r-stat))
            a1 (deliver-envelopes (:state r-stat) (:sk alice) (:net-envelopes b1))
            stat-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a1))
            _ (is (true? (get stat-evt "ok")))
            _ (is (= 100 (get-in stat-evt ["result" :finalized-epoch])))

            ;; 2. Sandboxed SCI REPL over E2EE
            r-repl (hub-dispatch/handle-command (:state a1)
                                                {"cmd" "repl"
                                                 "session_id" session-id
                                                 "expr" "(+ 23 (repl/epoch))"
                                                 "req_id" "req-repl-1"
                                                 "now_ms" 1000040}
                                                (:sk alice))
            b2 (deliver-envelopes (:state b1) (:sk bob) (:net-envelopes r-repl))
            a2 (deliver-envelopes (:state r-repl) (:sk alice) (:net-envelopes b2))
            repl-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a2))
            _ (is (true? (get repl-evt "ok")))
            _ (is (= 123 (get repl-evt "result")))

            ;; 3. M1 non-terminating expr over E2EE rejected immediately without wedging bob
            r-loop (hub-dispatch/handle-command (:state a2)
                                                {"cmd" "repl"
                                                 "session_id" session-id
                                                 "expr" "(dotimes [i 1000000000] i)"
                                                 "req_id" "req-loop-1"
                                                 "now_ms" 1000050}
                                                (:sk alice))
            b3 (deliver-envelopes (:state b2) (:sk bob) (:net-envelopes r-loop))
            a3 (deliver-envelopes (:state r-loop) (:sk alice) (:net-envelopes b3))
            loop-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a3))
            _ (is (false? (get loop-evt "ok")))
            _ (is (= "sci-eval-forbidden-symbol" (get loop-evt "error")))

            ;; 4. Open namespaced op (:mealy/spawn) emits peer-rpc-exec-request & completes via rpc-respond
            r-mealy (hub-dispatch/handle-command (:state a3)
                                                 {"cmd" "rpc"
                                                  "session_id" session-id
                                                  "op" "mealy/spawn"
                                                  "payload" "{:agent \"demo\"}"
                                                  "req_id" "req-mealy-1"
                                                  "now_ms" 1000060}
                                                 (:sk alice))
            b4 (deliver-envelopes (:state b3) (:sk bob) (:net-envelopes r-mealy))
            exec-evt (some #(when (= "peer-rpc-exec-request" (get % "event")) %) (:stdout-events b4))
            _ (is (some? exec-evt))
            _ (is (= "mealy/spawn" (get exec-evt "op")))
            b-resp (hub-dispatch/handle-command (:state b4)
                                                {"cmd" "rpc-respond"
                                                 "session_id" session-id
                                                 "req_id" "req-mealy-1"
                                                 "op" "mealy/spawn"
                                                 "ok" true
                                                 "result" {:spawned true :agent "demo"}
                                                 "now_ms" 1000065}
                                                (:sk bob))
            a4 (deliver-envelopes (:state r-mealy) (:sk alice) (:net-envelopes b-resp))
            mealy-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a4))
            _ (is (true? (get mealy-evt "ok")))
            _ (is (= {:spawned true :agent "demo"} (get mealy-evt "result")))

            ;; 5. Revoke grant -> subsequent RPC denied
            b-rev (hub-dispatch/handle-command (:state b-resp)
                                               {"cmd" "rpc-policy"
                                                "peer" (:pk alice)
                                                "revoke" true}
                                               (:sk bob))
            r-after (hub-dispatch/handle-command (:state a4)
                                                 {"cmd" "rpc"
                                                  "session_id" session-id
                                                  "op" "status"
                                                  "req_id" "req-after-revoke"
                                                  "now_ms" 1000070}
                                                 (:sk alice))
            b5 (deliver-envelopes (:state b-rev) (:sk bob) (:net-envelopes r-after))
            a5 (deliver-envelopes (:state r-after) (:sk alice) (:net-envelopes b5))
            rev-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a5))]
        (is (false? (get rev-evt "ok")))
        (is (= "peer-rpc-op-denied" (get rev-evt "error")))))

    (testing "Rule 5: unsolicited :peer-rpc-res is dropped with diagnostic counter"
      (let [unsol (hub-dispatch/handle-command (:state bob)
                                               {"cmd" "rpc-respond"
                                                "session_id" session-id
                                                "req_id" "req-never-sent"
                                                "op" "status"
                                                "ok" true
                                                "result" {:spoofed true}
                                                "now_ms" 1000080}
                                               (:sk bob))
            a-unsol (deliver-envelopes (:state alice) (:sk alice) (:net-envelopes unsol))]
        (is (= 1 (get-in (:state a-unsol) [:diagnostics :peer-rpc-unsolicited-response])))
        (is (nil? (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a-unsol))))))

    (testing "H1 regression: receiver uses trusted clock (prevents grant expiry bypass & stale-ts bypass)"
      (let [b-ttl (hub-dispatch/handle-command (:state bob)
                                               {"cmd" "rpc-policy"
                                                "peer" (:pk alice)
                                                "allow" "status"
                                                "ttl_ms" 1000
                                                "now_ms" 1000000}
                                               (:sk bob))
            r-exp (hub-dispatch/handle-command (:state alice)
                                               {"cmd" "rpc"
                                                "session_id" session-id
                                                "op" "status"
                                                "req_id" "req-exp-bypass"
                                                "now_ms" 1000500}
                                               (:sk alice))
            ;; Receiver clock is 999999999 (well past expires-at-ms 1001000) despite peer stamping 1000500!
            b-exp (deliver-envelopes (:state b-ttl) (:sk bob) (:net-envelopes r-exp) {:now-ms 999999999})
            a-exp (deliver-envelopes (:state r-exp) (:sk alice) (:net-envelopes b-exp) {:now-ms 1000510})
            exp-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a-exp))
            ;; Legacy wall-clock stale timestamp (peer without epoch) on a non-expiring grant
            b-no-ttl (hub-dispatch/handle-command (:state b-exp)
                                                  {"cmd" "rpc-policy"
                                                   "peer" (:pk alice)
                                                   "allow" "status"
                                                   "now_ms" 1000000}
                                                  (:sk bob))
            a-legacy (assoc (:state a-exp) :epoch 0 :finalized-epoch 0)
            r-stale (hub-dispatch/handle-command a-legacy
                                                 {"cmd" "rpc"
                                                  "session_id" session-id
                                                  "op" "status"
                                                  "req_id" "req-stale-ts"
                                                  "now_ms" 1000000}
                                                 (:sk alice))
            b-stale (deliver-envelopes (:state b-no-ttl) (:sk bob) (:net-envelopes r-stale) {:now-ms 2000000})
            a-stale (deliver-envelopes (:state r-stale) (:sk alice) (:net-envelopes b-stale) {:now-ms 1000010})
            stale-evt (some #(when (= "peer-rpc-response" (get % "event")) %) (:stdout-events a-stale))]
        (is (false? (get exp-evt "ok")))
        (is (= "peer-rpc-grant-expired" (get exp-evt "error")))
        (is (false? (get stale-evt "ok")))
        (is (= "peer-rpc-stale-timestamp" (get stale-evt "error")))))

    (testing "H1 regression: CLI rpc-policy without explicit now_ms uses real wall-clock (not 1970-01-01)"
      (let [b-cli (hub-dispatch/handle-command (:state bob)
                                               {"cmd" "rpc-policy"
                                                "peer" (:pk alice)
                                                "allow" "status"
                                                "ttl_ms" 900000}
                                               (:sk bob))
            exp-ms (get-in (:state b-cli) [:peer-rpc-state :policy :peers (:pk alice) :expires-at-ms])]
        (is (integer? exp-ms))
        (is (> exp-ms 1700000000000))))))

(deftest bip053-cli-verb-parsing-test
  (testing "rpc, repl, rpc-policy, and rpc-respond parse cleanly via light-node/cli"
    (let [p-rpc (cli/parse-cli-command ["rpc" "--peer" "nexus" "--op" "status" "--payload" "{:verbose true}"])
          p-repl (cli/parse-cli-command ["repl" "--session-id" "s-1" "--expr" "(repl/epoch)"])
          p-pol (cli/parse-cli-command ["rpc-policy" "--peer" "aa11" "--allow" "status,sci-eval" "--tier" "readonly"])
          p-rev (cli/parse-cli-command ["rpc-policy" "--peer" "aa11" "--revoke"])]
      (is (= "rpc" (get-in p-rpc [:cmd-map "cmd"])))
      (is (= "nexus" (get-in p-rpc [:cmd-map "peer"])))
      (is (= "status" (get-in p-rpc [:cmd-map "op"])))
      (is (= "repl" (get-in p-repl [:cmd-map "cmd"])))
      (is (= "(repl/epoch)" (get-in p-repl [:cmd-map "expr"])))
      (is (= "rpc-policy" (get-in p-pol [:cmd-map "cmd"])))
      (is (= "status,sci-eval" (get-in p-pol [:cmd-map "allow"])))
      (is (= "readonly" (get-in p-pol [:cmd-map "tier"])))
      (is (true? (get-in p-rev [:cmd-map "revoke"])))))

  (testing "Structured :devops-admin argv builder uses fixed binary paths and rejects shell injection"
    (let [ok-svc (peer-rpc/build-devops-admin-argv {:verb :service-restart
                                                    :service "bitecho-infra"
                                                    :idempotency-key "idem-1"})
          ok-em (peer-rpc/build-devops-admin-argv {:verb :gentoo-emerge-check
                                                   :idempotency-key "idem-2"})
          bad-inj (peer-rpc/build-devops-admin-argv {:verb :service-restart
                                                     :service "bitecho-infra; rm -rf /"
                                                     :idempotency-key "idem-3"})]
      (is (true? (:ok? ok-svc)))
      (is (= "/sbin/rc-service" (:bin ok-svc)))
      (is (= ["bitecho-infra" "restart"] (:argv ok-svc)))
      (is (true? (:ok? ok-em)))
      (is (= "/usr/bin/emerge" (:bin ok-em)))
      (is (false? (:ok? bad-inj)))
      (is (= :devops-admin-service-not-allowed (:error bad-inj))))))
