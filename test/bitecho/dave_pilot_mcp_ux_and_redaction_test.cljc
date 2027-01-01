(ns bitecho.dave-pilot-mcp-ux-and-redaction-test
  (:require    [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch] [bitecho.hub.persistence :as hub-pers] [bitecho.hub.sync :as hub-sync]
               [bitecho.light-node.mcp :as mcp]
               [clojure.string :as str]
               [clojure.test :refer [deftest is testing]]
               [clojure.test.check :as tc]
               #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
                  :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop]))

(defn- make-test-state []
  (let [st (hub-pers/init-light-state
            {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
            {:subnet-id "devnet.bitecho.org"})]
    (assoc st
           :events-out "/home/nexus/.bitecho/seats/dave/events.jsonl"
           :lan-ip "192.168.1.42"
           :mdns-hostname "nexus-host.local"
           :default-p2p-candidates ["udp://192.168.1.42:5011" "tcp://192.168.1.42:5011"])))

(defspec ^{:doc "BUG-INBOX-SINCE-SEQ-FILTER: generative invariants for since_seq filtering across broadcasts and 1:1 messages"}
  prop-inbox-since-seq-filter-invariants-test
  50
  (let [gen-seqs (gen/vector (gen/choose 1 5000) 0 25)]
    (prop/for-all [bseqs gen-seqs
                   mseqs gen-seqs
                   cutoff (gen/choose 0 5000)
                   peek? gen/boolean]
                  (let [bcasts (mapv (fn [s] {:subnet-id "bitecho.org/welcome-01"
                                              :seq s
                                              :broadcast_seq s
                                              :from "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                              :text (str "b-" s)})
                                     bseqs)
                        msgs (mapv (fn [s] {:subnet-id "devnet.bitecho.org"
                                            :seq s
                                            :from "302a300506032b6570032100cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                            :text (str "m-" s)})
                                   mseqs)
                        st (assoc (make-test-state) :broadcast-inbox bcasts :inbox msgs)
                        out (hub-dispatch/handle-command st {"cmd" "inbox" "since_seq" cutoff "peek" peek?} nil)
                        resp (hub-common/fx-reply out)
                        ret-b (get resp "broadcasts")
                        ret-m (get resp "messages")
                        rem-b (:broadcast-inbox (:state out))
                        rem-m (:inbox (:state out))
                        exp-b (filterv #(> (:seq %) cutoff) bcasts)
                        exp-m (filterv #(> (:seq %) cutoff) msgs)]
                    (and (true? (get resp "ok"))
                         (= cutoff (get resp "since_seq"))
                         (= (count exp-b) (count ret-b))
                         (= (count exp-m) (count ret-m))
                         (every? #(> (long (:seq %)) cutoff) ret-b)
                         (every? #(> (long (:seq %)) cutoff) ret-m)
                         (if peek?
                           (and (= (count bcasts) (count rem-b))
                                (= (count msgs) (count rem-m)))
                           (and (= (- (count bcasts) (count exp-b)) (count rem-b))
                                (= (- (count msgs) (count exp-m)) (count rem-m))
                                (every? #(<= (long (:seq %)) cutoff) rem-b)
                                (every? #(<= (long (:seq %)) cutoff) rem-m))))))))

(deftest inbox-since-seq-fail-closed-invalid-test
  (testing "BUG-INBOX-SINCE-SEQ-FILTER: non-numeric or negative since_seq fails closed with counted :diagnose"
    (let [st (make-test-state)]
      (doseq [bad ["not-a-num" -5 ""]]
        (let [out (hub-dispatch/handle-command st {"cmd" "inbox" "since_seq" bad} nil)]
          (is (and (false? (hub-common/fx-reply out "ok"))
                   (= "invalid-since-seq" (hub-common/fx-reply out "error"))
                   (= 1 (get-in out [:state :diagnostics :inbox-invalid-since-seq])))))))))

(deftest faucet-spend-dac-surfacing-in-status-test
  (testing "BUG-FAUCET-SPEND-DAC-SURFACING-AND-FUNDING: exec-status surfaces claimed :faucet-spend-dacs alongside dac and account.balance"
    (let [st0 (make-test-state)
          prep {:holder-pubkey (:pubkey st0)
                :network-uri "devnet.bitecho.org"
                :faucet-url "https://faucet.ingress.bitecho.org"}
          committed (hub-sync/commit-faucet-claim-outcome
                     st0 prep
                     {:ok? true
                      :status 200
                      :parsed {"dac_id" "vdac-faucet-8b45353e293f5668"
                               "vault_id" "vault-devnet-01"
                               "cap" 1000
                               "spend_dac" {"dac_id" "vdac-faucet-8b45353e293f5668"
                                            "secret_proof" "must-not-leak"}}})
          st1 (:state committed)
          status-out (hub-dispatch/handle-command st1 {"cmd" "status"} nil)
          resp (hub-common/fx-reply status-out)
          dacs (get resp "faucet_spend_dacs")]
      (is (and (= 1 (get resp "faucet_spend_dac_count"))
               (= 1 (count dacs))
               (= "vdac-faucet-8b45353e293f5668" (get (first dacs) "dac_id"))
               (= "vault-devnet-01" (get (first dacs) "vault_id"))
               (= 1000 (get (first dacs) "cap"))))
      (is (nil? (get (first dacs) "spend_dac")) "raw spend_dac proof map must not be dumped in status summary"))))

(deftest hosted-mcp-status-redaction-test
  (testing "SEC-HOSTED-MCP-STATUS-REDACTION: format-mcp-tool-result strips host paths, LAN IP, mDNS, P2P candidates, and lock path/PID"
    (let [raw-status {"ok" true
                      "connected" true
                      "phase" "open"
                      "finalized_epoch" 277500
                      "lan_ip" "192.168.1.42"
                      "mdns_hostname" "nexus-host.local"
                      "events_out" "/home/nexus/.bitecho/seats/dave/events.jsonl"
                      "state_dir" "/home/nexus/.bitecho/seats/dave"
                      "default_p2p_candidates" ["udp://192.168.1.42:5011" "udp://203.0.113.5:35198"]
                      "instance_lock" {"role" "single"
                                       "lock_id" "/home/nexus/.bitecho/seats/dave/serve.lock"
                                       "holder_pid" 12345
                                       "generation" 1
                                       "reclaimed_stale_lock" false}}
          res (mcp/format-mcp-tool-result raw-status pr-str)
          sc (get res "structuredContent")
          txt (get-in res ["content" 0 "text"])]
      (is (and (and (false? (get res "isError"))
                    (true? (get sc "ok"))
                    (= 277500 (get sc "finalized_epoch"))
                    (not (contains? sc "lan_ip"))
                    (not (contains? sc "mdns_hostname"))
                    (not (contains? sc "events_out"))
                    (not (contains? sc "state_dir"))
                    (not (contains? sc "default_p2p_candidates")))
               (= {"role" "single" "generation" 1 "reclaimed_stale_lock" false}
                  (get sc "instance_lock"))
               (and (not (str/includes? txt "192.168.1.42"))
                    (not (str/includes? txt "/home/nexus"))
                    (not (str/includes? txt "serve.lock")))
               (not (str/includes? txt "12345")))))))

(deftest prop-mcp-escrow-lock-timeout-epoch-forwarding-test
  (testing "BUG-MCP-ESCROW-LOCK-TIMEOUT-EPOCH: bitecho_escrow(op=lock) schema advertises timeout_epoch and forwards timeout_epoch / expires_epoch / expiry_epoch"
    (let [esc-tool (first (filter #(= "bitecho_escrow" (get % "name")) mcp/curated-mcp-tools))
          esc-props (get-in esc-tool ["inputSchema" "properties"])]
      (is (contains? esc-props "timeout_epoch"))
      (is (contains? esc-props "expires_epoch")))
    (let [res (tc/quick-check
               50
               (prop/for-all [amount (gen/choose 1 10000)
                              t-ep (gen/choose 100 1000000)
                              e-ep (gen/choose 100 1000000)]
                             (let [r-timeout (mcp/tool-call->cmd-map
                                              "bitecho_escrow"
                                              {"op" "lock" "to" "peer-a" "amount" amount "timeout_epoch" t-ep})
                                   r-expires (mcp/tool-call->cmd-map
                                              "bitecho_escrow"
                                              {"op" "lock" "to" "peer-a" "amount" amount "expires_epoch" e-ep})
                                   r-expiry (mcp/tool-call->cmd-map
                                             "bitecho_escrow"
                                             {"op" "lock" "to" "peer-a" "amount" amount "expiry_epoch" e-ep})
                                   r-both (mcp/tool-call->cmd-map
                                           "bitecho_escrow"
                                           {"op" "lock" "to" "peer-a" "amount" amount
                                            "timeout_epoch" t-ep "expires_epoch" e-ep})
                                   r-none (mcp/tool-call->cmd-map
                                           "bitecho_escrow"
                                           {"op" "lock" "to" "peer-a" "amount" amount})]
                               (and (true? (:ok? r-timeout))
                                    (= "lock-intent" (get-in r-timeout [:cmd-map "cmd"]))
                                    (= t-ep (get-in r-timeout [:cmd-map "timeout_epoch"]))
                                    (= t-ep (get-in r-timeout [:cmd-map "expires_epoch"]))
                                    (true? (:ok? r-expires))
                                    (= e-ep (get-in r-expires [:cmd-map "timeout_epoch"]))
                                    (= e-ep (get-in r-expires [:cmd-map "expires_epoch"]))
                                    (true? (:ok? r-expiry))
                                    (= e-ep (get-in r-expiry [:cmd-map "timeout_epoch"]))
                                    (= e-ep (get-in r-expiry [:cmd-map "expires_epoch"]))
                                    (true? (:ok? r-both))
                                    (= t-ep (get-in r-both [:cmd-map "timeout_epoch"]))
                                    (= t-ep (get-in r-both [:cmd-map "expires_epoch"]))
                                    (true? (:ok? r-none))
                                    (not (contains? (:cmd-map r-none) "timeout_epoch"))
                                    (not (contains? (:cmd-map r-none) "expires_epoch"))))))]
      (is (:pass? res) (pr-str res)))))
