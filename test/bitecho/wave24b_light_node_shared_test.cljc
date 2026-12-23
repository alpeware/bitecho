(ns bitecho.wave24b-light-node-shared-test
  "Wave 24B RED-first TDD & generative property tests (`clojure.test.check`) for
   lifting the next batch of light-node shell twins into `bitecho.shell.light-node-shared`
   and removing dead/duplicate shell `defn`s across `node_main.cljs` and `shell/light_node.clj`."
  (:require [bitecho.defense.core :as defense]
            [bitecho.light-node.args :as light-args]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (Rule 1: Strict TDD)
;; =============================================================================

(def ^:private gen-nonempty-token
  (gen/such-that #(and (pos? (count %)) (not (str/includes? % "/")))
                 gen/string-alphanumeric
                 50))

(defspec ^{:doc "node-transport-ip extracts identical transport IP from raw addr, derefable addr, or routing-key."}
  prop-node-transport-ip-matches-defense
  40
  (prop/for-all [octet1 (gen/choose 1 254)
                 octet2 (gen/choose 0 254)
                 octet3 (gen/choose 0 254)
                 octet4 (gen/choose 1 254)
                 port (gen/choose 1024 65535)
                 wrap-mode (gen/elements [:raw :volatile :routing-key])]
                (let [ip-str (str octet1 "." octet2 "." octet3 "." octet4)
                      addr-str (str ip-str ":" port)
                      dc-node (case wrap-mode
                                :raw {:remote-addr addr-str}
                                :volatile {:remote-addr (volatile! addr-str)}
                                :routing-key {:routing-key addr-str})]
                  (= (defense/extract-transport-ip addr-str)
                     (ln-shared/node-transport-ip dc-node)))))

(defspec ^{:doc "resolve-proxy-url and resolve-relay-url delegate identically to bitecho.light-node.args."}
  prop-resolve-proxy-and-relay-url-parity
  40
  (prop/for-all [explicit (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])
                 env-val (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])]
                (let [getenv-fn (fn [_k] env-val)]
                  (and (= (light-args/resolve-proxy-url explicit getenv-fn)
                          (ln-shared/resolve-proxy-url explicit getenv-fn))
                       (= (light-args/resolve-relay-url explicit getenv-fn)
                          (ln-shared/resolve-relay-url explicit getenv-fn))))))

(defspec ^{:doc "resolve-directory-target splits qualified <domain>/<nick> on last slash and preserves unqualified targets."}
  prop-resolve-directory-target-qualified-split
  50
  (prop/for-all [default-dom gen-nonempty-token
                 qual-dom gen-nonempty-token
                 nick gen-nonempty-token
                 qualified? gen/boolean]
                (let [raw (if qualified? (str qual-dom "/" nick) nick)
                      {:keys [domain nickname raw-nickname]} (ln-shared/resolve-directory-target default-dom raw)]
                  (and (= raw-nickname raw)
                       (= nickname nick)
                       (= domain (if qualified? qual-dom default-dom))))))

(defspec ^{:doc "build-directory-fallback-urls returns canonical [v1, /directory/<nick>.json, /<nick>] order."}
  prop-build-directory-fallback-urls-order
  40
  (prop/for-all [dom (gen/one-of [(gen/return nil) (gen/return "  ") gen-nonempty-token])
                 net-uri (gen/one-of [(gen/return nil) gen-nonempty-token])
                 nick gen-nonempty-token]
                (let [eff-dom (if (or (nil? dom) (str/blank? dom)) "bitecho.org" (str/trim dom))
                      eff-net (or net-uri "bitecho.org")
                      urls (ln-shared/build-directory-fallback-urls dom net-uri nick)]
                  (= urls
                     [(str "https://" eff-dom "/directory/v1/" eff-net "/" nick)
                      (str "https://" eff-dom "/directory/" nick ".json")
                      (str "https://" eff-dom "/" nick)]))))

(defspec ^{:doc "execute-structured-devops-plan! fails closed whenever :enable-peer-devops-admin? is not true."}
  prop-devops-plan-fails-closed-by-default
  30
  (prop/for-all [flag (gen/elements [nil false "true" 1 :yes])
                 op (gen/elements [:statusz :healthz :journal-tail :unknown])]
                (let [exec-called? (volatile! false)
                      res (ln-shared/execute-structured-devops-plan!
                           {:enable-peer-devops-admin? flag}
                           op {} "req-1" "idem-1"
                           (fn [_plan] (vreset! exec-called? true) {:ok? true :output "nope"}))]
                  (and (false? @exec-called?)
                       (false? (:ok? res))))))

(defspec ^{:doc "submit-relay-envelopes-sequential! short-circuits on first failure and succeeds when all succeed."}
  prop-submit-relay-envelopes-sequential
  40
  (prop/for-all [outcomes (gen/vector (gen/elements [:ok :fail]) 0 8)]
                (let [envs (mapv (fn [i o] {:idx i :outcome o}) (range (count outcomes)) outcomes)
                      calls (volatile! 0)
                      result (volatile! nil)
                      first-fail-idx (first (keep-indexed (fn [i o] (when (= o :fail) i)) outcomes))]
                  (ln-shared/submit-relay-envelopes-sequential!
                   "https://ns1.bitecho.org/relay/v1"
                   envs
                   (fn [_rurl env _opts cb]
                     (vswap! calls inc)
                     (if (= :ok (:outcome env))
                       (cb {:ok true})
                       (cb {"ok" false "error" (str "boom-" (:idx env))})))
                   #(vreset! result %))
                  (if (nil? first-fail-idx)
                    (and (= @calls (count envs))
                         (= {:ok? true} @result))
                    (and (= @calls (inc first-fail-idx))
                         (false? (:ok? @result))
                         (= (str "boom-" first-fail-idx) (:error @result)))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest check-daemon-status-lifecycle-test
  (testing "returns nil without posting when control.json missing or lacks port/token"
    (let [posted? (volatile! false)
          res1 (volatile! :unset)
          res2 (volatile! :unset)]
      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] nil)
        :post-ctl-http! (fn [& _] (vreset! posted? true))}
       #(vreset! res1 %))
      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"pid" 42})
        :post-ctl-http! (fn [& _] (vreset! posted? true))}
       #(vreset! res2 %))
      (is (false? @posted?))
      (is (nil? @res1))
      (is (nil? @res2))))

  (testing "returns decorated status map on HTTP 200 ok response and nil on non-200 or error"
    (let [ok-res (volatile! nil)
          bad-status-res (volatile! :unset)
          err-res (volatile! :unset)]
      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"port" 5555 "token" "tok" "pid" 999})
        :post-ctl-http! (fn [port token cmd-map timeout-ms cb]
                          (is (= 5555 port))
                          (is (= "tok" token))
                          (is (= {"cmd" "get"} cmd-map))
                          (is (= 2000 timeout-ms))
                          (cb {:ok? true :status 200 :body "{\"ok\":true,\"epoch\":12}"}))
        :parse-json (fn [_] {"ok" true "epoch" 12})}
       #(vreset! ok-res %))
      (is (= {"ok" true "epoch" 12 "running" true "pid" 999 "control_port" 5555} @ok-res))

      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"port" 5555 "token" "tok" "pid" 999})
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? true :status 500 :body "{}"}))
        :parse-json (fn [_] {"ok" true})}
       #(vreset! bad-status-res %))
      (is (nil? @bad-status-res))

      (ln-shared/check-daemon-status!
       "/tmp/sd"
       {:read-control-json (fn [_] {"port" 5555 "token" "tok" "pid" 999})
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? false :error "ECONNREFUSED"}))
        :parse-json (fn [_] nil)}
       #(vreset! err-res %))
      (is (nil? @err-res)))))

(deftest try-delegate-one-shot-to-daemon-fail-closed-test
  (testing "delegates cleanly when daemon replies with JSON map"
    (let [res (volatile! nil)]
      (ln-shared/try-delegate-one-shot-to-daemon!
       "/tmp/sd" {"cmd" "status"} {}
       {:read-control-json (fn [_] {"port" 4444 "token" "t" "pid" 1234})
        :pid-alive? (fn [_] true)
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? true :status 200 :body "{\"ok\":true}"}))
        :parse-json (fn [_] {"ok" true "delegated" true})}
       #(vreset! res %))
      (is (= {"ok" true "delegated" true} @res))))

  (testing "fails closed when daemon PID is alive but HTTP fails; returns nil when PID is dead"
    (let [alive-res (volatile! nil)
          dead-res (volatile! :unset)]
      (ln-shared/try-delegate-one-shot-to-daemon!
       "/tmp/sd" {"cmd" "status"} {}
       {:read-control-json (fn [_] {"port" 4444 "token" "t" "pid" 1234})
        :pid-alive? (fn [pid] (= 1234 pid))
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? false :error "timeout"}))
        :parse-json (fn [_] nil)}
       #(vreset! alive-res %))
      (is (= false (get @alive-res "ok")))
      (is (= "daemon-control-unreachable" (get @alive-res "error")))

      (ln-shared/try-delegate-one-shot-to-daemon!
       "/tmp/sd" {"cmd" "status"} {}
       {:read-control-json (fn [_] {"port" 4444 "token" "t" "pid" 1234})
        :pid-alive? (fn [_] false)
        :post-ctl-http! (fn [_ _ _ _ cb] (cb {:ok? false :error "ECONNREFUSED"}))
        :parse-json (fn [_] nil)}
       #(vreset! dead-res %))
      (is (nil? @dead-res)))))

(deftest run-ctl-cmd-file-resolution-test
  (testing "ln-shared/run-ctl! resolves --cmd-file JSON when subverb and ctl-cmd-map are nil"
    (let [posted (volatile! nil)
          emitted (volatile! nil)]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/sd" :cmd-file "/tmp/cmd.json"}
       {:emit! #(vreset! emitted %)
        :finish! (fn [r _] r)
        :control-exists? (fn [_] true)
        :read-control-json (fn [_] {"port" 7777 "token" "abc"})
        :read-cmd-file-json (fn [p] (when (= p "/tmp/cmd.json") {"cmd" "status"}))
        :build-cmd-map (fn [_ _] (throw (ex-info "should not be called" {})))
        :parse-json-or-raw (fn [_] {"ok" true "from_cmd_file" true})
        :http-post-ctl! (fn [_ _ cmd-map _ cb]
                          (vreset! posted cmd-map)
                          (cb {:ok? true :status 200 :body "{\"ok\":true}"}))})
      (is (= {"cmd" "status"} @posted))
      (is (= {"ok" true "from_cmd_file" true} @emitted)))))

(deftest check-events-out-mismatch-and-cursor-wait-event-test
  (testing "check-events-out-mismatch! warns only when canonical paths differ"
    (let [warns (volatile! [])]
      (ln-shared/check-events-out-mismatch!
       "/sd" "/sd/events.jsonl"
       {:read-control-json (fn [_] {"events_out" "/other/events.jsonl"})
        :canonical-path identity
        :warn! #(vswap! warns conj %)})
      (is (= 1 (count @warns)))
      (is (str/includes? (first @warns) "events-out-mismatch"))

      (ln-shared/check-events-out-mismatch!
       "/sd" "/sd/events.jsonl"
       {:read-control-json (fn [_] {"events_out" "/sd/events.jsonl"})
        :canonical-path identity
        :warn! #(vswap! warns conj %)})
      (is (= 1 (count @warns)))))

  (testing "run-wait-event! supports inode-aware cursor adapter (:init-cursor + :read-new-lines-with-cursor!)"
    (let [emitted (volatile! nil)
          done (volatile! nil)
          calls (volatile! 0)]
      (ln-shared/run-wait-event!
       {:state-dir "/sd" :timeout-ms 500 :poll-ms 1}
       {:default-state-dir (fn [] "/sd")
        :join-path (fn [d f] (str d "/" f))
        :init-cursor (fn [_ep _scan?] {:offset 10 :ino 77})
        :read-new-lines-with-cursor!
        (fn [_ep cur]
          (let [n (vswap! calls inc)]
            (if (= n 1)
              {:lines [] :cursor (assoc cur :offset 10)}
              {:lines ["{\"event\":\"broadcast-received\",\"seq\":5}"]
               :cursor {:offset 48 :ino 78}})))
        :parse-json (fn [_] {"event" "broadcast-received" "seq" 5})
        :emit! #(vreset! emitted %)
        :schedule-next! (fn [_ms f] (f))}
       #(vreset! done %))
      (is (= 2 @calls))
      (is (true? (:ok? @done)))
      (is (= 5 (get @emitted "seq"))))))

(deftest fetch-directory-descriptor-http-fallback-test
  (testing "sequentially tries URLs then falls back to local file"
    (let [visited (volatile! [])
          res (volatile! nil)
          valid-desc-json "{\"pubkey\":\"abc\",\"nickname\":\"alice\"}"]
      (ln-shared/fetch-directory-descriptor-http-fallback!
       "bitecho.org" "alice" {:network-uri "bitecho.org"}
       {:http-get-string! (fn [url _timeout cb]
                            (vswap! visited conj url)
                            (cb (when (str/ends-with? url "/directory/alice.json")
                                  valid-desc-json)))
        :read-local-file (fn [_nick] nil)}
       #(vreset! res %))
      (is (= ["https://bitecho.org/directory/v1/bitecho.org/alice"
              "https://bitecho.org/directory/alice.json"]
             @visited))
      (is (map? @res)))

    (let [local-res (volatile! nil)]
      (ln-shared/fetch-directory-descriptor-http-fallback!
       "bitecho.org" "bob" {}
       {:http-get-string! (fn [_ _ cb] (cb nil))
        :read-local-file (fn [nick]
                           (when (= nick "bob")
                             "{\"pubkey\":\"def\",\"nickname\":\"bob\"}"))}
       #(vreset! local-res %))
      (is (map? @local-res)))))

(deftest query-statusz-with-validator-test
  (testing "uses validator wire query first and falls back to HTTP with counted diagnostic on failure"
    (let [st (atom {})
          res-wire (volatile! nil)
          res-fallback (volatile! nil)]
      (ln-shared/query-statusz-with-validator!
       st
       {:identity {:pubkey "pk"} :node {:id "n1"} :relay-url "https://ns1.bitecho.org"}
       {:query-validator-statusz! (fn [_id _node _req _opts cb]
                                    (cb {:ok? true :data {:epoch 100}}))
        :http-get-json! (fn [& _] (throw (ex-info "HTTP should not run when wire succeeds" {})))}
       #(vreset! res-wire %))
      (is (true? (:ok? @res-wire)))
      (is (= :wire (:transport @res-wire)))
      (is (= {:epoch 100} (:statusz @res-wire)))

      (ln-shared/query-statusz-with-validator!
       st
       {:identity {:pubkey "pk"} :node {:id "n1"} :relay-url "https://ns1.bitecho.org"}
       {:query-validator-statusz! (fn [_id _node _req _opts cb] (cb nil))
        :http-get-json! (fn [url _timeout cb]
                          (is (= "https://ns1.bitecho.org/statusz" url))
                          (cb {:ok? true :data {"epoch" 101}}))}
       #(vreset! res-fallback %))
      (is (true? (:ok? @res-fallback)))
      (is (= :http (:transport @res-fallback)))
      (is (true? (:fallback? @res-fallback)))
      (is (= 1 (get-in @st [:diagnostics :statusz-http-fallback]))))))

(deftest mirror-envelopes-and-keybox-commit-test
  (testing "mirror-envelopes-to-relay! skips :p2p-direct? and counts failed mirrors (Rule 5)"
    (let [st (atom {})
          conn (atom {:transport :datachannel})
          submitted (volatile! [])
          done (volatile! nil)]
      (ln-shared/mirror-envelopes-to-relay!
       "https://ns1.bitecho.org/relay/v1"
       conn
       st
       [{:id 1 :p2p-direct? true}
        {:id 2}
        {:id 3}]
       (fn [_rurl env _opts cb]
         (vswap! submitted conj (:id env))
         (cb (if (= 2 (:id env)) {:ok true} {:ok false :error "denied"})))
       #(vreset! done %))
      (is (= [2 3] @submitted))
      (is (true? @done))
      (is (= 1 (get-in @st [:diagnostics :relay-mirror-failed])))))

  (testing "extract-unlocked-kem-member-keys prefers live-kem-keys-atom and trusted-root-boot-error-payload formats cleanly"
    (let [live (atom {:kem-member-keys {:k 2}})]
      (is (= {:k 2} (ln-shared/extract-unlocked-kem-member-keys {:live-kem-keys-atom live :kem-member-keys {:k 1}})))
      (is (= {:k 1} (ln-shared/extract-unlocked-kem-member-keys {:kem-member-keys {:k 1}})))
      (is (= {"ok" false
              "event" "diagnose"
              "reason" "trusted-root-manifest-unavailable"
              "lkg_recovery_action" "fail-closed"
              "lkg_available" false}
             (ln-shared/trusted-root-boot-error-payload :trusted-root-manifest-unavailable {})))))

  (testing "execute-structured-devops-plan! redacts secrets in output and error detail"
    (let [ok-res (ln-shared/execute-structured-devops-plan!
                  {:enable-peer-devops-admin? true}
                  :statusz {} "req-1" "idem-1"
                  (fn [_plan] {:ok? true :output "Bearer supersecret-token-12345"}))
          err-res (ln-shared/execute-structured-devops-plan!
                   {:enable-peer-devops-admin? true}
                   :statusz {} "req-2" "idem-2"
                   (fn [_plan] (throw (ex-info "Bearer supersecret-token-12345" {}))))]
      (when (:ok? ok-res)
        (is (= (peer-rpc/redact-string-secrets "Bearer supersecret-token-12345")
               (:output ok-res))))
      (is (false? (:ok? err-res)))
      (when (:detail err-res)
        (is (not (str/includes? (:detail err-res) "supersecret-token-12345")))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

#?(:clj
   (deftest wave24b-static-northstar-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")]
       (testing "dead fetch-validator-accountz! removed from both shells"
         (is (not (re-find #"(?m)^\(defn-?\s+fetch-validator-accountz!" nm)))
         (is (not (re-find #"(?m)^\(defn-?\s+fetch-validator-accountz!" ln))))

       (testing "lifted duplicate shell defns removed from node_main.cljs and shell/light_node.clj"
         (doseq [sym ["node-transport-ip"
                      "check-daemon-status"
                      "try-delegate-one-shot-to-daemon!"
                      "execute-structured-devops-plan!"
                      "pid-alive?"
                      "resolve-proxy-url"
                      "resolve-relay-url"]]
           (let [pat (re-pattern (str "(?m)^\\(defn-?\\s+" (java.util.regex.Pattern/quote sym) "\\b"))]
             (is (not (re-find pat nm)) (str sym " must not be a defn in node_main.cljs"))
             (is (not (re-find pat ln)) (str sym " must not be a defn in shell/light_node.clj")))))

       (testing "node_main.cljs run-wait-event! delegates to ln-shared/run-wait-event!"
         (is (str/includes? nm "ln-shared/run-wait-event!")))

       (testing "zero new atoms across light-node shells and shared helper"
         (is (<= (count (re-seq #"\(atom\b" nm)) 2))
         (is (<= (count (re-seq #"\(atom\b" ln)) 8))
         (is (<= (count (re-seq #"\(atom\b" sh)) 18))))))
