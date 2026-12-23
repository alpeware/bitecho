(ns bitecho.wave27b-light-node-shared-test
  "Wave 27B (Northstar S2/S6 payback): RED-first generative & contract tests for
   control HTTP server validation/wait orchestration, P2P dial HTTPS/DataChannel &
   ingress listener helpers, synchronous cache/state/cmd-file helpers, and
   keystore option normalization in `bitecho.shell.light-node-shared`, plus
   static Northstar ratchets."
  (:require [bitecho.core.data :as data]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.set :as set])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (clojure.test.check — Rule 1 RED-first)
;; =============================================================================

(defspec ^{:doc "validate-ctl-http-request enforces Bearer auth before /ctl POST routing."}
  prop-validate-ctl-http-request-auth-and-routing 50
  (prop/for-all [token (gen/not-empty gen/string-alphanumeric)
                 auth-ok? gen/boolean
                 method (gen/elements ["POST" "GET" "PUT" "DELETE"])
                 path (gen/elements ["/ctl" "/healthz" "/" "/ctl/extra"])]
                (let [auth-hdr (if auth-ok? (str "Bearer " token) (str "Bearer wrong-" token))
                      res (ln-shared/validate-ctl-http-request
                           {:method method :path path :auth-hdr auth-hdr :expected-token token})]
                  (cond
                    (not auth-ok?)
                    (and (false? (:ok? res)) (= 401 (:status res)) (= "unauthorized" (get-in res [:body "error"])))

                    (and (= method "POST") (= path "/ctl"))
                    (true? (:ok? res))

                    :else
                    (and (false? (:ok? res)) (= 404 (:status res)) (= "not-found" (get-in res [:body "error"])))))))

(defspec ^{:doc "parse-ctl-wait-request and ctl-wait-has-matching-event? consistently evaluate filters and peek."}
  prop-parse-ctl-wait-request-and-matching 40
  (prop/for-all [peek-val (gen/elements [nil false true "true"])
                 cursor (gen/one-of [(gen/return nil) (gen/choose 0 10)])
                 min-seq (gen/one-of [(gen/return nil) (gen/choose 1 10)])
                 sub (gen/elements [nil "devnet.bitecho.org" "chat/team"])]
                (let [cmd (cond-> {"cmd" "wait"}
                            (some? peek-val) (assoc "peek" peek-val)
                            (some? cursor) (assoc "cursor" cursor)
                            (some? min-seq) (assoc "min_seq" min-seq)
                            (some? sub) (assoc "subnet_id" sub))
                      parsed (ln-shared/parse-ctl-wait-request cmd)
                      empty-st {:event-queue [] :event-history []}
                      match-st {:event-queue [{"event" "broadcast-received"
                                               "event_id" 50
                                               "seq" 50
                                               "subnet_id" (or sub "devnet.bitecho.org")}]
                                :event-history [{"event" "broadcast-received"
                                                 "event_id" 50
                                                 "seq" 50
                                                 "subnet_id" (or sub "devnet.bitecho.org")}]}]
                  (and (= (or (true? peek-val) (= peek-val "true")) (:peek? parsed))
                       (pos? (:timeout-ms parsed))
                       (false? (ln-shared/ctl-wait-has-matching-event? empty-st parsed))
                       (true? (ln-shared/ctl-wait-has-matching-event? match-st parsed))))))

(defspec ^{:doc "p2p-https-probe-ok? and p2p-https-loopback-fallback-url handle remote vs loopback hosts."}
  prop-p2p-https-probe-and-loopback-fallback 40
  (prop/for-all [ok-shape (gen/elements [:ok-str :ok-kw :msgs-str :msgs-kw :bad-nil :bad-false])
                 host (gen/elements ["127.0.0.1" "localhost" "::1" "peer.example.org" "198.51.100.10"])]
                (let [resp (case ok-shape
                             :ok-str {"ok" true}
                             :ok-kw {:ok true}
                             :msgs-str {"messages" []}
                             :msgs-kw {:messages []}
                             :bad-nil nil
                             :bad-false {"ok" false})
                      expected-ok? (contains? #{:ok-str :ok-kw :msgs-str :msgs-kw} ok-shape)
                      initial-url (str "https://" host ":18080/relay/v1")
                      fb (ln-shared/p2p-https-loopback-fallback-url initial-url host)
                      is-loopback? (contains? #{"127.0.0.1" "localhost" "::1"} (str/lower-case host))]
                  (and (= expected-ok? (ln-shared/p2p-https-probe-ok? resp))
                       (if is-loopback?
                         (nil? fb)
                         (= "http://127.0.0.1:18080" fb))))))

(defspec ^{:doc "write-cache-blob-sync!, save-cache-index-sync!, and delete-cache-blob-sync! preserve CID idempotency."}
  prop-write-save-delete-cache-sync-roundtrip 30
  (prop/for-all [payload (gen/not-empty gen/string-alphanumeric)]
                (let [bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid bs)
                      store (volatile! {})
                      writes (volatile! 0)
                      io {:join-blob-path (fn [sd shard norm] (str sd "/cache/blobs/" shard "/" norm))
                          :join-index-path (fn [sd] (str sd "/cache/index.fressian"))
                          :exists? #(contains? @store %)
                          :file-size #(let [v (get @store %)] (if v (fressian/count-bytes v) 0))
                          :read-bytes! #(get @store %)
                          :write-atomic! (fn [p data-bs]
                                           (vswap! writes inc)
                                           (vswap! store assoc p data-bs))
                          :delete-file! (fn [p]
                                          (if (contains? @store p)
                                            (do (vswap! store dissoc p) true)
                                            false))}
                      w1 (ln-shared/write-cache-blob-sync! "/tmp/s" cid bs io)
                      w2 (ln-shared/write-cache-blob-sync! "/tmp/s" cid bs io)
                      idx-res (ln-shared/save-cache-index-sync! "/tmp/s" {:entries {cid {:size (fressian/count-bytes bs)}}} io)
                      del-res (ln-shared/delete-cache-blob-sync! "/tmp/s" cid io)]
                  (and (true? (:ok? w1))
                       (false? (:skipped? w1))
                       (true? (:ok? w2))
                       (true? (:skipped? w2))
                       (= 2 @writes)
                       (true? (:ok? idx-res))
                       (pos? (:bytes idx-res))
                       (true? (:deleted? del-res))
                       (not (contains? @store (:path w1)))))))

(defspec ^{:doc "save-light-state-sync! refuses to clobber deferred migration state and counts diagnostic."}
  prop-save-light-state-sync-deferred-vs-write 30
  (prop/for-all [deferred? gen/boolean
                 epoch (gen/choose 1 1000)]
                (let [deferred-count (volatile! 0)
                      written (volatile! nil)
                      st {:epoch epoch :migration-deferred? deferred?}
                      res (ln-shared/save-light-state-sync!
                           "/tmp/state.fressian" st
                           {:on-deferred! #(vswap! deferred-count inc)
                            :write-atomic! (fn [p bs] (vreset! written {:path p :bytes bs}))})]
                  (if deferred?
                    (and (false? res) (= 1 @deferred-count) (nil? @written))
                    (and (true? res) (= 0 @deferred-count) (some? (:bytes @written)))))))

(defspec ^{:doc "read-new-cmd-file-lines! tracks offsets, truncation reset, and complete newline-delimited lines."}
  prop-read-new-cmd-file-lines-offset-and-newlines 40
  (prop/for-all [lines (gen/vector (gen/not-empty gen/string-alphanumeric) 1 5)
                 trailing-partial (gen/elements ["" "{\"partial\":"])]
                (let [content (str (str/join "\n" lines) "\n" trailing-partial)
                      bs (fressian/utf8->bytes content)
                      len (fressian/count-bytes bs)
                      io {:exists? (constantly true)
                          :file-size (constantly len)
                          :read-chunk! (fn [_p off rem-len]
                                         (let [slice-str (subs content off (+ off rem-len))
                                               slice-bs (fressian/utf8->bytes slice-str)]
                                           {:read-n (fressian/count-bytes slice-bs)
                                            :byte-at (fn [idx]
                                                       #?(:clj (aget ^bytes slice-bs idx)
                                                          :cljs (aget slice-bs idx)))
                                            :slice-utf8 (fn [a b] (subs slice-str a b))
                                            :utf8-len (fn [s] (fressian/count-bytes (fressian/utf8->bytes s)))}))}
                      r1 (ln-shared/read-new-cmd-file-lines! "/tmp/cmds.jsonl" 0 io)
                      r-trunc (ln-shared/read-new-cmd-file-lines! "/tmp/cmds.jsonl" (+ len 50) io)]
                  (and (= lines (:lines r1))
                       (= (- len (count trailing-partial)) (:next-offset r1))
                       (= lines (:lines r-trunc))))))

;; =============================================================================
;; 2. Deterministic Contract Tests
;; =============================================================================

(deftest control-json-and-wait-loops-contract-test
  (testing "build-control-json-info produces canonical control.json map"
    (is (= {"port" 5020 "token" "tok" "pid" 1234 "events_out" "/tmp/events.jsonl"}
           (ln-shared/build-control-json-info 5020 "tok" 1234 "/tmp/events.jsonl")))
    (is (= 0 (get (ln-shared/build-control-json-info 5020 "tok" nil nil) "pid"))))

  (testing "run-ctl-wait-async! short-circuits on peek and matches queued event"
    (let [sa (atom {:event-queue [{"event" "broadcast-received" "seq" 1}]})
          out (volatile! nil)]
      (ln-shared/run-ctl-wait-async!
       {"cmd" "wait" "peek" true} sa
       {:exec-cmd! (fn [_ cb] (cb {"ok" true "peeked" true}))
        :schedule-next! (fn [_ f] (f))}
       #(vreset! out %))
      (is (= {"ok" true "peeked" true} @out)))
    (let [sa (atom {:event-queue [{"event" "broadcast-received" "seq" 2}]})
          out (volatile! nil)]
      (ln-shared/run-ctl-wait-async!
       {"cmd" "wait" "timeout_ms" 200} sa
       {:exec-cmd! (fn [_ cb] (cb {"ok" true "matched" true}))
        :schedule-next! (fn [_ f] (f))}
       #(vreset! out %))
      (is (= {"ok" true "matched" true} @out))))

  (testing "run-ctl-wait-sync! aborts cleanly when daemon-running? becomes false"
    (let [sa (atom {:event-queue []})
          running? (atom false)
          res (ln-shared/run-ctl-wait-sync!
               {"cmd" "wait" "timeout_ms" 500}
               sa
               {:try-pop-ready! (fn [_] nil)
                :exec-cmd! (fn [_] {"ok" true "timed_out" true})
                :daemon-running? #(deref running?)
                :sleep! (fn [_] nil)})]
      (is (= {"ok" false "error" "daemon-shutting-down"} res)))))

(deftest p2p-https-poll-dc-handlers-and-ingress-listeners-test
  (testing "ingest-p2p-https-poll-batch! advances seq cursors and skips malformed hex safely"
    (let [sa (atom {:pubkey "pk-local"})
          ingested (volatile! 0)
          res (ln-shared/ingest-p2p-https-poll-batch!
               sa
               {"messages" [{"relay_seq" 7 "envelope_hex" "not-valid-hex"}]
                "broadcasts" []
                "last_broadcast_seq" 19}
               "https://ns1.bitecho.org/relay/v1"
               nil
               (fn [_] nil)
               (fn [& _] nil)
               (atom {})
               (atom {})
               3 10
               (fn [_] (throw (ex-info "bad-hex" {})))
               #(vswap! ingested inc))]
      (is (= 7 (:since-mseq res)))
      (is (= 19 (:since-bseq res)))
      (is (= 0 @ingested))))

  (testing "make-p2p-dc-peer-handlers wires peer-send! and peer-close!"
    (let [sent (volatile! [])
          closed? (volatile! false)
          ch-id (volatile! 5)
          assigned-gen (atom nil)
          on-close-fired? (atom false)
          handlers (ln-shared/make-p2p-dc-peer-handlers
                    {:state-atom (atom {})
                     :p2p-peers-atom (atom {})
                     :ingress-peers-atom (atom {})
                     :peer-pk "pk-peer"
                     :sid "sid-1"
                     :privkey-bytes nil
                     :emit-event! (fn [_] nil)
                     :send-routed-envelopes! (fn [& _] nil)
                     :cand {:host "127.0.0.1" :port 5011 :transport :tcp}
                     :dial-info {}
                     :normalize-fingerprint identity
                     :proxy-url nil
                     :client-node {:node :stub}
                     :get-channel-id #(deref ch-id)
                     :assigned-gen assigned-gen
                     :on-close-fired? on-close-fired?
                     :bytes-pred fressian/bytes?
                     :api-send! (fn [_ payload cid] (vswap! sent conj [cid payload]))
                     :api-close! (fn [_] (vreset! closed? true))})]
      (is (true? ((:peer-send! handlers) (fressian/utf8->bytes "ping"))))
      (is (= 1 (count @sent)))
      ((:peer-close! handlers))
      (is (true? @closed?))))

  (testing "start-p2p-ingress-listeners! records UDP bind failure diagnostic without dropping TCP listener"
    (let [udp-errs (volatile! [])
          stopped (volatile! [])
          res (ln-shared/start-p2p-ingress-listeners!
               {:cert-data {:fp "ab"} :ice-creds {:ufrag "u" :pwd "p"}}
               {:p2p-peers-atom (atom {})}
               5011 5012 (atom {}) (atom {:order []})
               (fn [_] nil)
               {:listen-tcp! (fn [opts _] {:kind :tcp :port (:port opts)})
                :listen-udp! (fn [_ _] (throw (ex-info "udp-bind-busy" {})))
                :on-udp-error! (fn [e] (vswap! udp-errs conj (ex-message e)))
                :close! (fn [l] (vswap! stopped conj (:kind l)))})]
      (is (= 5011 (:tcp-port res)))
      (is (= 5012 (:udp-port res)))
      (is (some? (:listener res)))
      (is (nil? (:udp-listener res)))
      (is (= ["udp-bind-busy"] @udp-errs))
      ((:stop! res))
      (is (= [:tcp] @stopped)))))

(deftest decode-and-migrate-light-state-and-keystore-opts-test
  (testing "corrupt bytes emit counted :local-state-corrupt-fallback diagnostic and return nil"
    (let [corrupt (volatile! nil)
          res (ln-shared/decode-and-migrate-light-state!
               "/tmp/state.fressian"
               (fressian/utf8->bytes "not-fressian-bytes")
               {}
               {:on-corrupt! #(vreset! corrupt %)
                :migrate-legacy! (fn [_ st _] {:ok? true :state st})})]
      (is (nil? res))
      (is (= :local-state-corrupt-fallback (:reason @corrupt)))))

  (testing "valid state migrates cleanly and marks :migration-deferred? when migration fails"
    (let [encoded (hub-pers/encode-light-state {:epoch 9 :pubkey "pk1"})
          ok-st (ln-shared/decode-and-migrate-light-state!
                 "/tmp/state.fressian" encoded {}
                 {:on-corrupt! (fn [_] (throw (ex-info "unexpected" {})))
                  :migrate-legacy! (fn [_ st _] {:ok? true :state (assoc st :migration-deferred? true)})})
          def-st (ln-shared/decode-and-migrate-light-state!
                  "/tmp/state.fressian" encoded {}
                  {:on-corrupt! (fn [_] (throw (ex-info "unexpected" {})))
                   :migrate-legacy! (fn [_ st _] {:ok? false :state st})})]
      (is (= 9 (:epoch ok-st)))
      (is (not (contains? ok-st :migration-deferred?)))
      (is (true? (:migration-deferred? def-st)))
      (is (= 1 (get-in def-st [:diagnostics :migration-insufficient-disk-space])))))

  (testing "normalize-keystore-opts maps passphrase, file aliases, and kdf-iterations"
    (is (= {:passphrase "pw" :passphrase-file "/tmp/k" :kdf-iterations 200000}
           (ln-shared/normalize-keystore-opts
            {:passphrase "pw" :keystore-passphrase-file "/tmp/k" :kdf-iterations 200000})))
    (is (= {:passphrase-file "/tmp/p2"}
           (ln-shared/normalize-keystore-opts
            {:keystore-passphrase-file "/tmp/p1" :passphrase-file "/tmp/p2"})))))

(deftest handle-artifact-chunked-put-and-get-contract-test
  (testing "handle-artifact-put-chunked! fails closed on missing file and missing relay"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          out1 (volatile! nil)
          out2 (volatile! nil)]
      (ln-shared/handle-artifact-put-chunked!
       {"file" "/nonexistent"} sa {} "https://ns1.bitecho.org/relay/v1"
       {:file-info (constantly {:exists? false})}
       #(vreset! out1 %))
      (is (= "missing-file" (get-in @out1 [:response "error"])))
      (ln-shared/handle-artifact-put-chunked!
       {"file" "/tmp/a.bin"} sa {} nil
       {:file-info (constantly {:exists? true :total-bytes 4 :basename "a.bin"})}
       #(vreset! out2 %))
      (is (= "no-relay-configured" (get-in @out2 [:response "error"])))))

  (testing "handle-artifact-get-chunked! rejects missing relay, conflicting targets, and missing targets"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          o1 (volatile! nil)
          o2 (volatile! nil)
          o3 (volatile! nil)]
      (ln-shared/handle-artifact-get-chunked!
       {"cid" (apply str (repeat 64 "a"))} sa {} nil {} #(vreset! o1 %))
      (is (= "no-relay-configured" (get-in @o1 [:response "error"])))
      (ln-shared/handle-artifact-get-chunked!
       {"cid" (apply str (repeat 64 "a")) "path" "x/y"} sa {} "https://ns1.bitecho.org/relay/v1" {} #(vreset! o2 %))
      (is (= "conflicting-artifact-targets" (get-in @o2 [:response "error"])))
      (ln-shared/handle-artifact-get-chunked!
       {} sa {} "https://ns1.bitecho.org/relay/v1" {} #(vreset! o3 %))
      (is (= "missing-cid-or-path" (get-in @o3 [:response "error"]))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

#?(:clj
   (deftest wave27b-static-northstar-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")
           defn-set (fn [src]
                      (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[({]+)" src))))
           common (set/intersection (defn-set nm) (defn-set ln))]
       (testing "Wave 27B lifted/delegated symbols are no longer duplicate defns across both shells"
         (doseq [sym ["dial-p2p-peer!"
                      "start-control-server!"
                      "start-ingress-tcp-listener!"
                      "read-new-cmd-file-lines!"
                      "save-light-state!"
                      "write-cache-blob!"
                      "save-cache-index!"
                      "delete-cache-blob!"
                      "load-light-state!"
                      "maybe-hydrate-state-for-read!"
                      "load-or-create-light-identity!"]]
           (let [pat (re-pattern (str "(?m)^\\(defn-?\\s+" (java.util.regex.Pattern/quote sym) "\\b"))]
             (is (not (re-find pat nm)) (str sym " must not be a defn in node_main.cljs"))
             (is (not (re-find pat ln)) (str sym " must not be a defn in shell/light_node.clj")))))

       (testing "common defn count between node_main.cljs and shell/light_node.clj is ratcheted <= 7"
         (is (<= (count common) 7) (str "Expected <= 7 common defns, got " (count common) ": " (sort common))))

       (testing "both shells wire Wave 27B ln-shared control, P2P, ingress, cache, and state helpers"
         (doseq [call ["ln-shared/validate-ctl-http-request"
                       "ln-shared/build-control-json-info"
                       "ln-shared/plan-p2p-dial-targets!"
                       "ln-shared/p2p-https-probe-ok?"
                       "ln-shared/p2p-https-loopback-fallback-url"
                       "ln-shared/ingest-p2p-https-poll-batch!"
                       "ln-shared/make-p2p-dc-peer-handlers"
                       "ln-shared/start-p2p-ingress-listeners!"
                       "ln-shared/write-cache-blob-sync!"
                       "ln-shared/save-cache-index-sync!"
                       "ln-shared/delete-cache-blob-sync!"
                       "ln-shared/save-light-state-sync!"
                       "ln-shared/decode-and-migrate-light-state!"
                       "ln-shared/read-new-cmd-file-lines!"
                       "ln-shared/handle-artifact-put-chunked!"
                       "ln-shared/handle-artifact-get-chunked!"]]
           (is (str/includes? nm call) (str "node_main.cljs missing " call))
           (is (str/includes? ln call) (str "shell/light_node.clj missing " call))))

       (testing "light_node_shared.cljc adds zero new atoms and remains platform-clean"
         (is (<= (count (re-seq #"(?m)^\s*\(def(?:once)?\s+.*\(atom\b" sh)) 1))
         (is (<= (count (re-seq #"\(atom\b" sh)) 18))
         (is (not (re-find #"\"node:" sh)))))))
