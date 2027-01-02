(ns bitecho.schema-cli-mcp-test
  "BIP-082-W3b: Unified portable `.cljc` generative (`test.check`) & Rule-6 inventory suite for
   Layer-0 declarative `bitecho.schema` (CLI verbs, flags, args, `--help`, MCP JSON-RPC/HTTP,
   Browser CLI verb parity & normalizers) and pure `bitecho.plugin.artifact-browser` MCP app bridge."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.kernel :as kernel]
            [bitecho.plugin.artifact-browser :as bridge]
            [bitecho.schema :as schema]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Declarative CLI Verb, Browser Parity & Flag Inventory Invariants
;; =============================================================================

(defspec ^{:fast true
           :doc "BIP-082-W3b: Declarative verb parity across schema/cli-verb-catalog, canonical/supported sets, browser-supported-verbs (all-recognized - #{\"serve\" \"mcp\"}), and MCP bitecho_ctl routing."}
  prop-declarative-verb-browser-and-mcp-parity 80
  (let [recognized (vec (sort schema/all-recognized-cli-verbs-set))]
    (prop/for-all [v (gen/elements recognized)]
                  (let [cat-entry (get schema/cli-verb-catalog v)
                        expected-canon (:canonical cat-entry)
                        parsed (schema/parse-cli-command [v])
                        built (schema/build-cmd-map v [])
                        desug (schema/desugar-cli-cmd-map built)
                        mcp-ctl (schema/tool-call->cmd-map "bitecho_ctl" {"cmd" v})
                        inv-entry (get schema/browser-cli-verb-inventory v)
                        unsup? (contains? #{"serve" "mcp"} v)
                        b-norm (schema/normalize-cli-invocation v {})]
                    (and (= 77 (count schema/supported-cli-verbs))
                         (= 13 (count schema/canonical-cli-verbs))
                         (= (set/difference schema/all-recognized-cli-verbs-set #{"serve" "mcp"})
                            (set schema/browser-supported-verbs))
                         (:ok? parsed)
                         (:ok? mcp-ctl)
                         (contains? schema/canonical-cli-verbs-set expected-canon)
                         (= expected-canon (get desug "canonical_cmd"))
                         (= expected-canon (get-in parsed [:cmd-map "canonical_cmd"]))
                         (= expected-canon (get-in mcp-ctl [:cmd-map "canonical_cmd"]))
                         (= expected-canon (:canonical inv-entry))
                         (if unsup?
                           (and (= :unsupported-in-browser (:support inv-entry))
                                (false? (:ok? b-norm))
                                (= :unsupported-in-browser (:error b-norm)))
                           (and (= :supported (:support inv-entry))
                                (contains? (set schema/browser-supported-verbs) v)
                                (:ok? b-norm)
                                (= expected-canon (get-in b-norm [:cmd-map "canonical_cmd"])))))))))

(defspec ^{:fast true
           :doc "BIP-082-W3b: Every entry in schema/flag-registry has valid shell/type schema and is registered in schema/known-command-flags."}
  prop-flag-registry-parity-with-known-command-flags 60
  (let [known-set (set schema/known-command-flags)]
    (prop/for-all [entry (gen/elements schema/flag-registry)]
                  (and (string? (:flag entry))
                       (str/starts-with? (:flag entry) "--")
                       (keyword? (:config-key entry))
                       (keyword? (:type entry))
                       (set? (:shells entry))
                       (seq (:shells entry))
                       (set/subset? (:shells entry) schema/all-shells)
                       (boolean? (:security-relevant? entry))
                       (contains? known-set (:flag entry))))))

(defspec ^{:fast true
           :doc "BIP-082-W3b: Arbitrary unrecognized CLI verbs fail closed across parse-cli-command, validate-top-level-cli-verb, and normalize-cli-invocation."}
  prop-unrecognized-verbs-fail-closed 40
  (prop/for-all [rnd (gen/fmap #(str "x-unrec-" %) (gen/not-empty gen/string-alphanumeric))]
                (let [lv (str/lower-case rnd)]
                  (if (contains? schema/all-recognized-cli-verbs-set lv)
                    true
                    (let [p (schema/parse-cli-command lv)
                          t (schema/validate-top-level-cli-verb lv)
                          b (schema/normalize-cli-invocation lv {})]
                      (and (false? (:ok? p)) (= :invalid-verb (:error p))
                           (false? (:ok? t)) (= :unknown-top-level-verb (:error t))
                           (false? (:ok? b)) (= :invalid-verb (:error b))))))))

(defspec ^{:fast true
           :doc "BIP-082-W3b: Browser camelCase <-> kebab-case verb & param normalization round-trips deterministically."}
  prop-browser-js-method-and-param-normalization 60
  (prop/for-all [v (gen/elements (vec (sort schema/browser-supported-verbs)))
                 sid (gen/not-empty gen/string-alphanumeric)
                 txt gen/string]
                (let [js-m (schema/verb->js-method-name v)
                      back (schema/js-method-name->verb js-m)
                      norm-p (schema/normalize-js-params {:sessionId sid :maxEpochSkew 15 "--local-only" true})
                      sm (schema/normalize-send-message-args {:sessionId sid :text txt} nil)
                      sb (schema/normalize-send-broadcast-args sid txt)]
                  (and (= v back)
                       (= {"session_id" sid "max_epoch_skew" 15 "local_only" true} norm-p)
                       (:ok? sm) (= sid (:session-id sm)) (= txt (:text sm))
                       (:ok? sb) (= sid (:subnet-id sb)) (= txt (:text sb))))))

;; =============================================================================
;; 2. Zero Env-Leak `parse-light-node-args` & Zero Wall-Clock-Leak CLI Parsing
;; =============================================================================

(defspec ^{:fast true
           :doc "BIP-082-W3b: parse-light-node-args, resolve-proxy-url, and resolve-relay-url are 100% pure with injected env map/fn and zero host env leak when omitted."}
  prop-pure-parse-light-node-args-injected-env 60
  (prop/for-all [port (gen/choose 1024 65535)
                 skew (gen/choose 1 100)
                 host-num (gen/choose 1 9)
                 proxy-port (gen/choose 8000 9000)]
                (let [env-relay (str "https://ns" host-num ".bitecho.org/relay/v1/")
                      exp-relay (str "https://ns" host-num ".bitecho.org")
                      env-proxy (str "http://127.0.0.1:" proxy-port)
                      env-map {"BITECHO_RELAY_URL" env-relay
                               "HTTPS_PROXY" env-proxy}
                      p-no-env (schema/parse-light-node-args
                                ["serve" "--control-port" (str port) "--max-epoch-skew" (str skew)])
                      p-with-map (schema/parse-light-node-args
                                  ["serve" "--control-port" (str port) "--max-epoch-skew" (str skew)]
                                  {:env env-map :default-state-dir "/tmp/ln"})
                      p-with-fn (schema/parse-light-node-args
                                 ["serve" "--control-port" (str port) "--max-epoch-skew" (str skew)]
                                 {:getenv #(get env-map %) :default-state-dir "/tmp/ln"})]
                  (and (= :serve (:mode p-no-env))
                       (= (long port) (:control-port p-no-env))
                       (= (long skew) (:max-epoch-skew p-no-env))
                       (nil? (:relay-url p-no-env))
                       (nil? (:proxy p-no-env))
                       (nil? (schema/resolve-relay-url nil))
                       (nil? (schema/resolve-proxy-url nil))
                       (= exp-relay (:relay-url p-with-map))
                       (= env-proxy (:proxy p-with-map))
                       (= p-with-map p-with-fn)))))

(defspec ^{:fast true
           :doc "BIP-082-W3b: export-poll and export-ack CLI command parsing uses deterministic explicit/default now-ms (0 when omitted, zero wall-clock leak)."}
  prop-cli-now-ms-deterministic-zero-wallclock 60
  (prop/for-all [sseq gen/nat
                 bseq gen/nat
                 now-ms (gen/choose 1000 9999999999)]
                (let [ep-default (schema/build-cmd-map "export-poll"
                                                       ["--since-seq" (str sseq) "--since-broadcast-seq" (str bseq)])
                      ep-injected (schema/build-cmd-map "export-poll"
                                                        ["--since-seq" (str sseq)]
                                                        now-ms)
                      ep-flag (schema/build-cmd-map "export-poll"
                                                    ["--since-seq" (str sseq) "--now-ms" (str (+ now-ms 7))]
                                                    now-ms)
                      ea-default (schema/parse-cli-command ["export-ack" "--up-to-seq" (str sseq)])
                      ea-injected (schema/parse-cli-command ["export-ack" "--up-to-seq" (str sseq)] now-ms)]
                  (and (= 0 (get ep-default "now_ms"))
                       (= (long sseq) (get ep-default "since_seq"))
                       (= (long bseq) (get ep-default "since_broadcast_seq"))
                       (= (long now-ms) (get ep-injected "now_ms"))
                       (= (long (+ now-ms 7)) (get ep-flag "now_ms"))
                       (= 0 (get-in ea-default [:cmd-map "now_ms"]))
                       (= (long now-ms) (get-in ea-injected [:cmd-map "now_ms"]))))))

;; =============================================================================
;; 3. Layer-0 Normalizers, SHA-256 Behavior CID & Bech32m Principal Invariants
;; =============================================================================

(defspec ^{:fast true
           :doc "BIP-082-W3b: Layer-0 relay URL, pubkey/principal, petname, media-type normalizers, and pure SHA-256 behavior-cid are pure and match crypto/sha256-hex."}
  prop-layer0-normalizers-idempotent 60
  (prop/for-all [host (gen/elements ["https://bitecho.org" "https://ns1.bitecho.org" "http://127.0.0.1:8080"])
                 suffix (gen/elements ["" "/" "///" "/relay/v1" "/relay/v1/" "/relay/v1/poll" "/relay/v1/send/"])
                 hex-ch (gen/elements ["a" "b" "c" "0" "9" "f"])
                 pname (gen/elements ["alice" "Bob_Node.1" "nexus-01"])
                 bs-vec (gen/vector (gen/choose 0 255) 0 150)]
                (let [raw64 (apply str (repeat 64 hex-ch))
                      spki88 (str schema/ed25519-spki-prefix-hex raw64)
                      pid (:principal-id (crypto/principal->bech32m raw64))
                      bad-pid (str (subs pid 0 (dec (count pid))) (if (str/ends-with? pid "q") "p" "q"))
                      bs (fressian/to-byte-array bs-vec)
                      u (str "  " host suffix "  ")]
                  (and (= host (schema/normalize-relay-base-url u))
                       (= host (schema/normalize-valid-relay-url u))
                       (nil? (schema/normalize-valid-relay-url "ftp://evil.example"))
                       (schema/valid-principal? pid)
                       (schema/valid-principal? (str/upper-case pid))
                       (not (schema/valid-principal? bad-pid))
                       (schema/valid-principal? raw64)
                       (schema/valid-principal? spki88)
                       (= spki88 (schema/normalize-principal-or-spki-hex (str/upper-case raw64)))
                       (= pid (schema/normalize-principal-or-spki-hex (str/upper-case pid)))
                       (schema/valid-petname? (str "@" pname))
                       (not (schema/valid-petname? raw64))
                       (not (schema/valid-petname? "alice/bob"))
                       (= (str/lower-case pname) (schema/normalize-petname (str " @" pname " ")))
                       (= "text/markdown" (schema/infer-artifact-media-type "docs/notes.md" "text/html"))
                       (= "text/html; charset=utf-8" (schema/infer-artifact-media-type "app/index.html" nil))
                       (= (str/lower-case (crypto/sha256-hex bs)) (schema/compute-behavior-cid bs))))))

;; =============================================================================
;; 4. MCP JSON-RPC / HTTP Security, Redaction & Escrow Forwarding Invariants
;; =============================================================================

(defspec ^{:fast true
           :doc "BIP-082-W3b: validate-mcp-http-bind and validate-mcp-http-request enforce loopback-only bind/origin and 1 MiB body bounds with Rule-5 :fx/diagnose."}
  prop-mcp-http-bind-and-origin-guards 60
  (prop/for-all [host (gen/elements ["127.0.0.1" "::1" "localhost" " 127.0.0.1 " nil])
                 bad-host (gen/elements ["0.0.0.0" "::" "192.168.1.5" "10.0.0.1" "evil.example.com"])
                 port (gen/choose 1 65535)
                 origin (gen/elements [nil "" "null" "http://127.0.0.1:7878" "http://localhost:3000" "http://[::1]:7878"])
                 bad-origin (gen/elements ["https://evil.com" "http://192.168.1.10:8080" "http://localhost.evil.com"])
                 body-len (gen/choose 0 schema/max-mcp-http-body-bytes)]
                (let [ok-b (schema/validate-mcp-http-bind host port)
                      bad-b (schema/validate-mcp-http-bind bad-host port)
                      ok-r (schema/validate-mcp-http-request {:method "POST" :path "/mcp" :origin origin :body-bytes body-len})
                      bad-r (schema/validate-mcp-http-request {:method "POST" :path "/mcp" :origin bad-origin :body-bytes 128})]
                  (and (:ok? ok-b) (= port (:port ok-b)) (empty? (:effects ok-b))
                       (false? (:ok? bad-b)) (= :non-loopback-mcp-bind-rejected (:error bad-b))
                       (some #(= :non-loopback-mcp-bind-rejected (:reason %)) (:effects bad-b))
                       (:ok? ok-r) (= :mcp-rpc (:route ok-r))
                       (false? (:ok? bad-r)) (= 403 (:status bad-r))
                       (some #(= :mcp-http-origin-rejected (:reason %)) (:effects bad-r))))))

(defspec ^{:fast true
           :doc "BIP-082-W3b: MCP bitecho_escrow(op=lock) forwards timeout_epoch / expires_epoch / expiry_epoch and format-mcp-tool-result redacts host-sensitive paths/IPs/PIDs."}
  prop-mcp-escrow-timeout-and-host-redaction 50
  (prop/for-all [amount (gen/choose 1 10000)
                 t-ep (gen/choose 100 1000000)
                 pid (gen/choose 1000 99999)]
                (let [r-to (schema/tool-call->cmd-map "bitecho_escrow" {"op" "lock" "to" "peer-a" "amount" amount "timeout_epoch" t-ep})
                      r-ex (schema/tool-call->cmd-map "bitecho_escrow" {"op" "lock" "to" "peer-a" "amount" amount "expiry_epoch" t-ep})
                      fmt (schema/format-mcp-tool-result
                           {"ok" true "finalized_epoch" t-ep "lan_ip" "192.168.1.42"
                            "state_dir" "/home/op/.bitecho" "events_out" "/home/op/events.jsonl"
                            "instance_lock" {"role" "single" "lock_id" "/home/op/serve.lock" "holder_pid" pid}}
                           pr-str)
                      sc (get fmt "structuredContent")
                      txt (get-in fmt ["content" 0 "text"])]
                  (and (:ok? r-to) (= "lock-intent" (get-in r-to [:cmd-map "cmd"]))
                       (= t-ep (get-in r-to [:cmd-map "timeout_epoch"]))
                       (= t-ep (get-in r-to [:cmd-map "expires_epoch"]))
                       (:ok? r-ex) (= t-ep (get-in r-ex [:cmd-map "expires_epoch"]))
                       (= t-ep (get sc "finalized_epoch"))
                       (not-any? #(contains? sc %) ["lan_ip" "state_dir" "events_out"])
                       (= {"role" "single"} (get sc "instance_lock"))
                       (not (str/includes? txt "192.168.1.42"))
                       (not (str/includes? txt "/home/op"))))))

;; =============================================================================
;; 5. Hub Routing, Signing Gate, Inbox `since_seq` & Plugin MCP App Bridge
;; =============================================================================

(let [w4b-st (hub-pers/init-light-state {:pubkey-hex "0000000000000000000000000000000000000000000000000000000000000001"}
                                        {:subnet-id "devnet.bitecho.org"})
      w4b-k0 (kernel/init-kernel-state {:genesis-cid kernel/zero-genesis-cid})
      hub-ns-set #{"hub.storage" "hub.economy" "hub.msg" "hub.sync" "hub.identity" "hub.ops" "hub.session" "hub.airgap"}]
  (defspec ^{:fast true
             :doc "BIP-082-W3b: Every verb in schema/cli-verb-catalog with a :hub-route dispatches natively through kernel :light/command."}
    prop-catalog-hub-routes-dispatch-natively 80
    (prop/for-all [v (gen/elements (vec (sort (keep (fn [[k e]] (when (:hub-route e) k)) schema/cli-verb-catalog))))]
                  (let [route (get-in schema/cli-verb-catalog [v :hub-route])
                        [_ fx] (kernel/step-one w4b-k0 {:op :light/command :genesis-cid kernel/zero-genesis-cid
                                                        :light-state w4b-st :cmd-map {"cmd" v}
                                                        :subnet-id "devnet.bitecho.org"})
                        reply (some #(when (= :reply (:op %)) %) fx)]
                    (and (keyword? route)
                         (contains? hub-ns-set (namespace route))
                         (some? reply)
                         (not= "unknown-command" (get-in reply [:payload "error"]))))))

  (defspec ^{:fast true
             :doc "BIP-082-W3b: Every :signing? true verb in schema/cli-verb-catalog fails closed with keystore-locked when privkey-bytes is nil."}
    prop-catalog-signing-verbs-fail-closed-when-locked 60
    (prop/for-all [v (gen/elements (vec (sort (keep (fn [[k e]] (when (:signing? e) k)) schema/cli-verb-catalog))))]
                  (let [res (hub-dispatch/handle-command w4b-st {"cmd" v} nil)]
                    (and (= {"ok" false "error" "keystore-locked"} (select-keys (hub-common/fx-reply res) ["ok" "error"]))
                         (= 1 (get-in res [:state :diagnostics :keystore-locked-write-rejected])))))))

(defspec ^{:fast true
           :doc "BIP-082-W3b: Plugin artifact-browser MCP app bridge enforces read-only default-deny, forces peek=true on inbox/wait, and blocks forbidden key/state cmds."}
  prop-plugin-artifact-browser-mcp-bridge-safety 50
  (prop/for-all [ro-tool (gen/elements [["bitecho_identity" {"action" "status"}]
                                        ["bitecho_discover" {"nickname" "nexus"}]
                                        ["bitecho_inbox" {"subnet_id" "bitecho.org/dev"}]])
                 mut-tool (gen/elements [["bitecho_send" {"subnet_id" "bitecho.org/dev" "text" "hi"}]
                                         ["bitecho_inbox" {"peek" false}]])
                 bad-cmd (gen/elements ["export-state" "import-state" "backup-put" "rpc-policy"])]
                (let [mk-env #(bridge/wrap-bridge-envelope
                               {"jsonrpc" "2.0" "id" "1" "method" "tools/call"
                                "params" {"name" %1 "arguments" %2}})
                      base {:transport :post-message :source-origin "https://bitecho.org"
                            :self-origin "https://bitecho.org" :source-matched? true}
                      d-ro (bridge/evaluate-bridge-request (assoc base :envelope (apply mk-env ro-tool)))
                      d-mut (bridge/evaluate-bridge-request (assoc base :envelope (apply mk-env mut-tool)))
                      d-forb (bridge/evaluate-bridge-request
                              (assoc base :policy {:mutation-policy :allow-with-confirm}
                                     :envelope (mk-env "bitecho_ctl" {"cmd" bad-cmd})))]
                  (and (:ok? d-ro) (= :execute-rpc (:action d-ro)) (= :read-only (:safety d-ro))
                       (false? (:ok? d-mut)) (= :mcp-bridge-mutation-denied (:error d-mut))
                       (false? (:ok? d-forb)) (= :mcp-bridge-forbidden-command (:error d-forb))))))

(defspec ^{:fast true
           :doc "BIP-082-W3b: Inbox since_seq filters broadcasts and 1:1 messages strictly (> cutoff), preserves peek semantics, and rejects invalid since_seq fail-closed."}
  prop-inbox-since-seq-filter-invariants 45
  (prop/for-all [bseqs (gen/vector (gen/choose 1 5000) 0 18)
                 mseqs (gen/vector (gen/choose 1 5000) 0 18)
                 cutoff (gen/choose 0 5000)
                 peek? gen/boolean]
                (let [st0 (hub-pers/init-light-state
                           {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
                           {:subnet-id "devnet.bitecho.org"})
                      bcasts (mapv #(hash-map :subnet-id "bitecho.org/welcome-01" :seq % :broadcast_seq % :from "pk-b" :text (str "b-" %)) bseqs)
                      msgs (mapv #(hash-map :subnet-id "devnet.bitecho.org" :seq % :from "pk-c" :text (str "m-" %)) mseqs)
                      out (hub-dispatch/handle-command (assoc st0 :broadcast-inbox bcasts :inbox msgs)
                                                       {"cmd" "inbox" "since_seq" cutoff "peek" peek?} nil)
                      bad (hub-dispatch/handle-command st0 {"cmd" "inbox" "since_seq" "bad"} nil)
                      resp (hub-common/fx-reply out)
                      eb (count (filter #(> (:seq %) cutoff) bcasts))
                      em (count (filter #(> (:seq %) cutoff) msgs))]
                  (and (true? (get resp "ok"))
                       (= eb (count (get resp "broadcasts")))
                       (= em (count (get resp "messages")))
                       (if peek?
                         (= [(count bcasts) (count msgs)] [(count (get-in out [:state :broadcast-inbox])) (count (get-in out [:state :inbox]))])
                         (= [(- (count bcasts) eb) (- (count msgs) em)]
                            [(count (get-in out [:state :broadcast-inbox])) (count (get-in out [:state :inbox]))]))
                       (= "invalid-since-seq" (hub-common/fx-reply bad "error"))
                       (= 1 (get-in bad [:state :diagnostics :inbox-invalid-since-seq]))))))

(defspec ^{:fast true
           :doc "BIP-082-W3b Rule 6: CLI flag inventory, ctl/shuttle/web-release/statusz/faucet-claim verbs, and daemon/serve/cache/PQC flags parse deterministically."}
  prop-rule6-cli-flag-and-shuttle-inventory 45
  (prop/for-all [port (gen/choose 1024 65535)
                 skew (gen/choose -5 50)
                 sseq gen/nat
                 bseq gen/nat]
                (let [flags (set schema/known-command-flags)
                      cid (apply str (repeat 64 "c"))
                      p-srv (schema/parse-light-node-args
                             ["serve" "--control-port" (str port) "--max-epoch-skew" (str skew)
                              "--trusted-deploy-authorities" "none" "--auto-update-force-http"
                              "--cold-root-recovery-cid" cid "--network-genesis-cid" cid
                              "--max-cache-bytes" "536870912" "--min-free-disk-pct" "10"
                              "--state-save-warn-ms" "200" "--sig-alg" "mldsa65"
                              "--require-pqc-identity" "--require-pqc"])
                      p-ctl (schema/parse-light-node-args ["ctl" "--state-dir" "/tmp/s1" "export-poll" "--since-seq" (str sseq) "--since-broadcast-seq" (str bseq)])
                      m-ep (schema/build-cmd-map (:ctl-subverb p-ctl) (:ctl-args p-ctl))
                      m-fc (schema/build-cmd-map "faucet-claim" ["--invite-code" "INV-1" "--faucet-url" "https://faucet.ingress.bitecho.org"])
                      m-stz (schema/build-cmd-map "statusz" ["--peer" "ns1" "--relay-only" "--timeout-ms" "2500"])
                      m-wr (schema/build-cmd-map "web-release-publish" ["--release-cid" cid "--seq" "2"])]
                  (and (every? flags ["--peek" "--no-poll" "--subnets" "--non-destructive" "--trusted-deploy-authorities"
                                      "--keystore-passphrase-file" "--slot" "--auto-update-force-http" "--cold-root-recovery-cid"
                                      "--network-genesis-cid" "--max-cache-bytes" "--principal-id" "--sig-alg"
                                      "--require-pqc-identity" "--faucet-url" "--invite-code" "--dac-file" "--revoked-epoch"])
                       (not (contains? schema/all-recognized-cli-verbs-set "daemon"))
                       (not= :daemon (:mode (schema/parse-light-node-args ["daemon" "status"])))
                       (= :daemon (:mode (schema/parse-light-node-args ["ctl" "ensure"])))
                       (= :help (:mode (schema/parse-light-node-args ["-h"])))
                       (= [:serve (long port) (max 1 (long skew)) #{} true cid cid 536870912 10 200 "mldsa65" true true]
                          [(:mode p-srv) (:control-port p-srv) (:max-epoch-skew p-srv) (:trusted-deploy-authorities p-srv)
                           (:auto-update-force-http? p-srv) (:cold-root-recovery-cid p-srv) (:network-genesis-cid p-srv)
                           (:max-cache-bytes p-srv) (:min-free-disk-pct p-srv) (:state-save-warn-ms p-srv)
                           (:sig-alg p-srv) (:require-pqc-identity? p-srv) (:require-pqc? p-srv)])
                       (= [:ctl "/tmp/s1" (long sseq) (long bseq)]
                          [(:mode p-ctl) (:state-dir p-ctl) (get m-ep "since_seq") (get m-ep "since_broadcast_seq")])
                       (= ["ctl" "INV-1"] [(get (schema/desugar-cli-cmd-map m-fc) "canonical_cmd") (get m-fc "invite_code")])
                       (= ["get" true 2500] [(get (schema/desugar-cli-cmd-map m-stz) "canonical_cmd") (get m-stz "relay_only") (get m-stz "timeout_ms")])
                       (= ["put" 2] [(get (schema/desugar-cli-cmd-map m-wr) "canonical_cmd") (get m-wr "seq")])))))

(deftest ^:fast cli-tokenizer-flags-and-help-contracts-test
  (testing "Tokenizer, shuttle/artifact/DAC flags, --trusted-dac-anchors clearance, --help, and faucet Spend-DAC surfacing"
    (is (= ["send" "--to" "bob" "--message" "quote \"here\" works"]
           (schema/tokenize-cli-string "send --to bob --message \"quote \\\"here\\\" works\"")))
    (is (= [{"cmd" "status"} {"cmd" "identity"}]
           (mapv (fn [s] {"cmd" (second (re-find #"\"cmd\":\"([^\"]+)\"" s))})
                 (schema/split-jsonl-commands "{\"cmd\":\"status\"}{\"cmd\":\"identity\"}"))))
    (let [help-root (schema/public-help-payload)
          help-vcs (schema/public-help-payload "vcs")
          dac-clear (schema/reconcile-trusted-dac-anchors
                     {:trusted-dac-anchors #{"aaaa"}}
                     (schema/parse-trusted-dac-anchors-arg ["--clear-trusted-dac-anchors"]))
          st0 (hub-pers/init-light-state
               {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
               {:subnet-id "devnet.bitecho.org"})
          committed (hub-sync/commit-faucet-claim-outcome
                     st0 {:holder-pubkey (:pubkey st0) :network-uri "devnet.bitecho.org" :faucet-url "https://faucet.ingress.bitecho.org"}
                     {:ok? true :status 200 :parsed {"dac_id" "vdac-1" "vault_id" "vault-1" "cap" 1000
                                                     "spend_dac" {"dac_id" "vdac-1" "secret_proof" "hidden"}}})
          st-resp (hub-common/fx-reply (hub-dispatch/handle-command (:state committed) {"cmd" "status"} nil))]
      (is (and (true? (get help-root "ok"))
               (= schema/canonical-cli-verbs (get help-root "verbs"))
               (= "get" (get help-vcs "canonical_verb"))
               (= :clear (:action dac-clear))
               (empty? (:anchors dac-clear))
               (= 1 (get st-resp "faucet_spend_dac_count"))
               (nil? (get (first (get st-resp "faucet_spend_dacs")) "spend_dac")))))))
