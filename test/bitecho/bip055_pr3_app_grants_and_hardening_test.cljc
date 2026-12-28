(ns bitecho.bip055-pr3-app-grants-and-hardening-test
  "Strict TDD & Generative Property Tests for BIP-055 PR 3 (Rules 1-6):
   - Pure per-`(app_origin, cid, scope)` session grant state machine (`artifact_browser.cljc`).
   - Axiom M1: sensitive reads (`inbox_list`, `bitecho_chat` `list`/`history`, `artifact_get`,
     `rpc-responses`) require explicit `:sensitive-read` grant (never ambient `:public-read`).
   - Axiom M2: independent key-holder pointer verification (`verify-app-grant-identity`)
     fails closed on forged `app_origin`, CID mismatch, or unverified pointer signature.
   - Axiom L1: `/sandbox-frame` restricts to `GET`/`HEAD` (`405` otherwise) + `browser.js`
     has a bounded `/sandbox-frame` ready/mounted timeout.
   - Axiom L2: `browser.js` `stripCallerAppFields` rejects nesting depth > 16."
  (:require [bitecho.index.artifact-browser :as ab]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex-64
  (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(def ^:private gen-authority
  (gen/fmap #(str "302a300506032b6570032100" %) gen-hex-64))

(def ^:private gen-safe-path
  (gen/fmap (fn [[dir file ext]] (str dir "/" file ext))
            (gen/tuple (gen/elements ["plans" "apps" "docs" "web"])
                       (gen/elements ["mealy-studio" "notes" "index" "report"])
                       (gen/elements [".html" ".md" ".json"]))))

(deftest prop-app-origin-roundtrip-and-malformed-rejection
  (testing "Generative: parse-app-origin roundtrips valid bitecho-app:// origins and rejects traversal/external schemes"
    (let [res (tc/quick-check
               50
               (prop/for-all [auth gen-authority
                              path gen-safe-path]
                             (let [origin (str "bitecho-app://" auth "/" path)
                                   parsed (ab/parse-app-origin origin)]
                               (and (true? (:ok? parsed))
                                    (= auth (:authority parsed))
                                    (= path (:path parsed))))))]
      (is (true? (:result res)) (pr-str res)))
    (is (false? (:ok? (ab/parse-app-origin "https://evil.example/app.html"))))
    (is (false? (:ok? (ab/parse-app-origin "bitecho-app://bad..auth/../secret.html"))))
    (is (false? (:ok? (ab/parse-app-origin "bitecho-app://onlyauth"))))))

(deftest prop-app-grant-lifecycle-cid-rotation-scope-isolation-and-ttl
  (testing "Generative: grant is pinned to [app-origin cid scope], expires at TTL, and never escalates across scopes or CIDs"
    (let [res (tc/quick-check
               50
               (prop/for-all [auth gen-authority
                              path gen-safe-path
                              cid1 gen-hex-64
                              cid2 gen-hex-64
                              t0 (gen/choose 1000000 9000000)]
                             (let [origin (str "bitecho-app://" auth "/" path)
                                   st0 (ab/init-app-grant-state {:ttl-ms 60000 :max-grants 8})
                                   [st1 eff1] (ab/transition-app-grants
                                               st0
                                               {:type :grant :app-origin origin :cid cid1 :scope :sensitive-read :now-ms t0})
                                   chk-same (ab/check-app-grant st1 origin cid1 :sensitive-read (+ t0 1000))
                                   chk-mut (ab/check-app-grant st1 origin cid1 :mutation (+ t0 1000))
                                   chk-expired (ab/check-app-grant st1 origin cid1 :sensitive-read (+ t0 60001))
                                   chk-rot (if (= cid1 cid2)
                                             {:granted? false}
                                             (ab/check-app-grant st1 origin cid2 :sensitive-read (+ t0 1000)))
                                   [st2 eff2] (ab/transition-app-grants st1 {:type :revoke :app-origin origin :cid cid1})
                                   chk-revoked (ab/check-app-grant st2 origin cid1 :sensitive-read (+ t0 1000))]
                               (and (true? (:granted? chk-same))
                                    (false? (:granted? chk-mut))
                                    (false? (:granted? chk-expired))
                                    (false? (:granted? chk-rot))
                                    (false? (:granted? chk-revoked))
                                    (= :fx/diagnose (:fx/type (first eff1)))
                                    (= :app-grant-approved (:reason (first eff1)))
                                    (= :fx/diagnose (:fx/type (first eff2)))
                                    (= :app-grant-revoked (:reason (first eff2)))))))]
      (is (true? (:result res)) (pr-str res)))))

(deftest test-axiom-m1-sensitive-reads-require-grant-and-never-ambient
  (testing "Axiom M1: stranger-signed pointer app calling inbox_list / chat history / artifact_get / rpc-responses requires :sensitive-read"
    (is (= :public-read (ab/classify-app-rpc-scope "ping" nil nil)))
    (is (= :public-read (ab/classify-app-rpc-scope "tools/list" nil nil)))
    (is (= :public-read (ab/classify-app-rpc-scope "tools/call" "bitecho_node" {"op" "status"})))
    (is (= :sensitive-read (ab/classify-app-rpc-scope "tools/call" "bitecho_node" {"op" "inbox_list"})))
    (is (= :sensitive-read (ab/classify-app-rpc-scope "tools/call" "bitecho_chat" {"op" "history"})))
    (is (= :sensitive-read (ab/classify-app-rpc-scope "tools/call" "bitecho_storage" {"op" "artifact_get"})))
    (is (= :sensitive-read (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "rpc-responses"})))
    (is (= :mutation (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "rpc" "args" {"op" "mealy/launch"}})))
    (is (= :mutation (ab/classify-app-rpc-scope "tools/call" "bitecho_send" {"text" "hi"})))
    (is (= :forbidden (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "export-keys"})))))

(deftest test-sci-repl-studio-rpc-scope-classification-and-grant-isolation
  (testing "SCI REPL Studio: sci-eval classifies as :mutation and is never auto-allowed by :sensitive-read grant"
    (is (= :mutation
           (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl"
                                      {"cmd" "rpc" "args" {"peer" "302a300506032b6570032100abcd"
                                                           "op" "sci-eval"
                                                           "expr" "(bitecho.repl/status)"}})))
    (let [origin "bitecho-app://302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62/plans/sci-repl-studio.html"
          cid    "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9"
          st0    (ab/init-app-grant-state {:ttl-ms 60000 :max-grants 8})
          [st1 _] (ab/transition-app-grants st0 {:type :grant :app-origin origin :cid cid :scope :sensitive-read :now-ms 1000})]
      (is (true? (:granted? (ab/check-app-grant st1 origin cid :sensitive-read 2000))))
      (is (false? (:granted? (ab/check-app-grant st1 origin cid :mutation 2000))))))

  (testing "SCI REPL Studio: read-only peer-RPC diagnostic ops classify as :sensitive-read"
    (doseq [op ["status" "peers" "diagnostics" "epoch" "subnets"]]
      (is (= :sensitive-read
             (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl"
                                        {"cmd" "rpc" "args" {"peer" "302a300506032b6570032100abcd" "op" op}}))
          (str "Expected :sensitive-read for peer-RPC op " op))))

  (testing "SCI REPL Studio: privileged/unknown peer-RPC ops remain strictly :forbidden"
    (doseq [op ["devops-admin" "host-metrics" "service-status" "log-tail" "unknown-op" ""]]
      (is (= :forbidden
             (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl"
                                        {"cmd" "rpc" "args" {"peer" "302a300506032b6570032100abcd" "op" op}}))
          (str "Expected :forbidden for peer-RPC op " op)))))

(deftest test-axiom-m2-independent-key-holder-pointer-verification
  (let [auth "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"
        path "plans/mealy-studio.html"
        cid  "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9"
        origin (str "bitecho-app://" auth "/" path)]
    (testing "Valid independently verified pointer passes"
      (let [res (ab/verify-app-grant-identity
                 {:app-origin origin
                  :app-cid cid
                  :pointer-authority auth
                  :pointer-path path
                  :pointer-target-cid cid
                  :pointer-sig-ok? true})]
        (is (true? (:ok? res)))
        (is (= [origin cid] (:grant-key res)))))

    (testing "Forged app_origin, CID mismatch, or unverified pointer fails closed"
      (is (= :app-origin-pointer-unverified
             (:error (ab/verify-app-grant-identity
                      {:app-origin origin
                       :app-cid cid
                       :pointer-authority auth
                       :pointer-path path
                       :pointer-target-cid cid
                       :pointer-sig-ok? false}))))
      (is (= :app-origin-authority-mismatch
             (:error (ab/verify-app-grant-identity
                      {:app-origin origin
                       :app-cid cid
                       :pointer-authority "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                       :pointer-path path
                       :pointer-target-cid cid
                       :pointer-sig-ok? true}))))
      (is (= :app-origin-cid-mismatch
             (:error (ab/verify-app-grant-identity
                      {:app-origin origin
                       :app-cid cid
                       :pointer-authority auth
                       :pointer-path path
                       :pointer-target-cid "0000000000000000000000000000000000000000000000000000000000000000"
                       :pointer-sig-ok? true})))))))

(deftest test-lumen-h2-h3-smuggle-stripping-and-bc-shape-validation
  (testing "Lumen H2: canonical sessionId/session_id/to smuggling detection & deep caller-field stripping"
    (is (true? (ab/contains-smuggled-session-key? {"cmd" "rpc" "sessionId" "victim-session-123"})))
    (is (true? (ab/contains-smuggled-session-key? {"cmd" "rpc" "args" {"session_id" "victim-1"}})))
    (is (true? (ab/contains-smuggled-session-key? {"cmd" "rpc" "args" {"to" "victim-peer"}})))
    (is (false? (ab/contains-smuggled-session-key? {"cmd" "rpc" "args" {"peer" "pk" "op" "mealy/list"}})))
    (let [stripped (ab/strip-caller-app-fields
                    {"name" "bitecho_ctl"
                     "arguments" {"cmd" "rpc"
                                  "capability_scope" "elevated"
                                  "app_origin" "bitecho-app://evil/x.html"
                                  "args" {"peer" "pk" "op" "mealy/launch" "appCid" "deadbeef"}}})]
      (is (true? (:ok? stripped)))
      (is (nil? (get-in stripped [:value "arguments" "capability_scope"])))
      (is (nil? (get-in stripped [:value "arguments" "app_origin"])))
      (is (nil? (get-in stripped [:value "arguments" "args" "appCid"])))
      (is (= "mealy/launch" (get-in stripped [:value "arguments" "args" "op"]))))
    (let [deep-obj (reduce (fn [acc _] {"a" acc}) {"app_origin" "evil"} (range 18))]
      (is (= {:ok? false :error :relay-params-depth-exceeded}
             (ab/strip-caller-app-fields deep-obj)))))

  (testing "Lumen H3: reply_channel reflection rejected, responses ignored, non-map args -> -32602"
    (is (false? (mcp-bridge/valid-bc-reply-channel? "bitecho-mcp-v1")))
    (is (true? (mcp-bridge/valid-bc-reply-channel? "bitecho-mcp-v1/reply/0123456789abcdef01234567")))
    (is (= :ignore (:action (ab/validate-attributed-bc-request {"jsonrpc" "2.0" "id" 302 "result" {"ok" true}}))))
    (let [bad (ab/validate-attributed-bc-request
               {"jsonrpc" "2.0" "id" 303 "method" "tools/call"
                "params" {"name" "bitecho_ctl" "arguments" {"cmd" "rpc" "args" "not-a-map"}}})]
      (is (= :reject (:action bad)))
      (is (= -32602 (:code bad))))))

#?(:clj
   (deftest test-pr3-l1-l2-shell-hardening-invariants
     (let [html (slurp "web/app/browser/index.html")
           js (slurp "web/app/browser/browser.js")
           css (slurp "web/app/browser/browser.css")
           fn-cljs (slurp "src/bitecho/full_node_main.cljs")
           http-clj (slurp "src/bitecho/shell/http.clj")
           asset-res (ab/validate-artifact-browser-assets {:html html :js js :css css})]
       (testing "Axiom L1: /sandbox-frame timeout in browser.js + strict GET/HEAD method check in Node & JVM"
         (is (str/includes? js "SANDBOX_MOUNT_TIMEOUT_MS"))
         (is (str/includes? js "sandbox-frame-timeout"))
         (is (str/includes? fn-cljs "Method Not Allowed"))
         (is (str/includes? http-clj "Method Not Allowed")))
       (testing "Axiom L2: browser.js rejects params nesting depth > 16"
         (is (str/includes? js "relay-params-depth-exceeded")))
       (testing "SCI REPL Studio relay allowlist and quick-bookmark pass asset validation"
         (is (true? (:ok? asset-res)) (str "Asset validation errors: " (:errors asset-res)))
         (is (str/includes? js "ALLOWED_SCI_RPC_OPS"))
         (is (str/includes? js "\"sci-eval\""))
         (is (str/includes? js "\"datalog-query\""))
         (is (str/includes? js "\":datalog-query\""))
         (is (str/includes? html "SCI REPL Studio"))
         (is (str/includes? html "plans/sci-repl-studio.html"))))))

(deftest test-datalog-query-browser-rpc-scope-classification
  (testing "FIX-BROWSER-DATALOG-QUERY-ALLOWLIST: unpaid datalog-query -> :sensitive-read, paid -> :paid-mutation, unknown/plugin -> :forbidden"
    (let [peer "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          payment {"max_price_ech" 25 "settlement_mode" "escrow"}]
      (doseq [op ["datalog-query" ":datalog-query" :datalog-query]]
        (is (= :sensitive-read
               (ab/classify-app-rpc-scope
                "tools/call" "bitecho_ctl"
                {"cmd" "rpc" "args" {"peer" peer "op" op}}))
            (str "Expected unpaid " op " to classify as :sensitive-read"))
        (is (= :paid-mutation
               (ab/classify-app-rpc-scope
                "tools/call" "bitecho_ctl"
                {"cmd" "rpc" "args" {"peer" peer "op" op "payment" payment}}))
            (str "Expected nested-payment " op " to classify as :paid-mutation"))
        (is (= :paid-mutation
               (ab/classify-app-rpc-scope
                "tools/call" "bitecho_ctl"
                {"cmd" "rpc" "payment" payment "args" {"peer" peer "op" op}}))
            (str "Expected top-level-payment " op " to classify as :paid-mutation"))
        (is (= :paid-mutation
               (ab/classify-app-rpc-scope
                "tools/call" "bitecho_ctl"
                {"cmd" "rpc" "args" {"peer" peer "op" op "payload" {"query" "[:find ?e]" "payment" payment}}}))
            (str "Lumen M1: Expected args.payload.payment " op " to classify as :paid-mutation"))
        (is (= :paid-mutation
               (ab/classify-app-rpc-scope
                "tools/call" "bitecho_ctl"
                {"cmd" "rpc" "payload" {:payment payment} "args" {"peer" peer "op" op}}))
            (str "Lumen M1: Expected top-level payload.:payment " op " to classify as :paid-mutation")))
      ;; Lumen M1: strip-payment-fields strips payment inside payload (top-level & under args)
      (let [stripped (ab/strip-payment-fields
                      {"cmd" "rpc"
                       "payload" {"query" "[:find ?e]" "payment" payment :payment payment}
                       "args" {"op" "datalog-query"
                               "payload" {"query" "[:find ?e]" "payment" payment :payment payment}}})]
        (is (nil? (get-in stripped ["payload" "payment"])))
        (is (nil? (get-in stripped ["payload" :payment])))
        (is (nil? (get-in stripped ["args" "payload" "payment"])))
        (is (nil? (get-in stripped ["args" "payload" :payment])))
        (is (= "[:find ?e]" (get-in stripped ["args" "payload" "query"]))))
      (doseq [op ["plugin.echo-calc/eval" ":plugin.echo-calc/eval" "plugin.foo/bar" "unknown-op" "admin/wipe"]]
        (is (= :forbidden
               (ab/classify-app-rpc-scope
                "tools/call" "bitecho_ctl"
                {"cmd" "rpc" "args" {"peer" peer "op" op}}))
            (str "Expected unpaid " op " to remain :forbidden"))
        (is (= :forbidden
               (ab/classify-app-rpc-scope
                "tools/call" "bitecho_ctl"
                {"cmd" "rpc" "args" {"peer" peer "op" op "payment" payment}}))
            (str "Expected paid " op " to remain :forbidden")))
      ;; Paid datalog-query NEVER reuses cached 30-min :mutation or :sensitive-read grant
      (let [origin "bitecho-app://302a300506032b6570032100abcd/plans/datalog-demo.html"
            cid (apply str (repeat 64 "d"))
            [st1 _] (ab/transition-app-grants (ab/init-app-grant-state)
                                              {:type :grant :app-origin origin :cid cid :scope :mutation :now-ms 1000})
            [st2 _] (ab/transition-app-grants st1
                                              {:type :grant :app-origin origin :cid cid :scope :sensitive-read :now-ms 1001})]
        (is (true? (:granted? (ab/check-app-grant st2 origin cid :sensitive-read 2000))))
        (is (false? (:granted? (ab/check-app-grant st2 origin cid :paid-mutation 2000))))
        (is (= :paid-mutation-per-call-required (:reason (ab/check-app-grant st2 origin cid :paid-mutation 2000)))))))

  (testing "Generative check: datalog-query scope depends strictly on payment presence (incl. payload); unknown/plugin ops stay :forbidden"
    (let [res (tc/quick-check
               50
               (prop/for-all [dl-op (gen/elements ["datalog-query" ":datalog-query" :datalog-query])
                              bad-op (gen/elements ["plugin.calc/run" ":plugin.calc/run" "plugin.x/y" "evil-op" "exec"])
                              pay-loc (gen/elements [:none :top :nested-args :top-payload :nested-payload])
                              price (gen/choose 1 1000)]
                             (let [pay {"max_price_ech" price}
                                   has-pay? (not= :none pay-loc)
                                   dl-args (case pay-loc
                                             :none {"cmd" "rpc" "args" {"op" dl-op}}
                                             :top {"cmd" "rpc" "payment" pay "args" {"op" dl-op}}
                                             :nested-args {"cmd" "rpc" "args" {"op" dl-op "payment" pay}}
                                             :top-payload {"cmd" "rpc" "payload" {"payment" pay} "args" {"op" dl-op}}
                                             :nested-payload {"cmd" "rpc" "args" {"op" dl-op "payload" {"payment" pay}}})
                                   stripped (ab/strip-payment-fields dl-args)
                                   bad-args (if has-pay?
                                              {"cmd" "rpc" "args" {"op" bad-op "payment" pay}}
                                              {"cmd" "rpc" "args" {"op" bad-op}})]
                               (and (= (if has-pay? :paid-mutation :sensitive-read)
                                       (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" dl-args))
                                    (= :sensitive-read
                                       (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" stripped))
                                    (= :forbidden
                                       (ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" bad-args))))))]
      (is (true? (:result res)) (pr-str res)))))
