(ns bitecho.wave18b-cli-repl-expr-and-env2-wire-test
  "Wave 18B (`BUG-CLI-REPL-EXPR-FLAG-INVENTORY` + 17C `L1` Node.js zero-backref Envelope v2 wire
   serialization) RED-first generative, Rule 6 flag-inventory, and static-ratchet tests."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.cli :as cli]
            [bitecho.rpc.envelope-v2 :as env2]
            #?(:clj [clojure.java.io :as io])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-ed-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave18b-ed25519-seed"))))

(def ^:private test-ed-pub-hex
  (basalt/bytes->hex (:public test-ed-kp)))

(def ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(def ^:private test-mldsa-kp
  (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "wave18b-mldsa65-seed"))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-mldsa-kp)
   :signer-sk (:private-key test-mldsa-kp)})

(def ^:private gen-safe-token
  (gen/fmap (fn [s] (str "id-" s))
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-clj-expr
  (gen/let [a (gen/choose 1 1000)
            b (gen/choose 1 1000)]
    (str "(+ " a " " b ")")))

(defspec ^{:doc "BUG-CLI-REPL-EXPR-FLAG-INVENTORY: ctl repl/rpc/rpc-policy flags (--expr, --allow, --tier, --ttl-ms) validate cleanly and parse exact domain command maps, while typos still fail closed."}
  prop-ctl-repl-rpc-flags-validate-and-parse 50
  (prop/for-all [sid gen-safe-token
                 peer gen-safe-token
                 expr gen-clj-expr
                 req-id gen-safe-token
                 tier (gen/elements ["read" "eval" "admin"])
                 ttl-ms (gen/choose 1000 600000)]
                (let [repl-toks ["--session-id" sid "--peer" peer "--expr" expr "--req-id" req-id]
                      rpc-toks ["--session-id" sid "--op" "sci-eval" "--expr" expr "--req-id" req-id]
                      pol-toks ["--peer" peer "--allow" "sci-eval,status" "--tier" tier "--ttl-ms" (str ttl-ms)]
                      bad-toks ["--session-id" sid "--exprr" expr]
                      v-repl (cli/validate-ctl-flags "repl" repl-toks)
                      v-rpc (cli/validate-ctl-flags "rpc" rpc-toks)
                      v-pol (cli/validate-ctl-flags "rpc-policy" pol-toks)
                      v-bad (cli/validate-ctl-flags "repl" bad-toks)
                      m-repl (cli/build-cmd-map "repl" repl-toks)
                      m-rpc (cli/build-cmd-map "rpc" rpc-toks)
                      m-pol (cli/build-cmd-map "rpc-policy" pol-toks)]
                  (and (:ok? v-repl)
                       (:ok? v-rpc)
                       (:ok? v-pol)
                       (not (:ok? v-bad))
                       (= "repl" (get m-repl "cmd"))
                       (= sid (get m-repl "session_id"))
                       (= peer (get m-repl "peer"))
                       (= expr (get m-repl "expr"))
                       (= req-id (get m-repl "req_id"))
                       (= "rpc" (get m-rpc "cmd"))
                       (= expr (get m-rpc "expr"))
                       (= "rpc-policy" (get m-pol "cmd"))
                       (= "sci-eval,status" (get m-pol "allow"))
                       (= tier (get m-pol "tier"))
                       (= (str ttl-ms) (get m-pol "ttl_ms"))))))

(defspec ^{:doc "Zero-backref wire encoding parity: core-mesh/encode-agent-envelope-wire succeeds on signed v2 RPC envelopes where naive fressian/encode-wire fails with :env2-forbidden-wire-backref."}
  prop-encode-agent-envelope-wire-zero-backref-parity 25
  (prop/for-all [req-id gen-safe-token
                 n (gen/choose 1 50000)]
                (let [req {:bitecho/type :rpc-req
                           :type :rpc-req
                           :req-id req-id
                           :op :pointer-get
                           :payload {:seq n}
                           :ts-ms 1797988000000}
                      det (core-mesh/wrap-agent-event-detailed
                           req test-ed-pub-hex test-ed-priv-bytes nil
                           {:envelope-v2-emit? true
                            :peer-id "ns1"
                            :peer-supports-v2? true
                            :net-uri env2/default-net-uri
                            :mldsa65-signer test-mldsa-signer})
                      env-v2 (:envelope det)
                      good-bytes (core-mesh/encode-agent-envelope-wire env-v2)
                      canon-bytes (env2/canonical-envelope-v2-bytes env-v2)
                      good-dec (env2/decode-inbound-wire-v1-or-v2 good-bytes {:net-uri env2/default-net-uri})
                      jvm-backref-rejected?
                      #?(:clj (let [bad-dec (env2/decode-inbound-wire-v1-or-v2
                                             (fressian/encode-wire env-v2)
                                             {:net-uri env2/default-net-uri})]
                                (and (not (:ok? bad-dec))
                                     (= :env2-forbidden-wire-backref (:error bad-dec))))
                         :cljs true)]
                  (and (= :v2 (:wire-version det))
                       (= (vec canon-bytes) (vec good-bytes))
                       (:ok? good-dec)
                       (= 2 (:wire-version good-dec))
                       (= :rpc/call (:type good-dec))
                       jvm-backref-rejected?))))

(deftest public-help-repl-rpc-catalog-test
  (testing "Rule 6: public-help-payload exposes --allow, --expr, --tier, --ttl-ms and per-verb help for repl, rpc, rpc-policy"
    (let [root-help (cli/public-help-payload)
          flag-set (set (get root-help "flags"))
          h-repl (cli/public-help-payload "repl")
          h-rpc (cli/public-help-payload "rpc")
          h-pol (cli/public-help-payload "rpc-policy")]
      (doseq [f ["--allow" "--expr" "--tier" "--ttl-ms"]]
        (is (contains? flag-set f) (str "Missing flag in public-help-payload: " f))
        (is (contains? cli/ctl-allowed-flags-set f) (str "Missing flag in ctl-allowed-flags-set: " f)))
      (is (true? (get h-repl "ok")))
      (is (some #(= "--expr" %) (get h-repl "key_flags")))
      (is (true? (get h-rpc "ok")))
      (is (some #(= "--expr" %) (get h-rpc "key_flags")))
      (is (true? (get h-pol "ok")))
      (is (every? (set (get h-pol "key_flags")) ["--allow" "--tier" "--ttl-ms"])))))

#?(:clj
   (deftest rule6-cli-parsed-flags-inventory-parity-and-node-main-wire-ratchet-test
     (testing "Rule 6 automated inventory: EVERY flag parsed via extract-flag-value(s)/has-flag? in cli.cljc is present in ctl-allowed-flags-set"
       (let [src (slurp (io/file "src/bitecho/light_node/cli.cljc"))
             parsed-flags (->> (re-seq #"(?:extract-flag-value|has-flag\?|extract-flag-values)\s+[^\n]*?\"(--[a-z0-9-]+)\"" src)
                               (map second)
                               set)
             missing (vec (sort (remove cli/ctl-allowed-flags-set parsed-flags)))]
         (is (pos? (count parsed-flags)))
         (is (empty? missing) (str "Flags parsed in cli.cljc missing from ctl-allowed-flags-set: " missing))))

     (testing "Wave 18B L1 ratchet: src/bitecho/node_main.cljs has 0 raw (fressian/encode-wire ...) calls and routes outbound envelopes through core-mesh/encode-agent-envelope-wire (directly + via light_node_shared.cljc)"
       (let [src (slurp (io/file "src/bitecho/node_main.cljs"))
             shared-src (slurp (io/file "src/bitecho/shell/light_node_shared.cljc"))
             raw-encode-wire (re-seq #"\(fressian/encode-wire\s" src)
             canon-encode-wire (re-seq #"core-mesh/encode-agent-envelope-wire" src)
             shared-canon (re-seq #"core-mesh/encode-agent-envelope-wire" shared-src)]
         (is (empty? raw-encode-wire) (str "Found raw fressian/encode-wire calls in node_main.cljs: " (count raw-encode-wire)))
         (is (>= (count canon-encode-wire) 2) (str "Expected >= 2 core-mesh/encode-agent-envelope-wire sites in node_main.cljs, got " (count canon-encode-wire)))
         (is (>= (count shared-canon) 3) (str "Expected >= 3 core-mesh/encode-agent-envelope-wire sites in light_node_shared.cljc, got " (count shared-canon)))))))
