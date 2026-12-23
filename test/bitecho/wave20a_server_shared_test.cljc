(ns bitecho.wave20a-server-shared-test
  "Wave 20A (Northstar S2/S4/S6): RED-first `test.check` generative & parity tests for
   canonical cross-platform server helpers lifted from `full_node_main.cljs` and
   `shell/http.clj` into `bitecho.shell.server-shared`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.set :as set])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- str->bytes [s]
  (fressian/utf8->bytes (str s)))

(deftest prop-find-header-end-idx-invariants
  (testing "find-header-end-idx locates first CRLFCRLF across arbitrary byte prefixes/suffixes"
    (let [safe-byte (gen/such-that #(and (not= % 13) (not= % 10)) (gen/choose 0 127))
          res (tc/quick-check
               50
               (prop/for-all [prefix (gen/vector safe-byte 0 32)
                              suffix (gen/vector (gen/choose 0 127) 0 16)
                              present? gen/boolean]
                             (let [raw (if present?
                                         (vec (concat prefix [13 10 13 10] suffix))
                                         prefix)
                                   buf #?(:clj (byte-array raw)
                                          :cljs (js/Uint8Array. (clj->js raw)))
                                   idx (server-shared/find-header-end-idx buf)]
                               (if present?
                                 (= (+ (count prefix) 4) idx)
                                 (nil? idx)))))]
      (is (:pass? res) (pr-str res))))
  (testing "explicit len bound ignores CRLFCRLF past len"
    (let [buf (str->bytes "GET / HTTP/1.1\r\n\r\nbody")]
      (is (= 18 (server-shared/find-header-end-idx buf)))
      (is (= 18 (server-shared/find-header-end-idx buf 18)))
      (is (nil? (server-shared/find-header-end-idx buf 17))))))

(deftest prop-step-atom-pair-and-cursor-invariants
  (testing "step-atom-pair! atomically applies [st' res] and returns res"
    (let [res (tc/quick-check
               40
               (prop/for-all [deltas (gen/vector (gen/choose -50 50) 1 20)]
                             (let [a (atom {:total 0 :steps 0})
                                   outs (mapv (fn [d]
                                                (server-shared/step-atom-pair!
                                                 a
                                                 (fn [st]
                                                   (let [st' (-> st
                                                                 (update :total + d)
                                                                 (update :steps inc))]
                                                     [st' (:total st')]))))
                                              deltas)]
                               (and (= (count deltas) (:steps @a))
                                    (= (reduce + 0 deltas) (:total @a))
                                    (= (last outs) (:total @a))))))]
      (is (:pass? res) (pr-str res))))
  (testing "make-atom-cursor provides isolated IDeref/IAtom lens into a single root atom"
    (let [root (atom {:a {:x 1} :b []})
          ca (server-shared/make-atom-cursor root [:a])
          cb (server-shared/make-atom-cursor root [:b])]
      (is (= {:x 1} @ca))
      (swap! ca update :x inc)
      (swap! cb conj :ok)
      (is (= {:x 2} @ca))
      (is (= [:ok] @cb))
      (is (= {:a {:x 2} :b [:ok]} @root))
      (reset! ca {:x 99})
      (is (= {:x 99} @ca))
      (is (= [:ok] @cb)))))

(deftest prop-verify-relay-replication-auth-invariants
  (testing "verify-relay-replication-auth matches fail-closed semantics across header/secret combinations"
    (let [fake-hmac (fn [secret ep body]
                      (when (and secret (pos? (count secret)))
                        (str "hmac:" secret ":" ep ":" (count (or body "")))))
          eq-fn (fn [a b] (= a b))
          res (tc/quick-check
               50
               (prop/for-all [replicated? gen/boolean
                              secret (gen/one-of [(gen/return nil) (gen/return "") gen/string-alphanumeric])
                              ep (gen/elements ["/relay/v1/send" "/relay/v1/ack"])
                              body gen/string-alphanumeric
                              tamper? gen/boolean]
                             (let [expected (fake-hmac secret ep body)
                                   auth-hdr (cond
                                              (nil? expected) ""
                                              tamper? (str expected "x")
                                              :else expected)
                                   out (server-shared/verify-relay-replication-auth
                                        {:replicated-header (if replicated? "TRUE" "false")
                                         :auth-header auth-hdr
                                         :secret-bytes secret
                                         :endpoint ep
                                         :body-bytes body
                                         :compute-hmac-fn fake-hmac
                                         :timing-safe-eq-fn eq-fn})]
                               (cond
                                 (not replicated?)
                                 (= {:ok? true :replicated? false} out)

                                 (and (some? expected) (not tamper?))
                                 (= {:ok? true :replicated? true} out)

                                 :else
                                 (= {:ok? false :error :unauthorized-replication} out)))))]
      (is (:pass? res) (pr-str res))))
  (testing "fallback-verify-fn is honored only when no shared secret is configured"
    (is (= {:ok? true :replicated? true}
           (server-shared/verify-relay-replication-auth
            {:replicated-header "true"
             :auth-header ""
             :secret-bytes nil
             :endpoint "/relay/v1/send"
             :body-bytes nil
             :compute-hmac-fn (fn [_ _ _] nil)
             :timing-safe-eq-fn =
             :fallback-verify-fn (fn [] true)})))
    (is (= {:ok? false :error :unauthorized-replication}
           (server-shared/verify-relay-replication-auth
            {:replicated-header "true"
             :auth-header ""
             :secret-bytes nil
             :endpoint "/relay/v1/send"
             :body-bytes nil
             :compute-hmac-fn (fn [_ _ _] nil)
             :timing-safe-eq-fn =
             :fallback-verify-fn (fn [] false)})))))

(deftest parse-artifact-ingest-plan-test
  (testing "ignores non-artifact envelopes cleanly"
    (is (nil? (server-shared/parse-artifact-ingest-plan {:type :ping} "sender-1" 1000)))
    (is (nil? (server-shared/parse-artifact-ingest-plan "not-hex-or-map" "sender-1" 1000))))
  (testing "extracts put-blob and publish-pointer events in canonical order"
    (let [raw-bytes (str->bytes "hello-wave20a")
          env {:bitecho/type :artifact-replicate
               :sender "sender-a"
               :blob {:bytes raw-bytes :media-type "text/plain"}
               :pointer {:authority "aabbcc"
                         :subnet "bitecho.org/dev"
                         :path "/plans/test.txt"
                         :seq 7
                         :target "deadbeef"
                         :sig "0011"}}
          plan (server-shared/parse-artifact-ingest-plan env "fallback-sender" 42000)]
      (is (= 2 (count plan)))
      (is (= :put-blob (:type (first plan))))
      (is (= "aabbcc" (:sender (first plan))))
      (is (= 42000 (:now-ms (first plan))))
      (is (= :publish-pointer (:type (second plan))))
      (is (= "plans/test.txt" (get-in (second plan) [:pointer :pointer/path]))))))

(deftest service-gateway-init-and-wal-format-test
  (testing "default-OFF returns nil with zero side effects"
    (let [loaded? (atom false)]
      (is (nil? (server-shared/validate-and-init-native-datalog-gateway
                 {:cfg {}
                  :ident nil
                  :default-state-dir "data/infra"
                  :load-wal-lines-fn (fn [_] (reset! loaded? true) [])
                  :now-ms 1000})))
      (is (false? @loaded?))))
  (testing "enabled fails closed on blank state-dir or missing key"
    (is (thrown-with-msg?
         #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
         #"state-dir"
         (server-shared/validate-and-init-native-datalog-gateway
          {:cfg {:enable-datalog-service-gateway? true :state-dir "   "}
           :ident {:pubkey "aa" :privkey (str->bytes "k")}
           :default-state-dir "data/infra"
           :load-wal-lines-fn (fn [_] [])
           :now-ms 1000})))
    (is (thrown-with-msg?
         #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
         #"provider signing key"
         (server-shared/validate-and-init-native-datalog-gateway
          {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/gw-test"}
           :ident {}
           :default-state-dir "data/infra"
           :load-wal-lines-fn (fn [_] [])
           :now-ms 1000}))))
  (testing "enabled with valid key returns initialized gateway state"
    (let [kp (crypto/generate-keypair)
          ident {:pubkey (basalt/bytes->hex (:public kp))
                 :privkey (:private kp)}
          res (server-shared/validate-and-init-native-datalog-gateway
               {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/gw-test"}
                :ident ident
                :default-state-dir "data/infra"
                :load-wal-lines-fn (fn [_] [])
                :now-ms 123456})]
      (is (map? res))
      (is (= "/tmp/gw-test" (:state-dir res)))
      (is (map? (:gw-st res)))
      (is (true? (get-in res [:policy :enabled?])))))
  (testing "format-service-gateway-wal-payload filters wal-append-fsync and validates state-dir"
    (is (nil? (server-shared/format-service-gateway-wal-payload "/tmp/x" [{:effect :other}])))
    (is (thrown-with-msg?
         #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
         #"state-dir"
         (server-shared/format-service-gateway-wal-payload "" [{:effect :wal-append-fsync :record {:a 1}}])))
    (let [s (server-shared/format-service-gateway-wal-payload
             "/tmp/x"
             [{:effect :wal-append-fsync :record {:a 1}}
              {:effect :noop}
              {:effect :wal-append-fsync :record {:b 2}}])]
      (is (= "{:a 1}\n{:b 2}\n" s)))))

#?(:clj
   (deftest wave20a-static-dedup-and-atom-ratchet-test
     (let [full-node (slurp "src/bitecho/full_node_main.cljs")
           http-clj (slurp "src/bitecho/shell/http.clj")
           defns (fn [txt]
                   (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[\(]+)" txt))))
           shared-defns (set/intersection (defns full-node) (defns http-clj))
           lifted-private-twins #{"step-atom-pair!"
                                  "effective-public-blob-cids"
                                  "check-relay-replication-auth"
                                  "maybe-ingest-artifact-envelope!"
                                  "find-header-end-idx"
                                  "compute-relay-auth-hmac"}
           http-atoms (count (re-seq #"\(atom\b" http-clj))]
       (testing "all lifted twin helpers are deduplicated across full_node_main.cljs and shell/http.clj"
         (is (empty? (set/intersection shared-defns lifted-private-twins))
             (str "Remaining duplicate defns: " (set/intersection shared-defns lifted-private-twins))))
       (testing "stale normalize-artifact-* copies are deleted from shell/http.clj"
         (is (not (contains? (defns http-clj) "normalize-artifact-proof")))
         (is (not (contains? (defns http-clj) "normalize-artifact-pointer")))
         (is (not (contains? (defns http-clj) "normalize-artifact-blob"))))
       (testing "shell/http.clj atom count is collapsed well below Wave 19 baseline (21 -> <= 8)"
         (is (<= http-atoms 8)
             (str "Expected <= 8 atoms in shell/http.clj, got " http-atoms))))))
