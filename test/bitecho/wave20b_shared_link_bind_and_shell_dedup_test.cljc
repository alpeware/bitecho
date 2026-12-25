(ns bitecho.wave20b-shared-link-bind-and-shell-dedup-test
  "Wave 20B (Northstar S2/S6 deduplication — Track 20B):
   RED-first generative golden-vector parity and static-ratchet tests for:
   1. Canonical `hub-msg/build-p2p-link-bind-envelope` & `hub-msg/verify-p2p-link-bind`
      (exact `bitecho-p2p-link-bind-v1|<norm-sender>|<sid>` wire parity).
   2. Canonical shared shell helpers lifted into `bitecho.shell.light-node-shared`
      (`send-routed-envelopes!`, `admit-bounded-peer-entry!`, `execute-conn-effects!`,
       `record-conn-diagnostic!`, `connection-live?`, `sync-conn-diagnostics!`,
       `record-ctl-latency!`) with zero new atoms and zero duplicate bodies in
      `node_main.cljs` & `shell/light_node.clj`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.status.core :as status-core]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]])
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-seed
  (gen/fmap #(str "w20b-seed-" %) (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-sid
  (gen/fmap #(str "sid-" %) (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "Wave 20B S2: hub-msg/build-p2p-link-bind-envelope & verify-p2p-link-bind preserve exact bitecho-p2p-link-bind-v1|<norm-sender>|<sid> wire parity and reject tampered sender/sid/sig/type."}
  prop-p2p-link-bind-canonical-parity-and-tamper-rejection 40
  (prop/for-all [seed gen-seed
                 sid gen-sid
                 upper? gen/boolean]
                (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes seed)))
                      pub-hex (basalt/bytes->hex (:public kp))
                      input-pub (if upper? (str/upper-case pub-hex) pub-hex)
                      env (hub-msg/build-p2p-link-bind-envelope input-pub (:private kp) sid)
                      norm-sender (hub-common/normalize-pubkey-hex input-pub)
                      expected-sig (fressian/bytes->hex
                                    (crypto/sign (:private kp)
                                                 (fressian/utf8->bytes
                                                  (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid))))
                      tampered-sid (assoc env :session-id (str sid "-x"))
                      tampered-type (assoc env :type :other :bitecho/type :other)
                      tampered-sig (assoc env :signature (str (if (str/starts-with? (:signature env) "a") "b" "a")
                                                              (subs (:signature env) 1)))]
                  (and (= :p2p-link-bind (:type env))
                       (= :p2p-link-bind (:bitecho/type env))
                       (= norm-sender (:sender env))
                       (= sid (:session-id env))
                       (= expected-sig (:signature env))
                       (true? (hub-msg/verify-p2p-link-bind env))
                       (not (hub-msg/verify-p2p-link-bind tampered-sid))
                       (not (hub-msg/verify-p2p-link-bind tampered-type))
                       (not (hub-msg/verify-p2p-link-bind tampered-sig))
                       (not (hub-msg/verify-p2p-link-bind nil))))))

(defspec ^{:doc "Wave 20B S6: shared light_node_shared helpers (admit-bounded-peer-entry!, execute-conn-effects!, record-conn-diagnostic!, connection-live?, sync-conn-diagnostics!, record-ctl-latency!, send-routed-envelopes!) preserve Rule 4/5 invariants across JVM & CLJS."}
  prop-shared-light-node-shell-helpers-invariants 25
  (prop/for-all [max-peers (gen/choose 1 4)
                 n-peers (gen/choose 1 8)
                 ctl-ms (gen/choose 1 1500)]
                (let [peers-atom (atom {})
                      st-atom (atom {:diagnostics {} :connected? true})
                      closed (atom [])
                      _ (doseq [i (range n-peers)]
                          (let [pid (str "peer-" i)
                                entry {:close-fn #(swap! closed conj pid)}]
                            (if (even? i)
                              (ln-shared/admit-bounded-peer-entry!
                               peers-atom pid entry max-peers :shell/p2p-peers st-atom)
                              (ln-shared/admit-bounded-peer-entry!
                               peers-atom pid entry {:max-peers max-peers
                                                     :registry-name :shell/p2p-peers
                                                     :state-atom st-atom}))))
                      expected-evictions (max 0 (- n-peers max-peers))
                      actual-evictions (long (or (get-in @st-atom [:diagnostics :peer-registry-cap-evicted]) 0))
                      ;; execute-conn-effects!
                      closed-nodes (atom [])
                      diag-log (atom [])
                      _ (ln-shared/execute-conn-effects!
                         [{:effect :close-node :node :n1}
                          {:effect :diagnose :reason :test-diag}]
                         {:close-node! #(swap! closed-nodes conj %)
                          :diagnostics-atom diag-log})
                      ;; record-conn-diagnostic!
                      _ (ln-shared/record-conn-diagnostic! st-atom :udp-listen-failed {:port 5011})
                      ;; connection-live? + sync-conn-diagnostics!
                      cid-atom (atom 0)
                      conn-atom (atom {:ok? true :phase :open :generation 2 :channel-id cid-atom})
                      live-open? (ln-shared/connection-live? @conn-atom @st-atom)
                      live-closed? (ln-shared/connection-live? (assoc @conn-atom :phase :closed) @st-atom)
                      _ (ln-shared/sync-conn-diagnostics!
                         st-atom conn-atom
                         {:runtime :jvm
                          :mesh-summary-fn (fn [c] (status-core/derive-node-mesh-summary {:conn c}))})
                      ;; record-ctl-latency!
                      rt-atom (atom {:telemetry {:ctl-ms [] :diagnostics {}}})
                      lat-effs (ln-shared/record-ctl-latency! rt-atom ctl-ms st-atom 500)
                      ;; send-routed-envelopes! (empty envs => ok)
                      routed-empty (ln-shared/send-routed-envelopes! [] (atom nil) nil nil st-atom nil)]
                  (and (= (min n-peers max-peers) (count @peers-atom))
                       (= expected-evictions (count @closed))
                       (= expected-evictions actual-evictions)
                       (= [:n1] @closed-nodes)
                       (= 1 (count @diag-log))
                       (= 1 (get-in @st-atom [:diagnostics :udp-listen-failed]))
                       (true? live-open?)
                       (false? live-closed?)
                       (true? (:connected? @st-atom))
                       (= :jvm (get-in @st-atom [:runtime-ctx :runtime]))
                       (map? (get-in @st-atom [:runtime-ctx :mesh-summary]))
                       (= (> ctl-ms 500) (boolean (seq lat-effs)))
                       (true? (:ok? routed-empty))))))

#?(:clj
   (deftest wave20b-dedup-static-ratchet-test
     (testing "Wave 20B static ratchet: node_main.cljs and shell/light_node.clj have 0 local p2p-link-bind domain literals and delegate deduplicated helpers to hub-msg / ln-shared"
       (let [node-src (slurp (io/file "src/bitecho/node_main.cljs"))
             jvm-src (slurp (io/file "src/bitecho/shell/light_node.clj"))
             shared-src (slurp (io/file "src/bitecho/shell/light_node_shared.cljc"))]
         (is (not (str/includes? node-src "bitecho-p2p-link-bind-v1|"))
             "node_main.cljs must not duplicate bitecho-p2p-link-bind-v1| signing/verification")
         (is (not (str/includes? jvm-src "bitecho-p2p-link-bind-v1|"))
             "shell/light_node.clj must not duplicate bitecho-p2p-link-bind-v1| signing/verification")
         (doseq [sym ["send-routed-envelopes!" "admit-bounded-peer-entry!"
                      "record-conn-diagnostic!"
                      "connection-live?" "sync-conn-diagnostics!" "record-ctl-latency!"
                      "apply-conn-event!"]]
           (is (str/includes? shared-src (str "(defn " sym))
               (str "Expected canonical defn " sym " in light_node_shared.cljc"))
           (is (str/includes? node-src (str "ln-shared/" sym))
               (str "Expected node_main.cljs to delegate " sym " to ln-shared"))
           (is (str/includes? jvm-src (str "ln-shared/" sym))
               (str "Expected shell/light_node.clj to delegate " sym " to ln-shared")))
         (is (str/includes? shared-src "(defn execute-conn-effects!")
             "Expected canonical defn execute-conn-effects! in light_node_shared.cljc (invoked by apply-conn-event!)")))))
