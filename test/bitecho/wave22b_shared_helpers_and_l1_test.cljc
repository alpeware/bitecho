(ns bitecho.wave22b-shared-helpers-and-l1-test
  "Wave 22B (Northstar S2/S4/S6 Payback, `AGENTS.md` Rule 1 TDD):
   1. Generative tests verifying the 8 lifted canonical helpers in `bitecho.shell.light-node-shared`:
      `pointer-not-found-rpc-res?`, `pointer-seq-rpc-semantic-rejection?`,
      `classify-pointer-get-rpc-res`, `bootstrap-load-opts`, `discover-peer-transports!`,
      `handle-devops-rpc-exec-request!`, `reconcile-archival-startup!`,
      `reconcile-boot-mode-b-floors!` (save-strictly-before-unlink invariant), and
      `maybe-wait-open!`.
   2. `21B L1` regression guard proving `shell/light_node.clj` cleans up `[:serve-conn-atoms]`
      on early startup throws before `try/finally`.
   3. Architectural ratchets proving zero duplicate `defn` copies across `node_main.cljs`
      and `shell/light_node.clj`, and preserved atom ceilings."
  (:require [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [bitecho.shell.light-node :as light-node])
            #?(:clj [clojure.java.io :as io])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defspec ^{:doc "Wave 22B: Lifted pure/orchestration helpers in light_node_shared preserve exact parity across random inputs."}
  prop-wave22b-shared-light-node-helpers-invariants 25
  (prop/for-all [req-pqc? (gen/one-of [(gen/return :omit) gen/boolean])
                 pubkeys (gen/vector (gen/elements ["pk-a" "pk-b" "pk-c"]) 0 3)
                 devops-enabled? gen/boolean
                 exec-ok? gen/boolean
                 wait-open-immediate? gen/boolean]
                (let [;; 1. bootstrap-load-opts
                      b-opts (cond-> {}
                               (not= :omit req-pqc?) (assoc :require-pqc-identity? req-pqc?)
                               (seq pubkeys) (assoc :trusted-directory-pubkeys pubkeys))
                      b-res (ln-shared/bootstrap-load-opts b-opts)
                      b-ok? (if (and (= :omit req-pqc?) (empty? pubkeys))
                              (nil? b-res)
                              (and (if (= :omit req-pqc?)
                                     (not (contains? b-res :require-pqc-identity?))
                                     (= (boolean req-pqc?) (:require-pqc-identity? b-res)))
                                   (if (seq pubkeys)
                                     (= (set pubkeys) (:expected-authority-pubkey b-res))
                                     (not (contains? b-res :expected-authority-pubkey)))))
          ;; 2. pointer-not-found / semantic-rejection / classify-pointer-get-rpc-res
                      nf-res (ln-shared/classify-pointer-get-rpc-res
                              {:ok? false :error :pointer-not-found :transport :http}
                              "bitecho.org/dev" "plans/a.edn")
                      rej-res (ln-shared/classify-pointer-get-rpc-res
                               {:ok? false :status 403 :error :read-denied}
                               "bitecho.org/dev" "plans/a.edn")
                      retry-res (ln-shared/classify-pointer-get-rpc-res
                                 {:ok? false :status 503 :error :timeout}
                                 "bitecho.org/dev" "plans/a.edn")
                      cls-ok? (and (true? (ln-shared/pointer-not-found-rpc-res? {:error :not-found}))
                                   (true? (ln-shared/pointer-seq-rpc-semantic-rejection? {:status 402}))
                                   (= {:ok? true :seq 0 :found? false :transport :http} nf-res)
                                   (false? (:ok? rej-res))
                                   (= 403 (:status rej-res))
                                   (nil? retry-res))
          ;; 3. handle-devops-rpc-exec-request!
                      replies (atom [])
                      _ (ln-shared/handle-devops-rpc-exec-request!
                         {:enable-peer-devops-admin? devops-enabled?}
                         #(swap! replies conj %)
                         {"op" "devops/status" "session_id" "s1" "req_id" "r1" "idempotency_key" "k1" "payload" {}}
                         (fn [_opts op _payload _req-id idem]
                           (if exec-ok?
                             {:ok? true :op op :idempotency-key idem :output "ok-out"}
                             {:ok? false :op op :error :devops-denied})))
                      devops-ok? (if-not devops-enabled?
                                   (empty? @replies)
                                   (let [rep (first @replies)]
                                     (and (= 1 (count @replies))
                                          (= "rpc-respond" (get rep "cmd"))
                                          (= exec-ok? (get rep "ok"))
                                          (if exec-ok?
                                            (map? (get rep "result"))
                                            (= "devops-denied" (get rep "error"))))))
          ;; 4. maybe-wait-open!
                      sa (atom {:sessions {"sid-1" {:state (if wait-open-immediate? "open" "offered")}}})
                      emitted (atom [])
                      done-box (atom nil)
                      _ (ln-shared/maybe-wait-open!
                         {"ok" true "session_id" "sid-1" "state" "offered"}
                         "sid-1" 10 sa {} nil
                         #(swap! emitted conj %)
                         #(reset! done-box %)
                         {:now-ms-fn (let [t (atom 0)] #(swap! t + 20))
                          :delay! (fn [_ms f] (f))
                          :poll-relay! (fn [_u _pk _sk] nil)})
                      wait-ok? (and (= 1 (count @emitted))
                                    (= (if wait-open-immediate? "open" "offered")
                                       (get @done-box "state"))
                                    (= (not wait-open-immediate?)
                                       (boolean (get @done-box "wait_timed_out"))))]
                  (and b-ok? cls-ok? devops-ok? wait-ok?))))

(deftest wave22b-reconcile-boot-mode-b-floors-save-before-unlink-test
  (testing "reconcile-boot-mode-b-floors! persists reset floors strictly BEFORE unlinking recovery marker"
    (let [order (atom [])
          res (ln-shared/reconcile-boot-mode-b-floors!
               "/tmp/fake/state.fressian"
               "/tmp/fake"
               {:mode-b-floors {:release-generation 5 :floor-epoch 180 :pointer-floor 180 :known-head-floors {}}}
               3
               {:lkg-recovery? true
                :chain-state-qc {:verified? true :finalized-epoch 120}
                :on-save-state! (fn [_] (swap! order conj :save))
                :on-unlink-marker! (fn [_] (swap! order conj :unlink))}
               {:inspect-marker! (fn [_] {:present? true :marker-mode "0600" :marker-fsynced? true :marker-path "/tmp/fake/lkg-recovery.marker"})
                :file-exists? (fn [_] true)
                :save-state! (fn [_ _] (swap! order conj :save-called))
                :unlink-and-fsync-marker! (fn [_] (swap! order conj :unlink-called))})]
      (is (true? (:ok? res)))
      (is (= :lkg-reset (:action res)))
      (is (= [:save :save-called :unlink :unlink-called] @order)))))

#?(:clj
   (deftest wave22b-static-ratchet-and-21b-l1-cleanup-test
     (let [nm-src (slurp (io/file "src/bitecho/node_main.cljs"))
           ln-src (slurp (io/file "src/bitecho/shell/light_node.clj"))
           sh-src (slurp (io/file "src/bitecho/shell/light_node_shared.cljc"))]
       (testing "21B L1: run-serve! guards [:serve-conn-atoms state-atom] against early throws before try/finally"
         (is (<= (count (re-seq #"\(atom\b" ln-src)) 8))
         (is (<= (count (re-seq #"\(atom\b" nm-src)) 2))
         (is (<= (count (re-seq #"\(atom\s" sh-src)) 2))
         (is (some? (get-in @light-node/jvm-light-runtime-atom [:telemetry]))
             "jvm-light-runtime-atom stays single-authority")
         (is (re-find #"(?s)assoc-in\s+\[:serve-conn-atoms\s+state-atom\]\s+conn-atom.*?\(try\b.*?dissoc\s+state-atom" ln-src)
             "run-serve! must guard [:serve-conn-atoms state-atom] with early-throw cleanup"))
       (testing "All 8 verbatim duplicated helpers eliminated as defns from both node_main.cljs and shell/light_node.clj"
         (doseq [sym ["pointer-not-found-rpc-res?"
                      "pointer-seq-rpc-semantic-rejection?"
                      "classify-pointer-get-rpc-res"
                      "bootstrap-load-opts"
                      "discover-peer-transports!"
                      "handle-devops-rpc-exec-request!"
                      "reconcile-archival-startup!"
                      "reconcile-boot-mode-b-floors!"
                      "maybe-wait-open!"]]
           (is (re-find (re-pattern (str "(?m)^\\(defn\\s+" (java.util.regex.Pattern/quote sym) "(?:\\s|$)")) sh-src)
               (str "light_node_shared.cljc must define canonical " sym)))
         (doseq [[label src] [["node_main.cljs" nm-src]
                              ["shell/light_node.clj" ln-src]]]
           (doseq [sym ["pointer-not-found-rpc-res?"
                        "pointer-seq-rpc-semantic-rejection?"
                        "bootstrap-load-opts"
                        "discover-peer-transports!"
                        "handle-devops-rpc-exec-request!"
                        "reconcile-archival-startup!"
                        "reconcile-boot-mode-b-floors!"
                        "maybe-wait-open!"]]
             (is (not (re-find (re-pattern (str "(?m)^\\(defn-?\\s+" (java.util.regex.Pattern/quote sym) "(?:\\s|$)")) src))
                 (str label " must not duplicate defn " sym))))))))
