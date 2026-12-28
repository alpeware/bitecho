(ns bitecho.wave24a-server-mesh-http-dedup-and-sigterm-flush-test
  "Wave 24A RED-first generative (`clojure.test.check`) & parity test suite:
   1. `23A L1` SIGTERM pending pointer-snapshot shutdown flush (`plan-pointer-snapshot-shutdown-flush`)
      with Rule 5 counted `:diagnose` (`:pointer-snapshot-shutdown-flushed`).
   2. Cross-platform browser-safe lifts into `bitecho.shell.server-shared`:
      - `execute-mesh-conn-effects!`
      - `forward-relay-agent-effect!`
      - `resolve-cid-blob!`
      - `maybe-init-native-datalog-service-gateway!` (strictly default-OFF)
   3. `shell/http.clj` verbatim `core-infra` alias parity + static Northstar ratchets."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as core-infra]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.http :as http-shell]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants: 23A L1 SIGTERM Pending Pointer-Snapshot Flush
;; =============================================================================

(deftest prop-pointer-snapshot-shutdown-flush-invariants-test
  (testing "Clean debounce map is a no-op; pending timer/state always plans flush, timer clear, and counted :diagnose"
    (let [prop-flush
          (prop/for-all [has-timer? gen/boolean
                         has-pending? gen/boolean
                         has-dir? gen/boolean
                         has-live-subnet? gen/boolean
                         ep (gen/choose 1 1000000)]
                        (let [timer-id (when has-timer? :timer-handle)
                              pending-st (when has-pending? {:subnet-id "bitecho.org/infra" :epoch ep})
                              live-st (when has-live-subnet? {:subnet-id "bitecho.org/infra" :epoch (inc ep)})
                              state-dir (when has-dir? "/var/lib/bitecho")
                              deb (cond-> {}
                                    timer-id (assoc :timer-id timer-id)
                                    pending-st (assoc :pending-state pending-st)
                                    state-dir (assoc :pending-state-dir state-dir))
                              plan (server-shared/plan-pointer-snapshot-shutdown-flush deb live-st)
                              chosen-st (or live-st pending-st)
                              expect-flush? (boolean (and (or has-timer? has-pending?)
                                                          state-dir
                                                          chosen-st))]
                          (and (= (:clear-timer-id plan) timer-id)
                               (= (:flush? plan) expect-flush?)
                               (if expect-flush?
                                 (and (= (:state plan) chosen-st)
                                      (= (:state-dir plan) state-dir)
                                      (= 1 (count (:effects plan)))
                                      (= :fx/diagnose (:fx/type (first (:effects plan))))
                                      (= :pointer-snapshot-shutdown-flushed (:reason (first (:effects plan)))))
                                 (empty? (:effects plan))))))
          res (tc/quick-check 150 prop-flush)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Cross-Platform `server-shared` Lifts & Parity Tests
;; =============================================================================

(deftest server-shared-execute-mesh-conn-effects-test
  (testing "execute-mesh-conn-effects! handles :close-node, :diagnose, :ignore-stale, and diagnostics ring cap"
    (let [closed (atom [])
          diags (atom [])
          ring (atom [])]
      (server-shared/execute-mesh-conn-effects!
       [{:effect :close-node :node {:id :n1}}
        {:effect :diagnose :reason :test-diag}
        {:effect :ignore-stale :reason :stale-gen}
        {:effect :unknown-noop}]
       {:close-node! #(swap! closed conj %)
        :on-diagnose! #(swap! diags conj %)
        :diagnostics-atom ring})
      (is (= [{:id :n1}] @closed))
      (is (= [:test-diag :stale-gen] (mapv :reason @diags)))
      (is (= 2 (count @ring))))))

(deftest server-shared-resolve-cid-blob-test
  (testing "resolve-cid-blob! enforces blank/denied-cid fail-closed, hot hit, and cold hydration fallback"
    (let [bs (fressian/utf8->bytes "wave24a-blob")
          cid (basalt/bytes->hex (crypto/sha256 bs))
          denied (apply str (repeat 64 "f"))
          rt {:subnet-atom (atom {:subnet-id "bitecho.org/infra"
                                  :policy {:subnet/denied-cids #{denied}}})
              :state-dir "/tmp/w24a"}
          cold-calls (atom 0)]
      (is (= {:ok? false :error :not-found}
             (server-shared/resolve-cid-blob! rt "" 1000 {})))
      (let [den-res (server-shared/resolve-cid-blob! rt denied 1000 {})]
        (is (false? (:ok? den-res)))
        (is (true? (:denied? den-res)))
        (is (= :denied-cid (:error den-res))))
      (let [hot-res (server-shared/resolve-cid-blob!
                     rt cid 1000
                     {:get-hot-fn (fn [_ _ _ _] {:hit? true :blob {:blob/bytes bs}})
                      :fetch-cold-fn (fn [_ _ _ _] (swap! cold-calls inc) {:ok? false})
                      :file-entry-fn (fn [_ c] {:file-path (str "/tmp/" c)})})]
        (is (true? (:ok? hot-res)))
        (is (= (str "/tmp/" cid) (:file-path hot-res)))
        (is (= 0 @cold-calls)))
      (let [cold-res (server-shared/resolve-cid-blob!
                      rt cid 1000
                      {:get-hot-fn (fn [_ _ _ _] {:hit? false})
                       :fetch-cold-fn (fn [_ c _ _]
                                        (swap! cold-calls inc)
                                        {:ok? true :blob {:blob/bytes bs} :file-path (str "/cold/" c)})})]
        (is (true? (:ok? cold-res)))
        (is (= (str "/cold/" cid) (:file-path cold-res)))
        (is (= 1 @cold-calls))))))

(deftest server-shared-forward-relay-agent-effect-and-gateway-init-test
  (testing "dispatch-relay-agent-forward! with :plan? true plans, dispatches WebRTC targets, and emits :subnet-read-denied"
    (let [sent (atom [])
          recorded (atom [])
          denied (atom [])
          pk (apply str (repeat 64 "a"))
          acs (atom {pk {:phase :open :channel-id 7 :node :mock-dc
                         :subscribed-subnets #{"bitecho.org/welcome-01" "chat/private-test"}}})
          pub-bytes (fressian/encode-wire {:type :broadcast :subnet-id "bitecho.org/welcome-01" :msg-id "m1" :text "hi"})
          priv-bytes (fressian/encode-wire {:type :broadcast :subnet-id "chat/private-test" :msg-id "m2" :text "secret"})]
      (server-shared/dispatch-relay-agent-forward!
       acs
       {:envelope pub-bytes :subnet-id "bitecho.org/welcome-01" :envelope-id "m1" :broadcast? true}
       {:plan? true
        :channel-id-fn :channel-id
        :send-node! (fn [n bs cid] (swap! sent conj [n (fressian/count-bytes bs) cid]))
        :record-sent! (fn [_ p _ mid] (swap! recorded conj [p mid]))})
      (is (= 1 (count @sent)))
      (is (= 7 (nth (first @sent) 2)))
      (is (some #(= [pk "m1"] %) @recorded))
      ;; Private-by-default subnet without read policy emits :subnet-read-denied and does not send
      (server-shared/dispatch-relay-agent-forward!
       acs
       {:envelope priv-bytes :subnet-id "chat/private-test" :envelope-id "m2" :broadcast? true}
       {:plan? true
        :on-read-denied! #(swap! denied conj %)
        :channel-id-fn :channel-id
        :send-node! (fn [n bs cid] (swap! sent conj [n (fressian/count-bytes bs) cid]))
        :record-sent! (fn [_ p _ mid] (swap! recorded conj [p mid]))})
      (is (= 1 (count @sent)))
      (is (= :subnet-read-denied (:reason (first @denied))))))
  (testing "maybe-init-native-datalog-service-gateway! is strictly default-OFF and initializes on opt-in"
    (let [kp (crypto/generate-keypair)
          ident {:pubkey-hex (basalt/bytes->hex (:public kp))
                 :privkey-bytes (:private kp)}
          wal-called? (atom false)]
      (is (nil? (server-shared/maybe-init-native-datalog-service-gateway!
                 {:cfg {}
                  :ident ident
                  :default-state-dir "/tmp/w24a-gw"
                  :load-wal-lines-fn (fn [_] (reset! wal-called? true) [])
                  :make-atom-fn atom
                  :append-wal-fn (fn [_ _] nil)
                  :now-ms 1000})))
      (is (false? @wal-called?))
      (let [ctx (server-shared/maybe-init-native-datalog-service-gateway!
                 {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/w24a-gw"}
                  :ident ident
                  :default-state-dir "/tmp/w24a-gw"
                  :load-wal-lines-fn (fn [_] (reset! wal-called? true) [])
                  :make-atom-fn atom
                  :append-wal-fn (fn [_ _] nil)
                  :now-ms 1000})]
        (is (true? @wal-called?))
        (is (some? (:service-gateway-atom ctx)))
        (is (fn? (:service-gateway-sign-fn ctx)))
        (is (fn? (:service-gateway-wal-fn ctx)))))))

(deftest shell-http-core-infra-alias-parity-test
  (testing "shell/http.clj aliases match core-infra identically"
    (is (= core-infra/extension->media-type http-shell/extension->media-type))
    (is (= core-infra/default-extension-media-types http-shell/default-extension-media-types))
    (is (= (core-infra/content-type-for-file "app.js") (http-shell/content-type-for-file "app.js")))
    (is (= (core-infra/content-type-for-file "HEAD") (http-shell/content-type-for-file "HEAD")))))

;; =============================================================================
;; 3. Static Northstar Ratchets
;; =============================================================================

(deftest wave24a-static-northstar-ratchets-test
  (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
        mesh-src (slurp "src/bitecho/shell/mesh.clj")
        http-src (slurp "src/bitecho/shell/http.clj")
        infra-src (slurp "src/bitecho/shell/infra.clj")
        shared-src (slurp "src/bitecho/shell/server_shared.cljc")]
    (testing "server_shared.cljc remains 100% browser-safe (zero node:* imports)"
      (is (not (str/includes? shared-src "\"node:"))))
    (testing "full_node_main.cljs removes 10 duplicated defns in favor of server-shared / mesh-shared"
      (doseq [nm ["execute-mesh-conn-effects!"
                  "apply-mesh-conn-event!"
                  "reap-idle-anon-agent-conns!"
                  "forward-gossip-to-agents!"
                  "replay-cached-gossip-to-agent!"
                  "forward-relay-agent-effect!"
                  "resolve-cid-blob!"
                  "load-service-gateway-wal-lines!"
                  "append-service-gateway-wal-effects!"
                  "maybe-init-native-datalog-service-gateway!"]]
        (is (nil? (re-find (re-pattern (str "\\(defn-?\\s+" (java.util.regex.Pattern/quote nm) "\\b")) fn-src))
            (str "full_node_main.cljs must not redefine " nm))))
    (testing "23A L1 SIGTERM pending pointer-snapshot flush & /statusz diagnostic are wired in full_node_main.cljs"
      (is (str/includes? fn-src "server-shared/plan-pointer-snapshot-shutdown-flush"))
      (is (or (str/includes? fn-src ":pointer_snapshot_shutdown_flushed")
              (and (str/includes? fn-src "server-shared/build-full-node-statusz-payload")
                   (or (str/includes? shared-src ":pointer_snapshot_shutdown_flushed")
                       (str/includes? shared-src ":pointer-snapshot-shutdown-flushed"))))))
    (testing "shell/http.clj drops 6 verbatim core-infra duplicate defns"
      (doseq [nm ["compressible-content-type?"
                  "parse-byte-range"
                  "content-type-for-file"
                  "sanitize-web-subpath"
                  "parse-query-params"
                  "resolve-connect-backend"]]
        (is (nil? (re-find (re-pattern (str "\\(defn-?\\s+" (java.util.regex.Pattern/quote nm) "\\b")) http-src))
            (str "shell/http.clj must not redefine " nm))))
    (testing "atom ceilings held (0 new atoms)"
      (is (<= (count (re-seq #"\(atom\s" infra-src)) 3))
      (is (<= (count (re-seq #"\(atom\s" mesh-src)) 5))
      (is (<= (count (re-seq #"\(atom\s" http-src)) 4)))))
