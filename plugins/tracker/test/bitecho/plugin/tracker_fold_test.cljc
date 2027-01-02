(ns bitecho.plugin.tracker-fold-test
  "Strict-TDD generative & unit tests for `bitecho.plugin.tracker` pinned live fold and
   `bitecho.plugin.tracker-fold` CLI runner (`BIP-082-W3a`)."
  (:require [bitecho.plugin.artifact-browser :as mcp-bridge]
            [bitecho.plugin.tracker :as tracker]
            #?(:clj [bitecho.plugin.tracker-fold :as tracker-fold])
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.shell :as sh])
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private pinned-pks tracker/canonical-actor-pubkeys)

(defn- make-fetched-actor-entry
  [actor-kw seq-num events & [{:keys [authority-override actor-override cid]}]]
  (let [pk (or authority-override (get pinned-pks actor-kw))]
    {:actor actor-kw
     :authority pk
     :seq seq-num
     :cid (or cid (str "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0" (mod seq-num 9)))
     :log {:schema "bitecho/tracker-actor-log-v1"
           :actor (or actor-override actor-kw)
           :seq seq-num
           :events events}}))

(defspec ^{:doc "live-fold-pinned-actor-logs matches tracker/fold-actor-logs and executes clj-datalog queries"}
  prop-pinned-live-actor-fold-and-datalog-query-test
  40
  (let [gen-event (fn [actor-kw]
                    (gen/let [idx (gen/choose 1 40)
                              state (gen/elements [:open :implementing :closed :queued])
                              pri (gen/elements [:p0 :p1 :p2])]
                      {:event-id (str (name actor-kw) "-" idx)
                       :ts-ms (+ 1797300000000 (* idx 1000))
                       :op :upsert
                       :item-id (str "ITEM-" idx)
                       :fields {:title (str "Title " idx) :kind :bug :priority pri :group :g5
                                :owner actor-kw :state state :simon-go? true
                                :waiting-on (if (= state :open) #{:simon} #{})
                                :blocked-by #{} :blocking-gates [] :evidence {:commit "abc1234"} :next-action "Act"}}))]
    (prop/for-all [ax-ev (gen/vector (gen-event :axiom) 0 5)
                   lu-ev (gen/vector (gen-event :lumen) 0 5)
                   nx-ev (gen/vector (gen-event :nexus) 0 5)
                   vc-ev (gen/vector (gen-event :vector) 0 5)]
                  (let [entries [(make-fetched-actor-entry :axiom 10 ax-ev)
                                 (make-fetched-actor-entry :lumen 12 lu-ev)
                                 (make-fetched-actor-entry :nexus 14 nx-ev)
                                 (make-fetched-actor-entry :vector 16 vc-ev)]
                        direct (:snapshot (tracker/fold-actor-logs (mapv :log entries)))
                        q '[:find ?id :where [?e :tracker/open? true] [?e :tracker/id ?id]]
                        live (tracker/live-fold-pinned-actor-logs entries {:pinned-pubkeys pinned-pks :query q :now-ms 1797350000000})
                        direct-open-ids (set (map :item-id (remove #(contains? tracker/terminal-states (:state %)) (:items direct))))
                        queried-ids (set (map first (:query-rows live)))]
                    (and (true? (:ok? live))
                         (= (count (:items direct)) (count (get-in live [:snapshot :items])))
                         (= direct-open-ids queried-ids)
                         (= 4 (count (:actor-freshness live)))
                         (every? :verified? (vals (:actor-freshness live)))
                         (empty? (remove #(= :warning (:severity %)) (:diagnostics live))))))))

(deftest pinned-live-fold-security-and-monotonic-hwm-test
  (testing "rejects mismatched authority pubkey, spoofed inner :actor, and monotonic seq rollback with counted :diagnose"
    (let [good-vec (make-fetched-actor-entry :vector 31 [{:event-id "v-1" :ts-ms 1797350000000 :op :upsert :item-id "GOOD-ITEM" :fields {:state :open}}])
          bad-auth (make-fetched-actor-entry :nexus 34 [{:event-id "n-1" :ts-ms 1797350000001 :op :upsert :item-id "SPOOF-AUTH" :fields {:state :open}}]
                                             {:authority-override "302a300506032b6570032100deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"})
          bad-actor (make-fetched-actor-entry :lumen 32 [{:event-id "l-1" :ts-ms 1797350000002 :op :upsert :item-id "SPOOF-ACTOR" :fields {:state :open}}]
                                              {:actor-override :nexus})
          rollback (make-fetched-actor-entry :axiom 5 [{:event-id "a-1" :ts-ms 1797350000003 :op :upsert :item-id "ROLLBACK-ITEM" :fields {:state :open}}])
          res (tracker/live-fold-pinned-actor-logs [good-vec bad-auth bad-actor rollback]
                                                   {:pinned-pubkeys pinned-pks :prev-seqs {:axiom 10} :now-ms 1797350000000})
          diag-reasons (set (map :reason (:diagnostics res)))]
      (is (and (true? (:ok? res))
               (= #{"GOOD-ITEM"} (set (map :item-id (get-in res [:snapshot :items]))))
               (contains? diag-reasons :tracker-actor-authority-mismatch)
               (contains? diag-reasons :tracker-actor-id-mismatch)
               (contains? diag-reasons :tracker-actor-seq-rollback))))
    (let [all-fail (tracker/live-fold-pinned-actor-logs
                    [{:actor :axiom :authority nil :seq nil :cid nil :log nil}]
                    {:pinned-pubkeys pinned-pks :now-ms 1797350000000})]
      (is (and (false? (:ok? all-fail)) (= :no-verified-actor-logs (:error all-fail))))))

  (testing "advance-actor-high-water-seqs keys by 88-hex pubkey, survives browser persistence sanitization, and enforces rollback"
    (let [ax-pk (:axiom pinned-pks) vec-pk (:vector pinned-pks) lum-pk (:lumen pinned-pks)
          next-hw (tracker/advance-actor-high-water-seqs
                   {ax-pk 20 vec-pk 30}
                   {:axiom {:seq 18 :authority ax-pk :verified? true}
                    :vector {:seq 31 :authority vec-pk :verified? true}
                    :nexus {:seq 99 :authority (:nexus pinned-pks) :verified? false}
                    :lumen {:seq 34 :authority lum-pk :verified? true}})
          persisted-hw (get-in (browser/sanitize-state-for-persistence {:light-state {:tracker-actor-high-water-seqs next-hw}})
                               [:light-state :tracker-actor-high-water-seqs])
          rb-res (tracker/live-fold-pinned-actor-logs
                  [(make-fetched-actor-entry :vector 30 [{:event-id "rb" :ts-ms 1 :op :upsert :item-id "RB-1" :fields {:state :open}}])]
                  {:pinned-pubkeys pinned-pks :prev-seqs persisted-hw})]
      (is (and (= {ax-pk 20 vec-pk 31 lum-pk 34} next-hw)
               (= next-hw persisted-hw)
               (false? (:ok? rb-res))
               (some #(= :tracker-actor-seq-rollback (:reason %)) (:diagnostics rb-res)))))))

(deftest optional-actor-and-tracker-fold-cli-test
  (testing "mcp_bridge classifies bitecho_ctl tracker-live-fold as :read-only and optional :prism tolerance holds"
    (is (= :read-only (:safety (mcp-bridge/classify-tool-call "bitecho_ctl" {"cmd" "tracker-live-fold"}))))
    (let [ax-entry (make-fetched-actor-entry :axiom 10 [{:event-id "a-1" :ts-ms 1797350000000 :op :upsert :item-id "REQ-1" :fields {:state :open}}])
          prism-missing {:actor :prism :optional? true :missing? true :authority nil :seq nil :cid nil :log nil}
          res-missing (tracker/live-fold-pinned-actor-logs [ax-entry prism-missing] {:pinned-pubkeys pinned-pks :now-ms 1797350000100})
          res-expired (tracker/live-fold-pinned-actor-logs [ax-entry prism-missing] {:pinned-pubkeys pinned-pks :now-ms tracker/optional-actor-expiry-ms})]
      (is (and (true? (:ok? res-missing))
               (= :optional-actor-log-absent (:reason (first (:diagnostics res-missing))))
               (= :optional-actor-tolerance-expired (get-in res-expired [:actor-freshness :prism :error]))))))

  #?(:clj
     (testing "tracker-fold CLI --help, read-auth headers, and signed Storage RPC fetch path"
       (is (true? (:help? (tracker-fold/parse-args ["--help"]))))
       (is (true? (:help? (tracker-fold/parse-args ["-h"]))))
       (let [kp-mod (requiring-resolve 'bitecho.crypto.key-provider/make-memory-key-provider)
             kp-pk (requiring-resolve 'bitecho.crypto.key-provider/public-key)
             kp-sign (requiring-resolve 'bitecho.crypto.key-provider/sign)
             verify-auth (requiring-resolve 'bitecho.core.infra/verify-http-read-auth)
             provider (kp-mod (byte-array 32 (byte 7)) :encrypted-keystore-0600)
             auth-id {:pubkey-hex (kp-pk provider) :signer #(kp-sign provider %) :epoch 336000}
             ptr-url "https://ns1.bitecho.org/artifact/v1/pointer?subnet=bitecho.org%2Fdev&path=plans%2Ftracker%2Factors%2Fvector.edn"
             hdrs (tracker-fold/build-read-auth-headers auth-id "bitecho.org/dev" ptr-url 1797533000000)]
         (is (true? (:ok? (verify-auth {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                        :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                                        :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                                        :nonce (get hdrs "X-Bitecho-Read-Nonce")
                                        :method "GET" :path "/artifact/v1/pointer"
                                        :subnet "bitecho.org/dev" :server-epoch 336000})))))
       (let [sha256-hex (fn [^bytes bs]
                          (let [md (java.security.MessageDigest/getInstance "SHA-256")]
                            (apply str (map #(format "%02x" (bit-and % 0xff)) (.digest md bs)))))
             log-edn {:schema "bitecho/tracker-actor-log-v1" :actor :axiom :seq 42 :events []}
             log-bytes (.getBytes (pr-str log-edn) "UTF-8")
             log-cid (sha256-hex log-bytes)
             extract-flag (fn [args flag]
                            (let [i (.indexOf ^java.util.List (vec args) flag)]
                              (when (and (>= i 0) (< (inc i) (count args))) (nth args (inc i)))))
             ok-sh (fn [& cmd]
                     (let [out-path (extract-flag cmd "--out")]
                       (java.nio.file.Files/write (.toPath (java.io.File. ^String out-path)) ^bytes log-bytes
                                                  (into-array java.nio.file.OpenOption []))
                       {:exit 0 :out (str "{\"ok\":true,\"cid\":\"" log-cid "\",\"seq\":42}") :err ""}))
             fetch-ok (tracker-fold/make-storage-rpc-fetch-fn
                       {:bundle "dist/bitecho-light-node.cjs" :state-dir "/tmp/fake" :subnet "bitecho.org/dev" :sh-fn ok-sh})
             fetch-402 (tracker-fold/make-storage-rpc-fetch-fn
                        {:bundle "dist/bitecho-light-node.cjs" :state-dir "/tmp/fake" :subnet "bitecho.org/dev"
                         :sh-fn (fn [& _] {:exit 1 :out "{\"ok\":false,\"status\":402,\"error\":\"payment-required\"}" :err ""})})
             actor-res (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :axiom "plans/tracker/actors/axiom.edn"
                                                      {:fetch-artifact-fn fetch-ok :now-ms 1797350000100})]
         (is (and (= log-cid (:cid actor-res)) (= log-edn (:log actor-res))))
         (is (thrown? clojure.lang.ExceptionInfo
                      (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :prism "plans/tracker/actors/prism.edn"
                                                     {:fetch-artifact-fn fetch-402 :now-ms 1797350000100}))))
       (let [res (sh/sh "node" "-e" "const t = require('./web/app/tracker/tracker.js'); if (typeof t.computePartialBannerText !== 'function') throw new Error('missing');")]
         (is (= 0 (:exit res)) (str (:err res)))))))

(defspec ^{:doc "Valid DAGs emit zero graph errors; dangling :blocked-by refs and cycles emit fail-closed diagnostics"}
  prop-tracker-blocked-by-dangling-and-cycle-fail-closed-test
  50
  (prop/for-all [n (gen/choose 2 8)
                 mode (gen/elements [:valid-dag :dangling-ref :cycle-2 :cycle-3 :dangling-milestone-ref])]
                (let [ids (mapv #(str "ITEM-" %) (range n))
                      base-events (mapv (fn [i]
                                          {:event-id (str "ev-" i) :ts-ms (+ 1000 i) :op :upsert :item-id (nth ids i)
                                           :fields (cond-> {:title (str "Item " i) :kind :gap :state :open :priority :p0 :owner :nexus}
                                                     (pos? i) (assoc :blocked-by #{(nth ids (dec i))}))})
                                        (range n))
                      events (case mode
                               :valid-dag base-events
                               :dangling-ref (conj base-events {:event-id "ev-d" :ts-ms 9000 :op :upsert :item-id "MILESTONE-T"
                                                                :fields {:state :implementing :blocked-by #{(first ids) "NON-EXISTENT-P0"}}})
                               :cycle-2 (update-in base-events [0 :fields :blocked-by] (fnil conj #{}) (nth ids 1))
                               :cycle-3 (update-in base-events [0 :fields :blocked-by] (fnil conj #{}) (nth ids (min (dec n) 2)))
                               :dangling-milestone-ref (conj base-events {:event-id "ev-m" :ts-ms 9000 :op :upsert :item-id "MILESTONE-T"
                                                                          :fields {:state :implementing :blocked-by #{(first ids)}
                                                                                   :milestone-refs {:p1 #{"MISSING-P1"}}}}))
                      {:keys [diagnostics]} (tracker/fold-actor-logs [{:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 1 :events events}])
                      hard-reasons (set (keep #(when-not (= :warning (:severity %)) (:reason %)) diagnostics))
                      warn-reasons (set (keep #(when (= :warning (:severity %)) (:reason %)) diagnostics))]
                  (case mode
                    :valid-dag (and (not (contains? hard-reasons :dangling-blocked-by-ref)) (not (contains? hard-reasons :blocked-by-cycle)))
                    :dangling-ref (contains? hard-reasons :dangling-blocked-by-ref)
                    (:cycle-2 :cycle-3) (contains? hard-reasons :blocked-by-cycle)
                    :dangling-milestone-ref (and (empty? hard-reasons) (contains? warn-reasons :dangling-milestone-ref))))))

(deftest milestone-summary-and-markdown-renderer-test
  (let [events [{:event-id "e1" :ts-ms 1001 :op :upsert :item-id "P0-DONE"
                 :fields {:title "Done P0" :kind :gap :state :closed :priority :p0 :owner :nexus :evidence {:commit "abc"}}}
                {:event-id "e2" :ts-ms 1002 :op :upsert :item-id "P0-READY"
                 :fields {:title "Ready Leaf P0" :kind :gap :state :open :priority :p0 :owner :vector :blocked-by #{"P0-DONE"}}}
                {:event-id "e3" :ts-ms 1003 :op :upsert :item-id "P0-BLOCKED"
                 :fields {:title "Blocked P0" :kind :gap :state :open :priority :p0 :owner :lumen :blocked-by #{"P0-READY"}}}
                {:event-id "e4" :ts-ms 1004 :op :upsert :item-id "MILESTONE-TESTNET"
                 :fields {:title "Public Testnet Milestone" :kind :wave :state :implementing :priority :p0 :owner :axiom
                          :simon-go? true :blocked-by #{"P0-DONE" "P0-BLOCKED"}}}]
        {:keys [snapshot diagnostics]} (tracker/fold-actor-logs [{:schema "bitecho/tracker-actor-log-v1" :actor :axiom :seq 1 :events events}])
        ms (first (tracker/milestone-summaries snapshot))
        md (tracker/render-markdown snapshot)]
    (is (and (empty? diagnostics)
             (= 3 (:total-deps ms))
             (= 1 (:closed-count ms))
             (= ["P0-READY"] (mapv :item-id (:ready-deps ms)))
             (= ["P0-BLOCKED"] (mapv :item-id (:blocked-deps ms)))
             (< (.indexOf md "## Milestone: MILESTONE-TESTNET") (.indexOf md "## Waiting on Simon"))))))
