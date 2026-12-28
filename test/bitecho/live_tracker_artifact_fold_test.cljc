(ns bitecho.live-tracker-artifact-fold-test
  (:require #?(:clj [bitecho.shell.tracker-fold :as tracker-fold])
            #?(:clj [clojure.java.shell :as sh])
            [bitecho.index.tracker :as tracker]
            [bitecho.index.tracker-dashboard :as td]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.shell.browser :as browser]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private pinned-pks td/canonical-actor-pubkeys)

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

(deftest prop-pinned-live-actor-fold-and-datalog-query-test
  (testing "live-fold-pinned-actor-logs matches tracker/fold-actor-logs and executes clj-datalog queries"
    (let [gen-event (fn [actor-kw]
                      (gen/let [idx (gen/choose 1 40)
                                state (gen/elements [:open :implementing :closed :queued])
                                pri (gen/elements [:p0 :p1 :p2])]
                        {:event-id (str (name actor-kw) "-" idx)
                         :ts-ms (+ 1797300000000 (* idx 1000))
                         :op :upsert
                         :item-id (str "ITEM-" idx)
                         :fields {:title (str "Title " idx)
                                  :kind :bug
                                  :priority pri
                                  :group :g5
                                  :owner actor-kw
                                  :state state
                                  :simon-go? true
                                  :waiting-on (if (= state :open) #{:simon} #{})
                                  :blocked-by #{}
                                  :blocking-gates []
                                  :evidence {:commit "abc1234"}
                                  :next-action "Act"}}))
          res (tc/quick-check
               40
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
                                   live (td/live-fold-pinned-actor-logs
                                         entries
                                         {:pinned-pubkeys pinned-pks
                                          :query q
                                          :now-ms 1797350000000})
                                   direct-open-ids (set (map :item-id (remove #(contains? td/terminal-states (:state %)) (:items direct))))
                                   queried-ids (set (map first (:query-rows live)))]
                               (and (true? (:ok? live))
                                    (= (count (:items direct)) (count (get-in live [:snapshot :items])))
                                    (= direct-open-ids queried-ids)
                                    (= 4 (count (:actor-freshness live)))
                                    (every? :verified? (vals (:actor-freshness live)))
                                    (empty? (remove #(= :warning (:severity %)) (:diagnostics live)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest pinned-live-fold-fail-closed-security-test
  (testing "rejects mismatched authority pubkey, spoofed inner :actor, and monotonic seq rollback with counted :diagnose"
    (let [good-vec (make-fetched-actor-entry
                    :vector 31
                    [{:event-id "vector-0001"
                      :ts-ms 1797350000000
                      :op :upsert
                      :item-id "GOOD-ITEM"
                      :fields {:title "Good" :kind :bug :priority :p1 :group :g5 :owner :vector :state :open}}])
          bad-auth (make-fetched-actor-entry
                    :nexus 34
                    [{:event-id "nexus-0001" :ts-ms 1797350000001 :op :upsert :item-id "SPOOF-AUTH" :fields {:state :open}}]
                    {:authority-override "302a300506032b6570032100deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"})
          bad-actor (make-fetched-actor-entry
                     :lumen 32
                     [{:event-id "lumen-0001" :ts-ms 1797350000002 :op :upsert :item-id "SPOOF-ACTOR" :fields {:state :open}}]
                     {:actor-override :nexus})
          rollback (make-fetched-actor-entry
                    :axiom 5
                    [{:event-id "axiom-0001" :ts-ms 1797350000003 :op :upsert :item-id "ROLLBACK-ITEM" :fields {:state :open}}])
          res (td/live-fold-pinned-actor-logs
               [good-vec bad-auth bad-actor rollback]
               {:pinned-pubkeys pinned-pks
                :prev-seqs {:axiom 10}
                :now-ms 1797350000000})
          item-ids (set (map :item-id (get-in res [:snapshot :items])))
          diag-reasons (set (map :reason (:diagnostics res)))]
      (is (true? (:ok? res)))
      (is (= #{"GOOD-ITEM"} item-ids) "only verified non-rolled-back actor logs may enter the fold")
      (is (contains? diag-reasons :tracker-actor-authority-mismatch))
      (is (contains? diag-reasons :tracker-actor-id-mismatch))
      (is (contains? diag-reasons :tracker-actor-seq-rollback))
      (is (true? (get-in res [:actor-freshness :vector :verified?])))
      (is (false? (get-in res [:actor-freshness :nexus :verified?])))
      (is (false? (get-in res [:actor-freshness :lumen :verified?])))
      (is (false? (get-in res [:actor-freshness :axiom :verified?]))))))

(deftest pinned-live-fold-all-failed-returns-error-test
  (testing "M1: when all actor-log fetches fail or fail verification, live-fold fails closed so UI falls back"
    (let [failed-entries [{:actor :axiom :authority nil :seq nil :cid nil :log nil}
                          {:actor :lumen :authority nil :seq nil :cid nil :log nil}
                          {:actor :nexus :authority nil :seq nil :cid nil :log nil}
                          {:actor :vector :authority nil :seq nil :cid nil :log nil}]
          res (td/live-fold-pinned-actor-logs failed-entries {:pinned-pubkeys pinned-pks :now-ms 1797350000000})]
      (is (false? (:ok? res)))
      (is (= :no-verified-actor-logs (:error res)))
      (is (nil? (:snapshot res)))
      (is (some #(= :no-verified-actor-logs (:reason %)) (:diagnostics res))))))

(deftest advance-actor-high-water-seqs-monotonic-test
  (testing "Axiom M1 + Nexus r3 M1: advance-actor-high-water-seqs keys by 88-hex pubkey, advances monotonically, survives browser/sanitize-state-for-persistence, and enforces rollback"
    (let [ax-pk (:axiom pinned-pks)
          vec-pk (:vector pinned-pks)
          lum-pk (:lumen pinned-pks)
          prev {ax-pk 20 vec-pk 30}
          fresh {:axiom {:seq 18 :authority ax-pk :verified? true}
                 :vector {:seq 31 :authority vec-pk :verified? true}
                 :nexus {:seq 99 :authority (:nexus pinned-pks) :verified? false}
                 :lumen {:seq 34 :authority lum-pk :verified? true}}
          next-hw (td/advance-actor-high-water-seqs prev fresh)
          sanitized (browser/sanitize-state-for-persistence
                     {:light-state {:tracker-actor-high-water-seqs next-hw}})
          persisted-hw (get-in sanitized [:light-state :tracker-actor-high-water-seqs])
          rollback-entry (make-fetched-actor-entry
                          :vector 30
                          [{:event-id "vector-rb" :ts-ms 1797350000000 :op :upsert :item-id "RB-1" :fields {:state :open}}])
          rb-res (td/live-fold-pinned-actor-logs [rollback-entry] {:pinned-pubkeys pinned-pks :prev-seqs persisted-hw})]
      (is (= {ax-pk 20 vec-pk 31 lum-pk 34} next-hw))
      (is (= next-hw persisted-hw) "persisted high-water seqs must survive sanitize-state-for-persistence")
      (is (false? (:ok? rb-res)))
      (is (some #(= :tracker-actor-seq-rollback (:reason %)) (:diagnostics rb-res))))))

(deftest mcp-bridge-allows-readonly-tracker-live-fold-test
  (testing "mcp_bridge classifies bitecho_ctl tracker-live-fold as :read-only"
    (let [cls (mcp-bridge/classify-tool-call "bitecho_ctl" {"cmd" "tracker-live-fold"})]
      (is (true? (:ok? cls)))
      (is (= :read-only (:safety cls)))
      (is (= "tracker-live-fold" (:cmd cls)))))
  #?(:clj
     (testing "H1 + Axiom M1 structural guard: browser_main.cljs + shell/browser.cljc wire tracker-live-fold and persist high-water prev-seqs"
       (let [src (slurp "src/bitecho/browser_main.cljs")
             bshell (slurp "src/bitecho/shell/browser.cljc")
             verb-fn-idx (.indexOf src "(defn exec-light-node-verb")
             verb-section (subs src verb-fn-idx (min (count src) (+ verb-fn-idx 3500)))]
         (is (.contains verb-section "(= norm-verb \"tracker-live-fold\")"))
         (is (.contains verb-section "(execute-tracker-live-fold! node-atom params-clj resolve)"))
         (is (.contains src ":tracker-actor-high-water-seqs"))
         (is (.contains (str src "\n" bshell) "advance-actor-high-water-seqs")))))

  (testing "FOLLOWUP-PROCESS-DOCS-CIRCLE-SIX-SEATS: optional :prism emits warning before expiry/publish and fails closed on expiry, rollback, or non-404 failure"
    (let [entries [(make-fetched-actor-entry
                    :axiom 10
                    [{:event-id "axiom-1" :ts-ms 1797350000000 :op :upsert :item-id "REQ-1"
                      :fields {:title "Req" :kind :followup :priority :p1 :owner :lumen :state :open}}])
                   {:actor :prism :optional? true :missing? true :authority nil :seq nil :cid nil :log nil}]
          res-missing (td/live-fold-pinned-actor-logs entries {:pinned-pubkeys pinned-pks :now-ms 1797350000100})
          prism-pub-entry (make-fetched-actor-entry
                           :prism 1
                           [{:event-id "prism-0001" :ts-ms 1797350000200 :op :upsert :item-id "PRISM-1"
                             :fields {:title "Prism Published" :kind :followup :priority :p2 :owner :prism :state :open}}])
          res-pub (td/live-fold-pinned-actor-logs [(first entries) prism-pub-entry]
                                                  {:pinned-pubkeys pinned-pks :now-ms 1797350000300})
          res-expired (td/live-fold-pinned-actor-logs
                       entries
                       {:pinned-pubkeys pinned-pks :now-ms tracker/optional-actor-expiry-ms})
          res-rollback (td/live-fold-pinned-actor-logs
                        entries
                        {:pinned-pubkeys pinned-pks :now-ms 1797350000350 :prev-seqs {:prism 1}})
          non-404-prism (td/live-fold-pinned-actor-logs
                         [(first entries)
                          {:actor :prism :optional? true :missing? false :authority nil :seq nil :cid nil :log nil}]
                         {:pinned-pubkeys pinned-pks :now-ms 1797350000375})
          bad-required (td/live-fold-pinned-actor-logs
                        [(first entries)
                         {:actor :nexus :optional? true :missing? true :authority nil :seq nil :cid nil :log nil}]
                        {:pinned-pubkeys pinned-pks :now-ms 1797350000400})
          spoofed-prism (td/live-fold-pinned-actor-logs
                         [(first entries)
                          (make-fetched-actor-entry
                           :prism 2
                           [{:event-id "prism-bad" :ts-ms 1797350000500 :op :upsert :item-id "BAD-PRISM" :fields {:state :open}}]
                           {:authority-override "302a300506032b6570032100deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"})]
                         {:pinned-pubkeys pinned-pks :now-ms 1797350000600})
          steward-warn (tracker/build-steward-snapshot
                        [(-> (first entries) :log)]
                        {:axiom (-> (first entries) :cid)}
                        {:steward :lumen :now-ms 1797350000100 :optional-absent-actors #{:prism}})
          steward-expired (tracker/build-steward-snapshot
                           [(-> (first entries) :log)]
                           {:axiom (-> (first entries) :cid)}
                           {:steward :lumen :now-ms tracker/optional-actor-expiry-ms :optional-absent-actors #{:prism}})]
      (is (true? (:ok? res-missing)))
      (is (= [{:severity :warning :reason :optional-actor-log-absent :actor :prism}]
             (mapv #(select-keys % [:severity :reason :actor]) (:diagnostics res-missing))))
      (is (true? (get-in res-missing [:actor-freshness :prism :optional?])))
      (is (true? (get-in res-missing [:actor-freshness :prism :missing?])))
      (is (false? (get-in res-missing [:actor-freshness :prism :verified?])))
      (is (true? (:ok? res-pub)))
      (is (empty? (:diagnostics res-pub)))
      (is (true? (get-in res-pub [:actor-freshness :prism :verified?])))
      (is (= #{"REQ-1" "PRISM-1"} (set (map :item-id (get-in res-pub [:snapshot :items])))))
      (is (= :optional-actor-tolerance-expired
             (get-in res-expired [:actor-freshness :prism :error])))
      (is (some #(= :optional-actor-tolerance-expired (:reason %)) (:diagnostics res-expired)))
      (is (= :tracker-actor-seq-rollback
             (get-in res-rollback [:actor-freshness :prism :error])))
      (is (some #(= :tracker-actor-seq-rollback (:reason %)) (:diagnostics res-rollback)))
      (is (some #(= :tracker-actor-authority-mismatch (:reason %)) (:diagnostics non-404-prism)))
      (is (some #(= :tracker-actor-authority-mismatch (:reason %)) (:diagnostics bad-required)))
      (is (some #(= :tracker-actor-authority-mismatch (:reason %)) (:diagnostics spoofed-prism)))
      (is (some #(and (= :warning (:severity %))
                      (= :optional-actor-log-absent (:reason %))
                      (= :prism (:actor %)))
                (:diagnostics steward-warn)))
      (is (some #(and (= :error (:severity %))
                      (= :optional-actor-tolerance-expired (:reason %))
                      (= :prism (:actor %)))
                (:diagnostics steward-expired)))
      (let [res-nil-now (td/live-fold-pinned-actor-logs entries {:pinned-pubkeys pinned-pks})
            steward-nil-now (tracker/build-steward-snapshot
                             [(-> (first entries) :log)]
                             {:axiom (-> (first entries) :cid)}
                             {:steward :lumen :optional-absent-actors #{:prism}})]
        (is (false? (tracker/optional-actor-tolerated? :prism)))
        (is (false? (tracker/optional-actor-tolerated? :prism nil false)))
        (is (= :optional-actor-tolerance-expired
               (get-in res-nil-now [:actor-freshness :prism :error])))
        (is (some #(= :optional-actor-tolerance-expired (:reason %)) (:diagnostics res-nil-now)))
        (is (some #(and (= :error (:severity %))
                        (= :optional-actor-tolerance-expired (:reason %))
                        (= :prism (:actor %)))
                  (:diagnostics steward-nil-now))))))

  #?(:clj
     (testing "tracker-fold/fetch-actor-log! enforces optional expiry & prior-cids ratchet on 404, and browser_main scopes not_found to strict HTTP 404"
       (let [throw-404 (fn [_url] (throw (java.io.FileNotFoundException. "HTTP 404")))
             throw-500 (fn [_url] (throw (java.io.IOException. "HTTP 500")))
             snap-bytes (.getBytes (pr-str {:actor-log-cids {:prism (apply str (repeat 64 "b"))}}) "UTF-8")
             snap-cid (let [md (java.security.MessageDigest/getInstance "SHA-256")]
                        (apply str (map #(format "%02x" (bit-and % 0xff)) (.digest md snap-bytes))))
             snap-ptr (.getBytes (pr-str {:cid snap-cid}) "UTF-8")
             ok-snap-fn (fn [u] (if (.contains u "/pointer?") snap-ptr snap-bytes))
             bad-sha-fn (fn [u] (if (.contains u "/pointer?") snap-ptr (.getBytes "corrupt" "UTF-8")))
             browser-src (slurp "src/bitecho/browser_main.cljs")]
         (is (= {:actor :prism :optional-absent? true}
                (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" "prism" "plans/tracker/actors/prism.edn"
                                               {:get-bytes-fn throw-404 :now-ms 1797350000100})))
         (is (thrown? java.io.FileNotFoundException
                      (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" "prism" "plans/tracker/actors/prism.edn"
                                                     {:get-bytes-fn throw-404 :now-ms nil})))
         (is (thrown? java.io.FileNotFoundException
                      (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" "prism" "plans/tracker/actors/prism.edn"
                                                     {:get-bytes-fn throw-404 :now-ms tracker/optional-actor-expiry-ms})))
         (is (thrown? java.io.FileNotFoundException
                      (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" "prism" "plans/tracker/actors/prism.edn"
                                                     {:get-bytes-fn throw-404
                                                      :now-ms 1797350000100
                                                      :prior-cids {:prism (apply str (repeat 64 "a"))}})))
         (is (thrown? java.io.FileNotFoundException
                      (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" "lumen" "plans/tracker/actors/lumen.edn" throw-404)))
         (is (= {} (tracker-fold/fetch-prior-actor-cids "https://ns1.bitecho.org" "bitecho.org/dev" throw-404)))
         (is (= {:prism (apply str (repeat 64 "b"))}
                (tracker-fold/fetch-prior-actor-cids "https://ns1.bitecho.org" "bitecho.org/dev" ok-snap-fn)))
         (is (thrown? java.io.IOException
                      (tracker-fold/fetch-prior-actor-cids "https://ns1.bitecho.org" "bitecho.org/dev" throw-500)))
         (is (thrown? clojure.lang.ExceptionInfo
                      (tracker-fold/fetch-prior-actor-cids "https://ns1.bitecho.org" "bitecho.org/dev" bad-sha-fn)))
         (is (.contains browser-src "\"not_found\" true"))
         (is (.contains browser-src "saw-404?"))
         (is (.contains browser-src "(true? (get m \"not_found\"))"))
         (is (.contains (str browser-src "\n" (slurp "src/bitecho/shell/browser.cljc"))
                        "(:error f) (assoc \"error\" (name (:error f)))"))
         (let [js-script (str "const t = require('./web/app/tracker/tracker.js');"
                              "const okOpt = t.computePartialBannerText({"
                              "  partial: false,"
                              "  verifiedActors: 4,"
                              "  actorFreshness: {"
                              "    axiom: {verified: true, seq: 42},"
                              "    lumen: {verified: true, seq: 65},"
                              "    nexus: {verified: true, seq: 43},"
                              "    vector: {verified: true, seq: 41},"
                              "    prism: {verified: false, optional: true, missing: true}"
                              "  }"
                              "});"
                              "if (okOpt !== null) throw new Error('Expected null for tolerated optional actor, got: ' + okOpt);"
                              "const expired = t.computePartialBannerText({"
                              "  partial: true,"
                              "  verifiedActors: 4,"
                              "  actorFreshness: {"
                              "    axiom: {verified: true, seq: 42},"
                              "    lumen: {verified: true, seq: 65},"
                              "    nexus: {verified: true, seq: 43},"
                              "    vector: {verified: true, seq: 41},"
                              "    prism: {verified: false, optional: true, missing: true, error: 'optional-actor-tolerance-expired'}"
                              "  }"
                              "});"
                              "if (!expired || expired.indexOf('unverified/missing: prism') === -1) throw new Error('Expected failure banner when expired: ' + expired);"
                              "const errPreFlag = t.computePartialBannerText({"
                              "  partial: false,"
                              "  verifiedActors: 4,"
                              "  actorFreshness: {"
                              "    axiom: {verified: true, seq: 42},"
                              "    prism: {verified: false, optional: true, missing: true, error: 'tracker-actor-seq-rollback'}"
                              "  }"
                              "});"
                              "if (!errPreFlag || errPreFlag.indexOf('unverified/missing: prism') === -1) throw new Error('Expected fail-closed banner on actor error: ' + errPreFlag);"
                              "const reqMissing = t.computePartialBannerText({"
                              "  partial: false,"
                              "  verifiedActors: 3,"
                              "  actorFreshness: {"
                              "    axiom: {verified: true, seq: 42},"
                              "    nexus: {verified: false, missing: true}"
                              "  }"
                              "});"
                              "if (!reqMissing || reqMissing.indexOf('unverified/missing: nexus') === -1) throw new Error('Expected fail-closed banner on required actor: ' + reqMissing);"
                              "const metaOk = t.formatFoldMetaText({updatedAtMs: 1797521500000, updatedBy: 'live-browser-fold'}, {"
                              "  partial: false,"
                              "  actorFreshness: {"
                              "    axiom: {verified: true, seq: 42},"
                              "    prism: {verified: false, optional: true, missing: true}"
                              "  }"
                              "});"
                              "if (metaOk.indexOf('prism(pending)') === -1 || metaOk.indexOf('prism#?!') !== -1) throw new Error('Expected prism(pending), got: ' + metaOk);"
                              "const metaExp = t.formatFoldMetaText({updatedAtMs: 1797521500000, updatedBy: 'live-browser-fold'}, {"
                              "  partial: true,"
                              "  actorFreshness: {"
                              "    axiom: {verified: true, seq: 42},"
                              "    prism: {verified: false, optional: true, missing: true, error: 'optional-actor-tolerance-expired'}"
                              "  }"
                              "});"
                              "if (metaExp.indexOf('prism#?!') === -1) throw new Error('Expected prism#?! when expired, got: ' + metaExp);"
                              "console.log('TRACKER_JS_BANNER_OK');")
               res (sh/sh "node" "-e" js-script)]
           (is (= 0 (:exit res)) (str "Node tracker.js banner checks failed: " (:err res) " " (:out res))))))))

#?(:clj
   (deftest tracker-fold-wave2b-read-auth-headers-verify-test
     (testing "FOLLOWUP-TRACKER-FOLD-WAVE2B-READ-AUTH: build-read-auth-headers signs X-Bitecho-Read-Sig verified by core-infra/verify-http-read-auth for pointer and blob URLs"
       (let [kp-mod (requiring-resolve 'bitecho.crypto.key-provider/make-memory-key-provider)
             kp-pk (requiring-resolve 'bitecho.crypto.key-provider/public-key)
             kp-sign (requiring-resolve 'bitecho.crypto.key-provider/sign)
             seed (byte-array 32 (byte 7))
             provider (kp-mod seed :encrypted-keystore-0600)
             auth-id {:pubkey-hex (kp-pk provider) :signer #(kp-sign provider %) :epoch 336000}
             build-hdrs (requiring-resolve 'bitecho.shell.tracker-fold/build-read-auth-headers)
             verify-auth (requiring-resolve 'bitecho.core.infra/verify-http-read-auth)
             now-ms 1797533000000
             ptr-url "https://ns1.bitecho.org/artifact/v1/pointer?subnet=bitecho.org%2Fdev&path=plans%2Ftracker%2Factors%2Fvector.edn"
             blob-cid (apply str (repeat 64 "a"))
             blob-url (str "https://ns1.bitecho.org/artifact/v1/blob/" blob-cid)
             ptr-hdrs (build-hdrs auth-id "bitecho.org/dev" ptr-url now-ms)
             blob-hdrs (build-hdrs auth-id "bitecho.org/dev" blob-url now-ms)
             v-ptr (verify-auth {:pubkey (get ptr-hdrs "X-Bitecho-Pubkey")
                                 :sig-hex (get ptr-hdrs "X-Bitecho-Read-Sig")
                                 :epoch-str (get ptr-hdrs "X-Bitecho-Read-Epoch")
                                 :nonce (get ptr-hdrs "X-Bitecho-Read-Nonce")
                                 :method "GET"
                                 :path "/artifact/v1/pointer"
                                 :subnet "bitecho.org/dev"
                                 :server-epoch 336000})
             v-blob (verify-auth {:pubkey (get blob-hdrs "X-Bitecho-Pubkey")
                                  :sig-hex (get blob-hdrs "X-Bitecho-Read-Sig")
                                  :epoch-str (get blob-hdrs "X-Bitecho-Read-Epoch")
                                  :nonce (get blob-hdrs "X-Bitecho-Read-Nonce")
                                  :method "GET"
                                  :path (str "/artifact/v1/blob/" blob-cid)
                                  :subnet "bitecho.org/dev"
                                  :server-epoch 336000})]
         (is (true? (:ok? v-ptr)) (pr-str v-ptr))
         (is (true? (:ok? v-blob)) (pr-str v-blob))
         (is (nil? (build-hdrs nil "bitecho.org/dev" ptr-url now-ms)))))))

#?(:clj
   (deftest tracker-fold-storage-rpc-fetch-path-and-fail-closed-test
     (let [sha256-hex (fn [^bytes bs]
                        (let [md (java.security.MessageDigest/getInstance "SHA-256")]
                          (apply str (map #(format "%02x" (bit-and % 0xff)) (.digest md bs)))))
           log-edn {:schema "bitecho/tracker-actor-log-v1"
                    :actor :axiom
                    :seq 42
                    :events []}
           log-bytes (.getBytes (pr-str log-edn) "UTF-8")
           log-cid (sha256-hex log-bytes)
           snap-edn {:actor-log-cids {:axiom log-cid}}
           snap-bytes (.getBytes (pr-str snap-edn) "UTF-8")
           snap-cid (sha256-hex snap-bytes)
           extract-flag (fn [args flag]
                          (let [idx (.indexOf ^java.util.List (vec args) flag)]
                            (when (and (>= idx 0) (< (inc idx) (count args)))
                              (nth args (inc idx)))))]
       (testing "FIX-TRACKER-FOLD-STORAGE-RPC: routes pointer+blob fetch through signed ctl artifact-get --out, verifies SHA-256 == CID"
         (let [invoked-cmds (atom [])
               mock-sh (fn [& cmd]
                         (swap! invoked-cmds conj (vec cmd))
                         (let [out-path (extract-flag cmd "--out")
                               art-path (extract-flag cmd "--path")
                               [bs cid seq-n] (if (= art-path tracker/canonical-snapshot-edn-path)
                                                [snap-bytes snap-cid 10]
                                                [log-bytes log-cid 42])]
                           (java.nio.file.Files/write (.toPath (java.io.File. ^String out-path)) ^bytes bs (into-array java.nio.file.OpenOption []))
                           {:exit 0
                            :out (str "{\"ok\":true,\"cid\":\"" cid "\",\"seq\":" seq-n ",\"out\":\"" out-path "\"}")
                            :err ""}))
               fetch-fn (tracker-fold/make-storage-rpc-fetch-fn
                         {:bundle "dist/bitecho-light-node.cjs"
                          :state-dir "/tmp/fake-state"
                          :subnet "bitecho.org/dev"
                          :relay-url "https://ns1.bitecho.org"
                          :sh-fn mock-sh})
               prior (tracker-fold/fetch-prior-actor-cids "https://ns1.bitecho.org" "bitecho.org/dev" {:fetch-artifact-fn fetch-fn})
               actor-res (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :axiom "plans/tracker/actors/axiom.edn"
                                                        {:fetch-artifact-fn fetch-fn
                                                         :prior-cids prior
                                                         :now-ms 1797350000100})]
           (is (= {:axiom log-cid} prior))
           (is (= :axiom (:actor actor-res)))
           (is (= log-cid (:cid actor-res)))
           (is (= 42 (:seq actor-res)))
           (is (= log-edn (:log actor-res)))
           (is (= 2 (count @invoked-cmds)))
           (let [cmd0 (first @invoked-cmds)]
             (is (= "node" (first cmd0)))
             (is (= "dist/bitecho-light-node.cjs" (second cmd0)))
             (is (some #(= "--state-dir" %) cmd0))
             (is (some #(= "--subnet-id" %) cmd0))
             (is (some #(= "--relay-url" %) cmd0))
             (is (some #(= "--out" %) cmd0)))))

       (testing "FIX-TRACKER-FOLD-STORAGE-RPC: 404 / missing-artifact / pointer-not-found preserves optional-actor-tolerated? and fetch-prior-actor-cids -> {}"
         (doseq [receipt ["{\"ok\":false,\"error\":\"pointer-not-found\"}"
                          "{\"ok\":false,\"error\":\"missing-artifact\",\"diagnose\":{\"reason\":\"artifact-missing-on-replicas\"}}"]]
           (let [not-found-sh (fn [& _cmd] {:exit 1 :out receipt :err ""})
                 fetch-fn (tracker-fold/make-storage-rpc-fetch-fn
                           {:bundle "dist/bitecho-light-node.cjs"
                            :state-dir "/tmp/fake-state"
                            :subnet "bitecho.org/dev"
                            :relay-url "https://ns1.bitecho.org"
                            :sh-fn not-found-sh})]
             (is (= {} (tracker-fold/fetch-prior-actor-cids "https://ns1.bitecho.org" "bitecho.org/dev" {:fetch-artifact-fn fetch-fn})))
             (is (= {:actor :prism :optional-absent? true}
                    (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :prism "plans/tracker/actors/prism.edn"
                                                   {:fetch-artifact-fn fetch-fn :now-ms 1797350000100})))
             (is (thrown? java.io.FileNotFoundException
                          (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :axiom "plans/tracker/actors/axiom.edn"
                                                         {:fetch-artifact-fn fetch-fn :now-ms 1797350000100}))))))

       (testing "Lumen H2: HTTP 402/403 and payment/auth errors stay fail-closed (never masked as 404 even for optional actors)"
         (doseq [receipt ["{\"ok\":false,\"status\":402,\"error\":\"payment-required\"}"
                          "{\"ok\":false,\"status\":403,\"error\":\"forbidden\"}"]]
           (let [err-sh (fn [& _cmd] {:exit 1 :out receipt :err ""})
                 fetch-fn (tracker-fold/make-storage-rpc-fetch-fn
                           {:bundle "dist/bitecho-light-node.cjs"
                            :state-dir "/tmp/fake-state"
                            :subnet "bitecho.org/dev"
                            :relay-url "https://ns1.bitecho.org"
                            :sh-fn err-sh})]
             (is (thrown? clojure.lang.ExceptionInfo
                          (tracker-fold/fetch-prior-actor-cids "https://ns1.bitecho.org" "bitecho.org/dev" {:fetch-artifact-fn fetch-fn})))
             (is (thrown? clojure.lang.ExceptionInfo
                          (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :prism "plans/tracker/actors/prism.edn"
                                                         {:fetch-artifact-fn fetch-fn :now-ms 1797350000100}))))))

       (testing "Axiom M1: valid JSON non-404 status never overridden by raw out/err substring matching; raw fallback only on non-JSON"
         (let [json-500-with-404-stderr (fn [& _cmd]
                                          {:exit 1
                                           :out "{\"ok\":false,\"status\":500,\"error\":\"internal-error\"}"
                                           :err "debug: pointer-not-found http 404"})
               fetch-500 (tracker-fold/make-storage-rpc-fetch-fn
                          {:bundle "dist/bitecho-light-node.cjs"
                           :state-dir "/tmp/fake-state"
                           :subnet "bitecho.org/dev"
                           :sh-fn json-500-with-404-stderr})
               non-json-404 (fn [& _cmd]
                              {:exit 1 :out "not-json" :err "ERROR: pointer-not-found"})
               fetch-non-json-404 (tracker-fold/make-storage-rpc-fetch-fn
                                   {:bundle "dist/bitecho-light-node.cjs"
                                    :state-dir "/tmp/fake-state"
                                    :subnet "bitecho.org/dev"
                                    :sh-fn non-json-404})
               non-json-402 (fn [& _cmd]
                              {:exit 1 :out "not-json" :err "HTTP 402 payment-required pointer-not-found"})
               fetch-non-json-402 (tracker-fold/make-storage-rpc-fetch-fn
                                   {:bundle "dist/bitecho-light-node.cjs"
                                    :state-dir "/tmp/fake-state"
                                    :subnet "bitecho.org/dev"
                                    :sh-fn non-json-402})]
           (is (thrown? clojure.lang.ExceptionInfo
                        (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :prism "plans/tracker/actors/prism.edn"
                                                       {:fetch-artifact-fn fetch-500 :now-ms 1797350000100}))
               "parsed JSON status 500 must fail closed even if stderr contains pointer-not-found / http 404")
           (is (= {:actor :prism :optional-absent? true}
                  (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :prism "plans/tracker/actors/prism.edn"
                                                 {:fetch-artifact-fn fetch-non-json-404 :now-ms 1797350000100}))
               "unparseable non-JSON output with pointer-not-found falls back to FileNotFoundException")
           (is (thrown? clojure.lang.ExceptionInfo
                        (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :prism "plans/tracker/actors/prism.edn"
                                                       {:fetch-artifact-fn fetch-non-json-402 :now-ms 1797350000100}))
               "unparseable non-JSON output mentioning HTTP 402 / payment-required must stay fail-closed")))

       (testing "Axiom M2: bounded subprocess timeout fails closed loudly instead of hanging indefinitely"
         (let [hang-sh (fn [& _cmd] (Thread/sleep 2000) {:exit 0 :out "{}" :err ""})
               fetch-fn (tracker-fold/make-storage-rpc-fetch-fn
                         {:bundle "dist/bitecho-light-node.cjs"
                          :state-dir "/tmp/fake-state"
                          :subnet "bitecho.org/dev"
                          :timeout-ms 50
                          :sh-fn hang-sh})]
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"timed out"
                                 (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :axiom "plans/tracker/actors/axiom.edn"
                                                                {:fetch-artifact-fn fetch-fn :now-ms 1797350000100})))))

       (testing "FIX-TRACKER-FOLD-STORAGE-RPC: SHA-256 mismatch fails closed with ExceptionInfo"
         (let [corrupt-sh (fn [& cmd]
                            (let [out-path (extract-flag cmd "--out")]
                              (java.nio.file.Files/write (.toPath (java.io.File. ^String out-path))
                                                         (.getBytes "tampered-bytes" "UTF-8")
                                                         (into-array java.nio.file.OpenOption []))
                              {:exit 0
                               :out (str "{\"ok\":true,\"cid\":\"" log-cid "\",\"seq\":42}")
                               :err ""}))
               fetch-fn (tracker-fold/make-storage-rpc-fetch-fn
                         {:bundle "dist/bitecho-light-node.cjs"
                          :state-dir "/tmp/fake-state"
                          :subnet "bitecho.org/dev"
                          :sh-fn corrupt-sh})]
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"SHA-256 mismatch"
                                 (tracker-fold/fetch-actor-log! "https://ns1.bitecho.org" "bitecho.org/dev" :axiom "plans/tracker/actors/axiom.edn"
                                                                {:fetch-artifact-fn fetch-fn :now-ms 1797350000100}))))))))

(deftest prop-tracker-blocked-by-dangling-and-cycle-fail-closed-test
  (testing "Valid DAGs emit zero graph errors; dangling :blocked-by refs and cycles emit fail-closed diagnostics"
    (let [gen-dag-size (gen/choose 2 8)
          res (tc/quick-check
               50
               (prop/for-all [n gen-dag-size
                              mode (gen/elements [:valid-dag :dangling-ref :cycle-2 :cycle-3 :dangling-milestone-ref])]
                             (let [ids (mapv #(str "ITEM-" %) (range n))
                                   base-events
                                   (mapv (fn [i]
                                           {:event-id (str "ev-" i)
                                            :ts-ms (+ 1000 i)
                                            :op :upsert
                                            :item-id (nth ids i)
                                            :fields (cond-> {:title (str "Item " i)
                                                             :kind :gap
                                                             :state :open
                                                             :priority :p0
                                                             :owner :nexus}
                                                      (pos? i)
                                                      (assoc :blocked-by #{(nth ids (dec i))}))})
                                         (range n))
                                   events
                                   (case mode
                                     :valid-dag base-events
                                     :dangling-ref
                                     (conj base-events
                                           {:event-id "ev-dangling"
                                            :ts-ms 9000
                                            :op :upsert
                                            :item-id "MILESTONE-TESTNET"
                                            :fields {:title "Testnet Milestone"
                                                     :kind :wave
                                                     :state :implementing
                                                     :priority :p0
                                                     :owner :axiom
                                                     :blocked-by #{(first ids) "NON-EXISTENT-P0"}}})
                                     :cycle-2
                                     (update-in base-events [0 :fields :blocked-by] (fnil conj #{}) (nth ids 1))
                                     :cycle-3
                                     (let [hi (min (dec n) 2)]
                                       (update-in base-events [0 :fields :blocked-by] (fnil conj #{}) (nth ids hi)))
                                     :dangling-milestone-ref
                                     (conj base-events
                                           {:event-id "ev-ms-warn"
                                            :ts-ms 9000
                                            :op :upsert
                                            :item-id "MILESTONE-TESTNET"
                                            :fields {:title "Testnet Milestone"
                                                     :kind :wave
                                                     :state :implementing
                                                     :priority :p0
                                                     :owner :axiom
                                                     :blocked-by #{(first ids)}
                                                     :milestone-refs {:p1 #{"MISSING-P1"}}}}))
                                   {:keys [diagnostics]} (tracker/fold-actor-logs
                                                          [{:schema "bitecho/tracker-actor-log-v1"
                                                            :actor :nexus
                                                            :seq 1
                                                            :events events}])
                                   hard-reasons (set (keep #(when-not (= :warning (:severity %)) (:reason %)) diagnostics))
                                   warn-reasons (set (keep #(when (= :warning (:severity %)) (:reason %)) diagnostics))]
                               (case mode
                                 :valid-dag (and (not (contains? hard-reasons :dangling-blocked-by-ref))
                                                 (not (contains? hard-reasons :blocked-by-cycle)))
                                 :dangling-ref (contains? hard-reasons :dangling-blocked-by-ref)
                                 :cycle-2 (contains? hard-reasons :blocked-by-cycle)
                                 :cycle-3 (contains? hard-reasons :blocked-by-cycle)
                                 :dangling-milestone-ref (and (empty? hard-reasons)
                                                              (contains? warn-reasons :dangling-milestone-ref))))))]
      (is (:pass? res) (pr-str res)))))

(deftest milestone-summary-and-markdown-renderer-test
  (testing "MILESTONE-TESTNET renders top-of-file critical-path progress, ready/blocked P0s, and P1-P3 ref counts"
    (let [events [{:event-id "e1" :ts-ms 1001 :op :upsert :item-id "P0-DONE"
                   :fields {:title "Done P0" :kind :gap :state :closed :priority :p0 :owner :nexus
                            :evidence {:commit "abc1234"}}}
                  {:event-id "e2" :ts-ms 1002 :op :upsert :item-id "P0-READY"
                   :fields {:title "Ready Leaf P0" :kind :gap :state :open :priority :p0 :owner :vector
                            :blocked-by #{"P0-DONE"}}}
                  {:event-id "e3" :ts-ms 1003 :op :upsert :item-id "P0-BLOCKED"
                   :fields {:title "Blocked P0" :kind :gap :state :open :priority :p0 :owner :lumen
                            :blocked-by #{"P0-READY"}}}
                  {:event-id "e4" :ts-ms 1004 :op :upsert :item-id "P1-OPT"
                   :fields {:title "Optional P1" :kind :followup :state :open :priority :p1 :owner :nexus}}
                  {:event-id "e5" :ts-ms 1005 :op :upsert :item-id "MILESTONE-TESTNET"
                   :fields {:title "Public Testnet Milestone" :kind :wave :state :implementing
                            :priority :p0 :owner :axiom :simon-go? true
                            :blocked-by #{"P0-DONE" "P0-BLOCKED"}
                            :milestone-refs {:p1 #{"P1-OPT"} :p2 #{} :p3 #{}}}}]
          {:keys [snapshot diagnostics]} (tracker/fold-actor-logs
                                          [{:schema "bitecho/tracker-actor-log-v1"
                                            :actor :axiom
                                            :seq 1
                                            :events events}])
          summaries (tracker/milestone-summaries snapshot)
          ms (first summaries)
          md (tracker/render-markdown snapshot)]
      (is (empty? diagnostics) (str "Expected zero diagnostics, got: " (pr-str diagnostics)))
      (is (= 1 (count summaries)))
      (is (= "MILESTONE-TESTNET" (:item-id ms)))
      (is (= 3 (:total-deps ms)) "Transitive closure includes P0-DONE, P0-READY, and P0-BLOCKED")
      (is (= 1 (:closed-count ms)))
      (is (= ["P0-READY"] (mapv :item-id (:ready-deps ms))))
      (is (= ["P0-BLOCKED"] (mapv :item-id (:blocked-deps ms))))
      (is (str/includes? md "## Milestone: MILESTONE-TESTNET"))
      (is (str/includes? md "**1/3** P0 dependencies closed (`2` remaining)"))
      (is (str/includes? md "**P0-READY**"))
      (is (str/includes? md "**P0-BLOCKED**"))
      (is (< (.indexOf md "## Milestone: MILESTONE-TESTNET")
             (.indexOf md "## Waiting on Simon"))
          "Milestone critical-path section must appear above Waiting on Simon"))))
