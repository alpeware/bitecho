(ns bitecho.tracker-dashboard-test
  (:require [bitecho.index.tracker-dashboard :as td]
            [clojure.set :as set]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])))

(def ^:private gen-state
  (gen/elements [:open :implementing :verifying :queued :draft :consented :backlog :proposed :closed :tabled :superseded]))

(def ^:private gen-priority
  (gen/elements [:p0 :p1 :p2 :p3]))

(def ^:private gen-group
  (gen/elements [:g1 :g2 :g3 :g5 :g6 :g7 :g8 :g10 nil]))

(def ^:private gen-actor
  (gen/elements [:axiom :lumen :nexus :vector :simon]))

(def ^:private base-now-ms 1797344000000)

(def ^:private gen-item
  (gen/let [idx (gen/choose 1 9999)
            state gen-state
            priority gen-priority
            group gen-group
            owner (gen/elements [:axiom :lumen :nexus :vector])
            waiting-on (gen/set gen-actor {:max-elements 2})
            blocked-by (gen/set (gen/elements ["DEP-1" "DEP-2"]) {:max-elements 2})
            age-days (gen/choose 0 14)
            simon-go? gen/boolean]
    (let [closed-ts (when (= state :closed)
                      (- base-now-ms (* age-days 86400000)))]
      {:item-id (str "ITEM-" idx)
       :title (str "Sample item " idx)
       :state state
       :priority priority
       :group group
       :owner owner
       :waiting-on waiting-on
       :blocked-by blocked-by
       :blocking-gates (if (seq blocked-by) [:dep] [])
       :simon-go? simon-go?
       :last-ts-ms (or closed-ts (- base-now-ms (* age-days 3600000)))
       :stage-ts (cond-> {:opened (- base-now-ms (* (+ age-days 2) 86400000))}
                   closed-ts (assoc :closed closed-ts))})))

(def ^:private gen-snapshot
  (gen/let [items (gen/vector gen-item 0 25)]
    (let [deduped (vals (into {} (map (juxt :item-id identity) items)))]
      {:schema "bitecho/tracker-v1"
       :updated-at-ms base-now-ms
       :event-count (* 3 (count deduped))
       :actors [:axiom :lumen :nexus :vector]
       :items (vec deduped)})))

(deftest tracker-dashboard-stats-property-invariants-test
  (testing "generative conservation, velocity monotonicity, and deterministic ordering invariants"
    (let [res (tc/quick-check
               50
               (prop/for-all [snap gen-snapshot]
                             (let [stats (td/compute-dashboard-stats snap {:now-ms base-now-ms :window-days 7})
                                   items (:items snap)
                                   expected-terminal (count (filter #(contains? td/terminal-states (:state %)) items))
                                   expected-open (- (count items) expected-terminal)
                                   vel (:velocity stats)
                                   daily-sum (reduce + 0 (map :count (:daily-closed vel)))
                                   expected-waiting-simon (count (filter #(and (not (contains? td/terminal-states (:state %)))
                                                                               (contains? (set (:waiting-on %)) :simon))
                                                                         items))]
                               (and (true? (:ok? stats))
                                    (= td/dashboard-stats-schema (:schema stats))
                                    (= (count items) (:total-items stats))
                                    (= expected-open (:open-count stats))
                                    (= expected-terminal (:terminal-count stats))
                                    (= (:total-items stats) (+ (:open-count stats) (:terminal-count stats)))
                                    (= (:total-items stats) (reduce + 0 (vals (:by-state stats))))
                                    (= expected-waiting-simon (:waiting-on-simon-count stats))
                                    (= expected-waiting-simon (count (:waiting-on-simon stats)))
                                    (<= (:closed-24h vel) (:closed-7d vel))
                                    (<= (:closed-7d vel) (:closed-count stats))
                                    (= daily-sum (:closed-7d vel))
                                    (= 7 (count (:daily-closed vel)))
                                    (empty? (:diagnostics stats))))))]
      (is (:pass? res) (pr-str res)))))

(deftest tracker-dashboard-fail-closed-malformed-snapshot-test
  (testing "malformed or non-tracker snapshots fail closed with counted :diagnose effect"
    (doseq [bad [nil "not-a-map" {} {:schema "wrong/v0" :items []} {:schema "bitecho/tracker-v1" :items "bad"}]]
      (let [res (td/compute-dashboard-stats bad {:now-ms base-now-ms})]
        (is (false? (:ok? res)))
        (is (= :invalid-tracker-snapshot (:error res)))
        (is (= 1 (count (:diagnostics res))))
        (is (= :fx/diagnose (:fx/type (first (:diagnostics res)))))))))

(deftest tracker-app-csp-validator-negative-cases-test
  (testing "validate-tracker-app-csp rejects missing CSP, external CDNs, inline script, eval/innerHTML, wildcard postMessage, and keystore access"
    (let [bad-html "<html><head><script src='https://cdn.jsdelivr.net/npm/foo.js'></script><script>alert(1)</script></head><body></body></html>"
          bad-js "document.body.innerHTML = x; eval('1+1'); const k = keystore.privateKey; window.parent.postMessage(m, '*');"
          bad-css "@import url('https://fonts.googleapis.com/css2?family=Inter');"
          res (td/validate-tracker-app-csp bad-html bad-js bad-css)]
      (is (false? (:ok? res)))
      (is (= #{:missing-strict-csp-meta
               :external-cdn-url-detected
               :inline-script-detected
               :unsafe-js-sink-or-secret-ref
               :missing-readonly-mcp-bridge
               :wildcard-postmessage-origin
               :missing-bridge-auth-or-edn-bounds}
             (set (:violations res))))
      (is (every? #(= :fx/diagnose (:fx/type %)) (:diagnostics res))))))

#?(:clj
   (deftest live-web-app-tracker-bundle-security-and-csp-test
     (testing "web/app/tracker/{index.html,tracker.js,tracker.css} exist and pass strict CSP, zero-CDN, zero-innerHTML, read-only MCP checks"
       (let [html-f (io/file "web/app/tracker/index.html")
             js-f (io/file "web/app/tracker/tracker.js")
             css-f (io/file "web/app/tracker/tracker.css")]
         (is (.exists html-f) "web/app/tracker/index.html must exist")
         (is (.exists js-f) "web/app/tracker/tracker.js must exist")
         (is (.exists css-f) "web/app/tracker/tracker.css must exist")
         (when (and (.exists html-f) (.exists js-f) (.exists css-f))
           (let [res (td/validate-tracker-app-csp (slurp html-f) (slurp js-f) (slurp css-f))]
             (is (true? (:ok? res)) (pr-str (:violations res)))
             (is (empty? (:violations res)))
             (is (empty? (:diagnostics res)))))))))

(deftest prop-soak-and-fleet-roll-summary-invariants-test
  (testing "FEAT-APP-TRACKER-SOAK-AND-FLEET-ROLL: generative soak-gate extraction, countdown bounds, and canary-in-flight invariants"
    (let [gen-gate (gen/elements ["72h-shadow-soak" "24h-canary-soak" "3m-soak" "soak-gate" "stage-2-3-of-3" "simon-go"])
          gen-soak-item (gen/let [idx (gen/choose 1 500)
                                  state gen-state
                                  priority gen-priority
                                  gates (gen/vector gen-gate 0 3)
                                  age-hrs (gen/choose 0 120)]
                          {:item-id (str "SOAK-" idx)
                           :title (str "Item " idx)
                           :state state
                           :priority priority
                           :owner :vector
                           :blocking-gates gates
                           :last-ts-ms (- base-now-ms (* age-hrs 3600000))
                           :stage-ts {:opened (- base-now-ms (* age-hrs 3600000))}})
          gen-cid (gen/elements ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"])
          res (tc/quick-check
               50
               (prop/for-all [items (gen/vector gen-soak-item 0 20)
                              has-act? gen/boolean
                              has-can? gen/boolean
                              act-cid gen-cid
                              can-cid gen-cid
                              act-seq (gen/choose 1000 2000)
                              can-seq (gen/choose 1000 2000)
                              rel-seq (gen/choose 1 100)]
                             (let [deduped (vec (vals (into {} (map (juxt :item-id identity) items))))
                                   snap {:schema "bitecho/tracker-v1"
                                         :updated-at-ms base-now-ms
                                         :items deduped}
                                   active (when has-act?
                                            {:target-version "0.23.28"
                                             :seq act-seq
                                             :activate-at-epoch 264348
                                             :code-target-cid act-cid})
                                   canary (when has-can?
                                            {:target-version "0.23.28"
                                             :seq can-seq
                                             :activate-at-epoch 279900
                                             :code-target-cid can-cid})
                                   web-rel {:version (str "v0.23.28-release-abc-" rel-seq)
                                            :seq rel-seq
                                            :pointer-seq (+ rel-seq 16)
                                            :published-at-ms (- base-now-ms 600000)}
                                   out (td/compute-soak-and-roll-summary
                                        snap
                                        {:now-ms base-now-ms
                                         :active-roll active
                                         :canary-roll canary
                                         :web-release web-rel})
                                   active-soaks (:active-soaks out)
                                   elapsed-soaks (:elapsed-soaks out)
                                   all-soaks (:all-soaks out)
                                   by-id (into {} (map (juxt :item-id identity) deduped))
                                   expected-roll-status (cond
                                                          (or (nil? active) (nil? canary)) :unavailable
                                                          (or (not= act-cid can-cid) (> can-seq act-seq)) :canary-in-flight
                                                          :else :synced)
                                   expected-canary-in-flight? (= :canary-in-flight expected-roll-status)
                                   roll-diags (filter #(= :fleet-roll-pointers-unavailable (:reason %)) (:diagnostics out))
                                   elapsed-diags (filter #(= :soak-elapsed-awaiting-disposition (:reason %)) (:diagnostics out))]
                               (and (true? (:ok? out))
                                    (= expected-roll-status (get-in out [:fleet-roll :roll-status]))
                                    (= expected-canary-in-flight? (get-in out [:fleet-roll :canary-in-flight?]))
                                    (= (if (= :unavailable expected-roll-status) 1 0) (count roll-diags))
                                    (= (count elapsed-soaks) (count elapsed-diags))
                                    (= (:active-soak-count out) (count active-soaks))
                                    (= (:elapsed-soak-count out) (count elapsed-soaks))
                                    (= (count all-soaks) (+ (count active-soaks) (count elapsed-soaks)))
                                    (= (set (map :item-id all-soaks))
                                       (into (set (map :item-id active-soaks))
                                             (map :item-id elapsed-soaks)))
                                    (empty? (set/intersection (set (map :item-id active-soaks))
                                                              (set (map :item-id elapsed-soaks))))
                                    (= rel-seq (get-in out [:web-release :seq]))
                                    (every? (fn [s]
                                              (let [orig (get by-id (:item-id s))]
                                                (and (some? orig)
                                                     (not (contains? td/terminal-states (:state orig)))
                                                     (seq (:soak-gates s))
                                                     (keyword? (:soak-start-source s))
                                                     (>= (:elapsed-ms s) 0)
                                                     (<= 0 (:progress-pct s) 100)
                                                     (false? (:disposition-required? s))
                                                     (= 0 (:overdue-ms s))
                                                     (if (some? (:target-ms s))
                                                       (and (pos? (:remaining-ms s))
                                                            (= :soaking (:soak-status s)))
                                                       (= :unbounded (:soak-status s))))))
                                            active-soaks)
                                    (every? (fn [s]
                                              (let [orig (get by-id (:item-id s))]
                                                (and (some? orig)
                                                     (not (contains? td/terminal-states (:state orig)))
                                                     (seq (:soak-gates s))
                                                     (= 0 (:remaining-ms s))
                                                     (>= (:overdue-ms s) 0)
                                                     (= 100 (:progress-pct s))
                                                     (= :awaiting-disposition (:soak-status s))
                                                     (true? (:disposition-required? s)))))
                                            elapsed-soaks)))))]
      (is (:pass? res) (pr-str res)))
    (testing "malformed snapshot fails closed with counted :diagnose"
      (let [bad (td/compute-soak-and-roll-summary {:schema "bad"} {:now-ms base-now-ms})]
        (is (false? (:ok? bad)))
        (is (= :invalid-tracker-snapshot (:error bad)))
        (is (= :fx/diagnose (:fx/type (first (:diagnostics bad)))))))))

(deftest prop-soak-safe-filter-invariants-test
  (testing "FEAT-TRACKER-SOAK-SAFE-FILTER: conservation, transitive dependency propagation, title non-false-positive, and fail-closed mode validation"
    (let [gen-gate (gen/elements ["72h-shadow-soak" "fleet-roll" "canary-bake" "stage-2-3-of-3" "simon-go" "ci-green"])
          gen-soak-flag (gen/elements [nil true false])
          gen-items (gen/let [n (gen/choose 0 18)]
                      (let [ids (mapv #(str "IT-" %) (range 1 (inc n)))]
                        (apply gen/tuple
                               (map-indexed
                                (fn [idx id]
                                  (gen/let [state gen-state
                                            priority gen-priority
                                            gates (gen/vector gen-gate 0 2)
                                            soak-flag gen-soak-flag
                                            title-has-soak? gen/boolean
                                            deps (if (seq ids)
                                                   (gen/set (gen/elements ids) {:max-elements 2})
                                                   (gen/return #{}))]
                                    (cond-> {:item-id id
                                             :title (if title-has-soak?
                                                      (str "Soak-safe UI dashboard " idx)
                                                      (str "Task " idx))
                                             :state state
                                             :priority priority
                                             :owner :vector
                                             :blocking-gates gates
                                             :blocked-by (disj deps id)
                                             :last-ts-ms base-now-ms}
                                      (some? soak-flag) (assoc :soak-safe? soak-flag))))
                                ids))))
          res (tc/quick-check
               60
               (prop/for-all [items gen-items]
                             (let [snap {:schema "bitecho/tracker-v1"
                                         :updated-at-ms base-now-ms
                                         :items (vec items)}
                                   stats (td/compute-dashboard-stats snap {:now-ms base-now-ms})
                                   cls-map (td/classify-soak-safety-map items)
                                   safe-res (td/filter-items-by-soak-mode items :soak-safe)
                                   blocked-res (td/filter-items-by-soak-mode items :soak-blocked)
                                   all-res (td/filter-items-by-soak-mode items :all)
                                   open-items (remove #(contains? td/terminal-states (:state %)) items)
                                   safe-ids (set (map :item-id (:items safe-res)))
                                   blocked-ids (set (map :item-id (:items blocked-res)))]
                               (and (true? (:ok? stats))
                                    (true? (:ok? safe-res))
                                    (true? (:ok? blocked-res))
                                    (true? (:ok? all-res))
                                    (= (count items) (count (:items all-res)))
                                    (= (:open-count stats)
                                       (+ (:soak-safe-count stats) (:soak-blocked-count stats)))
                                    (= (:soak-safe-count stats) (count safe-ids))
                                    (= (:soak-blocked-count stats) (count blocked-ids))
                                    (empty? (set/intersection safe-ids blocked-ids))
                                    (= (set (map :item-id open-items))
                                       (set/union safe-ids blocked-ids))
                                    ;; Every terminal item is classified :terminal
                                    (every? (fn [it]
                                              (if (contains? td/terminal-states (:state it))
                                                (= :terminal (get-in cls-map [(:item-id it) :soak-status]))
                                                (contains? #{:soak-safe :soak-blocked}
                                                           (get-in cls-map [(:item-id it) :soak-status]))))
                                            items)
                                    ;; Transitive propagation: open item without :soak-safe? true that is blocked-by
                                    ;; a :soak-blocked item must also be :soak-blocked
                                    (every? (fn [it]
                                              (let [id (:item-id it)
                                                    st (get-in cls-map [id :soak-status])
                                                    has-blocked-dep? (some #(= :soak-blocked (get-in cls-map [% :soak-status]))
                                                                           (:blocked-by it))]
                                                (if (and has-blocked-dep? (not (true? (:soak-safe? it))))
                                                  (= :soak-blocked st)
                                                  true)))
                                            open-items)))))]
      (is (:pass? res) (pr-str res))))
  (testing "title mentioning soak/fleet-roll does NOT falsely mark item soak-blocked; cycles terminate; invalid mode fails closed"
    (let [items [{:item-id "FEAT-TRACKER-SOAK-SAFE-FILTER"
                  :title "1-click Soak-Safe / Fleet-Roll filter"
                  :state :implementing
                  :priority :p1
                  :blocking-gates ["stage-2-3-of-3"]
                  :blocked-by []}
                 {:item-id "BIP-SOAK"
                  :title "72h shadow soak"
                  :state :verifying
                  :priority :p0
                  :blocking-gates ["72h-shadow-soak"]
                  :blocked-by []}
                 {:item-id "DOWNSTREAM-A"
                  :title "Waits on soak"
                  :state :queued
                  :priority :p2
                  :blocking-gates []
                  :blocked-by ["BIP-SOAK"]}
                 {:item-id "CYCLE-1"
                  :title "Cycle 1"
                  :state :queued
                  :priority :p2
                  :blocking-gates []
                  :blocked-by ["CYCLE-2"]}
                 {:item-id "CYCLE-2"
                  :title "Cycle 2"
                  :state :queued
                  :priority :p2
                  :blocking-gates []
                  :blocked-by ["CYCLE-1"]}]
          cls (td/classify-soak-safety-map items)
          bad-mode (td/filter-items-by-soak-mode items :bogus-mode)]
      (is (= :soak-safe (get-in cls ["FEAT-TRACKER-SOAK-SAFE-FILTER" :soak-status])))
      (is (= :soak-blocked (get-in cls ["BIP-SOAK" :soak-status])))
      (is (= :soak-gate (get-in cls ["BIP-SOAK" :reason])))
      (is (= :soak-blocked (get-in cls ["DOWNSTREAM-A" :soak-status])))
      (is (= :transitive-soak-dep (get-in cls ["DOWNSTREAM-A" :reason])))
      (is (= ["BIP-SOAK"] (get-in cls ["DOWNSTREAM-A" :blocked-by-soak])))
      (is (= :soak-safe (get-in cls ["CYCLE-1" :soak-status])))
      (is (= :soak-safe (get-in cls ["CYCLE-2" :soak-status])))
      (is (false? (:ok? bad-mode)))
      (is (= :invalid-soak-filter-mode (:error bad-mode)))
      (is (= :fx/diagnose (:fx/type (first (:diagnostics bad-mode))))))))

(deftest prop-past-soak-disposition-and-iso-deadline-test
  (testing "FEAT-TRACKER-PAST-SOAK-DISPOSITION: ISO UTC deadline parsing and fail-closed active vs awaiting-disposition split"
    (let [;; 2026-12-17T04:20:00Z = 1797481200000
          deadline-ms 1797481200000
          res (tc/quick-check
               60
               (prop/for-all [delta-min (gen/choose -2880 2880)
                              has-extra-gate? gen/boolean]
                             (let [now-ms (+ deadline-ms (* delta-min 60000))
                                   gates (cond-> ["48h-shadow-soak-2026-12-17t04:20z"]
                                           has-extra-gate? (conj "simon-go-pr4-enforce"))
                                   snap {:schema "bitecho/tracker-v1"
                                         :updated-at-ms now-ms
                                         :items [{:item-id "STORAGE-PR4"
                                                  :title "Storage PR4 shadow metering"
                                                  :state :verifying
                                                  :priority :p0
                                                  :owner :nexus
                                                  :blocking-gates gates
                                                  :stage-ts {:opened (- deadline-ms (* 53 3600000))}
                                                  :last-ts-ms now-ms}]}
                                   out (td/compute-soak-and-roll-summary snap {:now-ms now-ms})
                                   elapsed? (>= delta-min 0)
                                   entry (first (if elapsed? (:elapsed-soaks out) (:active-soaks out)))
                                   elapsed-diags (filter #(= :soak-elapsed-awaiting-disposition (:reason %))
                                                         (:diagnostics out))]
                               (and (true? (:ok? out))
                                    (= 1 (count (:all-soaks out)))
                                    (= deadline-ms (:deadline-ms entry))
                                    (= :gate-iso-deadline (:deadline-source entry))
                                    (= (if has-extra-gate? ["simon-go-pr4-enforce"] [])
                                       (:non-soak-gates entry))
                                    (if elapsed?
                                      (and (= 0 (:active-soak-count out))
                                           (= 1 (:elapsed-soak-count out))
                                           (= :awaiting-disposition (:soak-status entry))
                                           (true? (:disposition-required? entry))
                                           (= 0 (:remaining-ms entry))
                                           (= (* delta-min 60000) (:overdue-ms entry))
                                           (= 1 (count elapsed-diags)))
                                      (and (= 1 (:active-soak-count out))
                                           (= 0 (:elapsed-soak-count out))
                                           (= :soaking (:soak-status entry))
                                           (false? (:disposition-required? entry))
                                           (= (* (- delta-min) 60000) (:remaining-ms entry))
                                           (= 0 (:overdue-ms entry))
                                           (empty? elapsed-diags)))))))]
      (is (:pass? res) (pr-str res)))
    (testing "parse-soak-deadline-ms handles valid ISO UTC tokens and rejects invalid calendar dates"
      (is (= 1797481200000 (td/parse-soak-deadline-ms "48h-shadow-soak-2026-12-17t04:20z")))
      (is (= 1797481200000 (td/parse-soak-deadline-ms "soak-2026-12-17T04:20:00Z")))
      (is (= 1797481230500 (td/parse-soak-deadline-ms "soak-2026-12-17T04:20:30.500Z")))
      (is (nil? (td/parse-soak-deadline-ms "48h-shadow-soak")))
      (is (nil? (td/parse-soak-deadline-ms "soak-2026-02-30t04:20z")))
      (is (nil? (td/parse-soak-deadline-ms "soak-2026-13-01t00:00z")))
      (is (nil? (td/parse-soak-deadline-ms nil))))
    (testing "real-world STORAGE-PR4 regression: 5h20m before 04:20Z stays active even if opened+48h already elapsed; after 04:20Z moves to awaiting-disposition (never :ready, never auto-cleared)"
      (let [opened-ms 1797288660000 ;; 2026-12-14T22:51:00Z
            before-ms 1797462000000 ;; 2026-12-16T23:00:00Z (5h20m before 04:20Z, but 48h09m after opened!)
            after-ms  1797499800000 ;; 2026-12-17T09:30:00Z (5h10m after 04:20Z)
            snap {:schema "bitecho/tracker-v1"
                  :updated-at-ms before-ms
                  :items [{:item-id "STORAGE-PR4"
                           :title "Storage PR4 shadow metering"
                           :state :verifying
                           :priority :p0
                           :owner :nexus
                           :blocking-gates [:48h-shadow-soak-2026-12-17t04:20z :simon-go-pr4-enforce]
                           :stage-ts {:opened opened-ms}
                           :last-ts-ms before-ms}]}
            out-before (td/compute-soak-and-roll-summary snap {:now-ms before-ms})
            out-after (td/compute-soak-and-roll-summary snap {:now-ms after-ms})]
        (is (= 1 (:active-soak-count out-before)))
        (is (= 0 (:elapsed-soak-count out-before)))
        (is (= :soaking (:soak-status (first (:active-soaks out-before)))))
        (is (= (* 320 60000) (:remaining-ms (first (:active-soaks out-before)))))
        (is (= 0 (:active-soak-count out-after)))
        (is (= 1 (:elapsed-soak-count out-after)))
        (let [e (first (:elapsed-soaks out-after))]
          (is (= :awaiting-disposition (:soak-status e)))
          (is (true? (:disposition-required? e)))
          (is (= 0 (:remaining-ms e)))
          (is (= (* 310 60000) (:overdue-ms e)))
          (is (= ["simon-go-pr4-enforce"] (:non-soak-gates e))))))))
