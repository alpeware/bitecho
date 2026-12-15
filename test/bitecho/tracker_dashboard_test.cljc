(ns bitecho.tracker-dashboard-test
  (:require [bitecho.index.tracker-dashboard :as td]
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
        (is (= :diagnose (:effect (first (:diagnostics res)))))))))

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
      (is (every? #(= :diagnose (:effect %)) (:diagnostics res))))))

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
