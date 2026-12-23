(ns bitecho.wave21c-browser-dedup-test
  "Wave 21C (Northstar S2/S6 payback): verifies single-count :ignored-stale handling on
   post-dissoc P2P dial events (20C r2 L1), canonical browser/prune-ghost-sessions, and
   static ratchets confirming browser_main.cljs delegates p2p-link-bind, atom cursors,
   and prune-ghost-sessions with zero duplicate copies and <= 2 atoms."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest post-dissoc-ignored-stale-counted-exactly-once-test
  (testing "dispatch-p2p-dial-conn-event! nil-entry branch emits :counted? true and increments :ignored-stale exactly once"
    (let [node-atom (atom {:subnet-id "global"
                           :p2p-dial-conns {}
                           :p2p-dial-gen-seq 2
                           :light-state {:diagnostics {}}})
          closed (atom [])
          exec-eff! (fn [eff]
                      (case (:type eff)
                        :close-transport (swap! closed conj [(:transport eff) (:channel eff)])
                        :diagnose (when (and (= :ignored-stale (:kind eff))
                                             (not (:counted? eff)))
                                    (swap! node-atom update-in [:light-state :diagnostics :ignored-stale] (fnil inc 0)))
                        nil))
          effs (browser/dispatch-p2p-dial-conn-event!
                node-atom
                "peer-dead"
                {:type :attach-transport :generation 1 :transport :tp-x :channel :dc-x}
                exec-eff!)]
      (is (some #(and (= :ignored-stale (:kind %)) (true? (:counted? %))) effs))
      (is (= 1 (get-in @node-atom [:light-state :diagnostics :ignored-stale])))
      (is (= [[:tp-x :dc-x]] @closed))
      (is (nil? (get-in @node-atom [:p2p-dial-conns "peer-dead"]))))))

(deftest canonical-prune-ghost-sessions-test
  (testing "browser/prune-ghost-sessions preserves keyed open/offered sessions, drops ghosts, and strips :p2p"
    (let [sessions {"open-ok" {:state "open" :tx-key "k" :p2p {:live true}}
                    "open-ghost" {:state "open"}
                    "offered-ok" {:status :offered :ephemeral-priv "e" :p2p {:live true}}
                    "offered-ghost" {:status :offered}
                    "other" {:state "closed"}}
          pruned (browser/prune-ghost-sessions sessions)]
      (is (= #{"open-ok" "offered-ok"} (set (keys pruned))))
      (is (nil? (:p2p (get pruned "open-ok"))))
      (is (nil? (:p2p (get pruned "offered-ok"))))
      (is (= {} (browser/prune-ghost-sessions nil))))))

#?(:clj
   (deftest wave21c-browser-main-dedup-static-ratchet-test
     (testing "Wave 21C ratchet: browser_main.cljs removes p2p-link-bind, path-cursor, and prune-ghost-sessions duplicates"
       (let [src (slurp (io/file "src/bitecho/browser_main.cljs"))]
         (is (<= (count (re-seq #"\(atom\b" src)) 2))
         (is (not (str/includes? src "bitecho-p2p-link-bind-v1|")))
         (is (str/includes? src "hub-msg/build-p2p-link-bind-envelope"))
         (is (str/includes? src "hub-msg/verify-p2p-link-bind"))
         (is (not (str/includes? src "(defn- path-cursor")))
         (is (str/includes? src "server-shared/make-atom-cursor"))
         (is (str/includes? src "server-shared/init-atom-cursor!"))
         (is (not (str/includes? src "(defn- prune-ghost-sessions")))
         (is (str/includes? src "browser/prune-ghost-sessions"))
         (is (str/includes? src "(not (:counted? eff))"))))))
