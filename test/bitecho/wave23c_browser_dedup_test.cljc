(ns bitecho.wave23c-browser-dedup-test
  "Wave 23C (Northstar S2/S6 payback): static ratchets verifying browser_main.cljs
   single-sources boot trusted-root verification, P2P recent-event formatting,
   HTTP relay poll/ack v2-with-v1-fallback runner, DM/broadcast delivery routing
   and commit flow, and provider sign-async JS formatting with zero new atoms."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-recent-state-contract-test
  (testing "shell/browser sanitize-state-for-persistence preserves safe telemetry fields"
    (let [s (browser/sanitize-state-for-persistence
             {:peer-id "p23"
              :subnet-id "devnet.bitecho.org"
              :keypair {:private-key "SECRET" :public-key "pk23"}})]
      (is (= "p23" (:peer-id s)))
      (is (= "devnet.bitecho.org" (:subnet-id s)))
      (is (nil? (get-in s [:keypair :private-key]))))))

#?(:clj
   (deftest wave23c-browser-main-dedup-static-ratchet-test
     (testing "Wave 23C ratchet: atom ceilings hold and 5 duplicated blocks stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings strictly unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; 1. Boot trusted-root verification single-sourced
         (is (str/includes? bm "(defn- verify-browser-boot-trusted-root"))
         (is (= 2 (count (re-seq #"\(verify-browser-boot-trusted-root opts-map\)" bm))))
         ;; 2. P2P recent-event formatting single-sourced
         (is (str/includes? bm "(defn- format-recent-events-js"))
         (is (str/includes? bm "(format-recent-events-js (:recent-events p))"))
         (is (= 1 (count (re-seq #":iceState \(:ice-state e\)" bm))))
         ;; 3. HTTP relay poll/ack v2-with-v1-fallback runner single-sourced
         (is (str/includes? bm "(defn- run-relay-poll-v2-with-v1-fallback!"))
         (is (= 2 (count (re-seq #"\(run-relay-poll-v2-with-v1-fallback!" bm))))
         ;; 4. DM & broadcast delivery route/commit single-sourced (1 code call + 1 docstring mention)
         (is (str/includes? bm "(defn- route-and-commit-delivery!"))
         (is (= 2 (count (re-seq #"\(route-and-commit-delivery!" bm))))
         (is (= 1 (count (re-seq #"\(hub-dispatch/commit-delivery-outcome\b" bm))))
         ;; 5. Provider sign-async JS formatting single-sourced (1 self-delegation + 2 call sites)
         (is (str/includes? bm "(defn- format-sign-async-result-js"))
         (is (= 3 (count (re-seq #"\(format-sign-async-result-js" bm))))))))
