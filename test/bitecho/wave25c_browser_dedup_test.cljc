(ns bitecho.wave25c-browser-dedup-test
  "Wave 25C (Northstar S2/S6 payback): static ratchets verifying browser_main.cljs
   single-sources direct node-atom resolution, send/broadcast error promise payloads,
   chunk-fetch transition/HTTP-error dispatch, and MCP app-bridge option/iframe
   helpers with zero new atoms and unchanged shell/browser.cljc."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-wave25c-sanitize-contract-test
  (testing "shell/browser sanitize-state-for-persistence remains intact with Wave 25C"
    (let [s (browser/sanitize-state-for-persistence
             {:peer-id "p25"
              :keystore-security-tier :webcrypto-non-extractable
              :keypair {:private-key "SECRET" :public-key "pk25"}
              :live-mldsa65 {:sk "SECRET"}})]
      (is (= "p25" (:peer-id s)))
      (is (= :webcrypto-non-extractable (:keystore-security-tier s)))
      (is (nil? (get-in s [:keypair :private-key])))
      (is (nil? (:live-mldsa65 s))))))

#?(:clj
   (deftest wave25c-browser-main-dedup-static-ratchet-test
     (testing "Wave 25C ratchet: atom ceilings hold and 4 duplicated blocks stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings strictly unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; 1. resolve-direct-node-atom replaces all 4 inline deref-check lookups (via single-sourced deref-ref?)
         (is (str/includes? bm "(defn- resolve-direct-node-atom"))
         (is (= 1 (count (re-seq #"\(satisfies\? IAtom " bm))))
         (is (= 4 (count (re-seq #"\(resolve-direct-node-atom node-atom\)" bm))))
         ;; 2. send-error-promise replaces all 9 failed send/broadcast Promise literals
         (is (str/includes? bm "(defn- send-error-promise"))
         (is (= 4 (count (re-seq #"\(send-error-promise \"sessionId\" " bm))))
         (is (= 5 (count (re-seq #"\(send-error-promise \"subnetId\" " bm))))
         (is (= 9 (count (re-seq #"\(send-error-promise \"(?:sessionId|subnetId)\"" bm))))
         ;; 3. chunk-fetch dispatch-ev! and record-http-error! collapse 6 repeated transition blocks
         (is (str/includes? bm "(dispatch-ev! [ev]"))
         (is (str/includes? bm "(record-http-error! [mirror pool-gen gen idx status reason]"))
         (is (= 1 (count (re-seq #"\(chunk-fetch/transition \(:st @fetch-atom\) ev\)" bm))))
         (is (<= (count (re-seq #"\(chunk-fetch/transition " bm)) 2))
         ;; 4. build-browser-mcp-app-bridge hoists opts->clj and resolve-or-create-iframe!
         (is (str/includes? bm "resolve-or-create-iframe!"))
         (is (= 2 (count (re-seq #"\(resolve-or-create-iframe! container-or-iframe\)" bm))))
         (is (>= (count (re-seq #"\(opts->clj opts\)" bm)) 2))))))
