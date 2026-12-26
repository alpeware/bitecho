(ns bitecho.wave26c-browser-dedup-test
  "Wave 26C (Northstar S2/S6 payback): static ratchets verifying browser_main.cljs
   single-sources chain-state wire fallback, statusz node entry formatting,
   canonical backup node-not-initialized promises, WebCrypto subtle lookup,
   query opts coercion, BroadcastChannel reply framing, and MCP bridge
   deny/error/result reply helpers with zero new atoms."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-wave26c-sanitize-contract-test
  (testing "shell/browser sanitize-state-for-persistence remains intact with Wave 26C"
    (let [s (browser/sanitize-state-for-persistence
             {:peer-id "p26"
              :keystore-security-tier :webcrypto-non-extractable
              :keypair {:private-key "SECRET" :public-key "pk26"}
              :live-mldsa65 {:sk "SECRET"}})]
      (is (= "p26" (:peer-id s)))
      (is (= :webcrypto-non-extractable (:keystore-security-tier s)))
      (is (nil? (get-in s [:keypair :private-key])))
      (is (nil? (:live-mldsa65 s))))))

#?(:clj
   (deftest wave26c-browser-main-dedup-static-ratchet-test
     (testing "Wave 26C ratchet: atom ceilings hold and consolidated helpers stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings strictly unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; 1. format-statusz-node-entry & canonical-node-not-initialized-promise
         (is (str/includes? bm "(defn- format-statusz-node-entry"))
         (is (= 2 (count (re-seq #"\(format-statusz-node-entry " bm))))
         (is (str/includes? bm "(defn- canonical-node-not-initialized-promise"))
         (is (= 2 (count (re-seq #"\(canonical-node-not-initialized-promise\)" bm))))
         ;; 2. global-crypto-subtle & opts-obj->clj
         (is (str/includes? bm "(defn- global-crypto-subtle"))
         (is (= 2 (count (re-seq #"\(global-crypto-subtle\)" bm))))
         (is (str/includes? bm "(defn- opts-obj->clj"))
         (is (= 2 (count (re-seq #"\(opts-obj->clj opts\)" bm))))
         ;; 3. chain-state / statusz unified via run-wire-first-or-http! (or legacy http-fallback!)
         (is (or (= 2 (count (re-seq #"\(http-fallback! " bm)))
                 (= 2 (count (re-seq #"\(run-wire-first-or-http!\s" bm)))))
         ;; 4. MCP bridge reply-rpc-error!, deny-rpc!, reply-rpc-result!, make-bc-reply!
         (is (<= 5 (count (re-seq #"\(deny-rpc! stats-atom reply! " bm)) 9))
         (is (= 3 (count (re-seq #"\(reply-rpc-error! reply! " bm))))
         (is (<= 1 (count (re-seq #"\(reply-rpc-result! reply! resp-js\)" bm)) 3))
         (is (= 2 (count (re-seq #"\(make-bc-reply! " bm))))))))
