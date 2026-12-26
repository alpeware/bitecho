(ns bitecho.wave29c-browser-dedup-test
  "Wave 29C (Northstar S2/S6 payback): static ratchets verifying browser_main.cljs
   single-sources derefable argument guards, current hostname lookup, JS opts map
   coercion, random 32-byte domain secrets, pending-offer entry shaping, tab-lock
   release promises, active privkey lookup, PQC broadcast guards, light-state
   commit/persist/notify, signed read-auth header attachment, and 1-line
   accept-offer/send-sealed-message arity delegation with zero new atoms and
   unchanged shell/browser.cljc."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-wave29c-sanitize-contract-test
  (testing "shell/browser sanitize-state-for-persistence remains intact with Wave 29C"
    (let [s (browser/sanitize-state-for-persistence
             {:peer-id "p29"
              :keystore-security-tier :webcrypto-non-extractable
              :keypair {:private-key "SECRET" :public-key "pk29"}
              :live-mldsa65 {:sk "SECRET"}})]
      (is (= "p29" (:peer-id s)))
      (is (= :webcrypto-non-extractable (:keystore-security-tier s)))
      (is (nil? (get-in s [:keypair :private-key])))
      (is (nil? (:live-mldsa65 s))))))

#?(:clj
   (deftest wave29c-browser-main-dedup-static-ratchet-test
     (testing "Wave 29C ratchet: atom ceilings hold and consolidated helpers stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings strictly unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; Consolidated Wave 29C helpers (derefable-arg? single-sourced via deref-ref?)
         (is (str/includes? bm "(defn- derefable-arg?"))
         (is (= 12 (count (re-seq #"\(deref-ref\? " bm))))
         (is (str/includes? bm "(defn- current-hostname"))
         (is (= 5 (count (re-seq #"\(current-hostname\)" bm))))
         (is (str/includes? bm "(defn- js-opts->map"))
         (is (>= (count (re-seq #"\(js-opts->map " bm)) 6))
         (is (str/includes? bm "(defn- random-domain-secret"))
         (is (= 2 (count (re-seq #"\(random-domain-secret " bm))))
         (is (str/includes? bm "(defn- pending-offer-entry"))
         (is (= 2 (count (re-seq #"\(pending-offer-entry " bm))))
         (is (str/includes? bm "(defn- active-privkey"))
         (is (= 3 (count (re-seq #"\(active-privkey " bm))))
         (is (str/includes? bm "(defn- attach-read-auth-headers!"))
         (is (= 2 (count (re-seq #"\(attach-read-auth-headers! " bm))))
         (is (str/includes? bm "(defn- pqc-broadcast-ctx"))
         (is (= 2 (count (re-seq #"\(pqc-broadcast-ctx " bm))))
         ;; 1-line arity delegations
         (is (= 1 (count (re-seq #":error \"invalid-offer\"" bm))))
         (is (= 1 (count (re-seq #":error \"invalid-peer\"" bm))))
         (is (= 1 (count (re-seq #":error \"invalid-message\"" bm))))
         ;; Preserve Wave 26C/27C/28C exact ratchets
         (is (= 8 (count (re-seq #"\(opts-obj->clj " bm))))
         (is (= 2 (count (re-seq #"\(opts-obj->clj opts\)" bm))))
         (is (= 12 (count (re-seq #"\(emit-diagnose-event! " bm))))
         (is (= 10 (count (re-seq #"\(simple-js-error " bm))))
         (is (<= 2 (count (re-seq #"\(prf-error-js " bm)) 4))))))
