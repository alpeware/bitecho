(ns bitecho.wave27c-browser-dedup-test
  "Wave 27C (Northstar S2/S6 payback): static ratchets verifying browser_main.cljs
   single-sources safe localStorage get/set wrappers, default dev subnet coercion,
   timestamped diagnose event emission, auto-sync step/commit/effect dispatch, and
   broader opts-obj->clj reuse with zero new atoms and unchanged shell/browser.cljc."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-wave27c-sanitize-contract-test
  (testing "shell/browser sanitize-state-for-persistence remains intact with Wave 27C"
    (let [s (browser/sanitize-state-for-persistence
             {:peer-id "p27"
              :keystore-security-tier :webcrypto-non-extractable
              :keypair {:private-key "SECRET" :public-key "pk27"}
              :live-mldsa65 {:sk "SECRET"}})]
      (is (= "p27" (:peer-id s)))
      (is (= :webcrypto-non-extractable (:keystore-security-tier s)))
      (is (nil? (get-in s [:keypair :private-key])))
      (is (nil? (:live-mldsa65 s))))))

#?(:clj
   (deftest wave27c-browser-main-dedup-static-ratchet-test
     (testing "Wave 27C ratchet: atom ceilings hold and consolidated helpers stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings strictly unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; 1. Safe localStorage wrappers
         (is (str/includes? bm "(defn- safe-local-storage-get"))
         (is (= 3 (count (re-seq #"\(safe-local-storage-get " bm))))
         (is (str/includes? bm "(defn- safe-local-storage-set!"))
         (is (= 3 (count (re-seq #"\(safe-local-storage-set! " bm))))
         ;; 2. Default dev subnet coercion (delegated to portable shell/browser.cljc)
         (is (or (str/includes? bm "(defn- effective-dev-subnet")
                 (and (str/includes? bm "(def ^:private effective-dev-subnet browser/effective-dev-subnet)")
                      (str/includes? sb "(defn effective-dev-subnet"))))
         (is (= 4 (count (re-seq #"\(effective-dev-subnet " bm))))
         ;; 3. Timestamped diagnose event emission (1 self-delegation + 11 call sites)
         (is (str/includes? bm "(defn- emit-diagnose-event!"))
         (is (= 12 (count (re-seq #"\(emit-diagnose-event! " bm))))
         ;; 4. Auto-sync step/commit/effect dispatch (1 self-delegation + 7 call sites)
         (is (str/includes? bm "(defn- step-browser-auto-sync!"))
         (is (= 8 (count (re-seq #"\(step-browser-auto-sync!" bm))))
         ;; 5. Broader opts-obj->clj reuse (preserving Wave 26C (= 2 (opts-obj->clj opts)))
         (is (= 8 (count (re-seq #"\(opts-obj->clj " bm))))
         (is (= 2 (count (re-seq #"\(opts-obj->clj opts\)" bm))))))))
