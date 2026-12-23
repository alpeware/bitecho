(ns bitecho.wave24c-browser-dedup-test
  "Wave 24C (Northstar S2/S6 payback): static ratchets verifying browser_main.cljs
   single-sources WebCrypto keystore identity restore, Web Locks tab-lock
   transitions, CLI exec/dispatch state commits, and backup HTTP Storage RPC
   promise orchestration with zero new atoms and strictly single-evaluation on-ok."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-wave24c-sanitize-contract-test
  (testing "shell/browser sanitize-state-for-persistence strips secret material while keeping metadata"
    (let [s (browser/sanitize-state-for-persistence
             {:peer-id "p24"
              :keystore-security-tier :webcrypto-non-extractable
              :keypair {:private-key "SECRET" :public-key "pk24"}
              :live-mldsa65 {:sk "SECRET"}})]
      (is (= "p24" (:peer-id s)))
      (is (= :webcrypto-non-extractable (:keystore-security-tier s)))
      (is (nil? (get-in s [:keypair :private-key])))
      (is (nil? (:live-mldsa65 s))))))

#?(:clj
   (deftest wave24c-browser-main-dedup-static-ratchet-test
     (testing "Wave 24C ratchet: atom ceilings hold and 4 duplicated blocks stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings strictly unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; 1. apply-webcrypto-restored-identity!
         (is (str/includes? bm "(defn- apply-webcrypto-restored-identity!"))
         (is (= 2 (count (re-seq #"\(apply-webcrypto-restored-identity!" bm))))
         ;; 2. transition-tab-lock!
         (is (str/includes? bm "(defn- transition-tab-lock!"))
         (is (= 4 (count (re-seq #"\(transition-tab-lock! node-atom" bm))))
         ;; 3. commit-exec-cli-state! (1 self-delegation + 2 call sites)
         (is (str/includes? bm "(defn- commit-exec-cli-state!"))
         (is (= 3 (count (re-seq #"\(commit-exec-cli-state! node-atom exec-res" bm))))
         ;; 4. run-browser-backup-storage-rpc! (evaluates on-ok strictly once via if-some)
         (is (str/includes? bm "(defn- run-browser-backup-storage-rpc!"))
         (is (str/includes? bm "(if-some [ok-val (on-ok rpc-res)]"))
         (is (= 2 (count (re-seq #"\(run-browser-backup-storage-rpc!" bm))))))))
