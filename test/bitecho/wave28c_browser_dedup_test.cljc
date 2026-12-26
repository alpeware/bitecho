(ns bitecho.wave28c-browser-dedup-test
  "Wave 28C (Northstar S2/S6 payback): static ratchets verifying browser_main.cljs
   single-sources simple JS error payloads, P2P send failure/mesh-fallback routing,
   monotonic wire-RPC ID allocation, disconnect state reset, CLI HTTP effect dispatch,
   peer-RPC command map shaping, JS arg1 normalization, backup endpoint/fetch-unavailable
   handling, PRF error payloads, and rotate-principal! bundle/async-fail helpers with
   zero new atoms and unchanged shell/browser.cljc."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-wave28c-sanitize-contract-test
  (testing "shell/browser sanitize-state-for-persistence remains intact with Wave 28C"
    (let [s (browser/sanitize-state-for-persistence
             {:peer-id "p28"
              :keystore-security-tier :webcrypto-non-extractable
              :keypair {:private-key "SECRET" :public-key "pk28"}
              :live-mldsa65 {:sk "SECRET"}})]
      (is (= "p28" (:peer-id s)))
      (is (= :webcrypto-non-extractable (:keystore-security-tier s)))
      (is (nil? (get-in s [:keypair :private-key])))
      (is (nil? (:live-mldsa65 s))))))

#?(:clj
   (deftest wave28c-browser-main-dedup-static-ratchet-test
     (testing "Wave 28C ratchet: atom ceilings hold and consolidated helpers stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings strictly unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; Consolidated Wave 28C helpers
         (is (str/includes? bm "(defn- simple-js-error"))
         (is (= 10 (count (re-seq #"\(simple-js-error " bm))))
         (is (= 2 (count (re-seq #"\(record-p2p-send-failed! " bm))))
         (is (= 3 (count (re-seq #"\(mesh-fallback!\)" bm))))
         (is (= 2 (count (re-seq #"\(next-wire-rpc-id! " bm))))
         (is (= 2 (count (re-seq #"\(mark-disconnected! " bm))))
         (is (= 2 (count (re-seq #"\(dispatch-cli-http-effects!" bm))))
         (is (= 2 (count (re-seq #"\(build-peer-rpc-cmd-map " bm))))
         (is (= 2 (count (re-seq #"\(normalize-js-arg1 " bm))))
         (is (<= 2 (count (re-seq #"\(prf-error-js " bm)) 4))
         (is (= 2 (count (re-seq #"\(fail-fetch-unavail!\)" bm))))
         (is (>= (+ (count (re-seq #"\((?:browser/)?resolve-backup-endpoint " bm))
                    (count (re-seq #"\(resolve-backup-endpoint " sb)))
                 2))
         (is (= 2 (count (re-seq #"\(make-bundle " bm))))
         (is (<= 1 (count (re-seq #"\(async-fail! " bm)) 2))
         (is (or (= 2 (count (re-seq #"\(bad-sig\? " bm)))
                 (str/includes? bm "browser/validate-backup-blob-sig")))
         ;; Preserve Wave 26C/27C exact opts-obj->clj and emit-diagnose-event! counts
         (is (= 8 (count (re-seq #"\(opts-obj->clj " bm))))
         (is (= 2 (count (re-seq #"\(opts-obj->clj opts\)" bm))))
         (is (= 12 (count (re-seq #"\(emit-diagnose-event! " bm))))))))
