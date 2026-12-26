(ns bitecho.wave31c-browser-ingress-hardening-test
  "Wave 31C RED-first tests: browser bounded wire decode (Risk 10), zero silent drops (Risk 5a),
   inbound :v/:wire-version preservation (30C L1), and 31B pin-flag truth consumption (Risk 3)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(defn- make-bytes
  [n b]
  #?(:clj (byte-array n (byte b))
     :cljs (let [u (js/Uint8Array. n)] (.fill u b) u)))

(deftest bounded-browser-decode-preserves-v2-version-test
  (testing "30C L1: valid encoded :v 2 map decoded from raw bytes preserves :v and classifies :env2-kind :v2"
    (let [wire-bytes (fressian/encode-canonical {:v 2 :type :rpc-res :req-id "w31c-1" :ok? true})
          res (browser/decode-browser-wire-bounded wire-bytes)]
      (is (true? (:ok? res)))
      (is (= 2 (get-in res [:value :v])))
      (is (= :v2 (:env2-kind res)))
      (is (= :rpc-res (get-in res [:value :type])))))

  (testing "Already-decoded :wire-version 2 map preserves :env2-kind :v2"
    (let [res (browser/decode-browser-wire-bounded {:wire-version 2 :type :dm})]
      (is (true? (:ok? res)))
      (is (= :v2 (:env2-kind res))))))

(deftest bounded-browser-decode-rejects-hazards-with-diagnose-test
  (testing "Risk 10 + Risk 5a: oversized frame (> 256 KiB) fails closed with counted :diagnose (zero silent drops)"
    (let [oversized (make-bytes (+ 262144 64) 1)
          res (browser/decode-browser-wire-bounded oversized)]
      (is (false? (:ok? res)))
      (is (= :rejected (:env2-kind res)))
      (is (= :wire-size-exceeded (:error res)))
      (is (= :wire-bounds-exceeded (browser/env2-rejection-detail-counter (:error res))))
      (is (map? (:diagnose res)))))

  (testing "Empty wire bytes fail closed with counted :diagnose"
    (let [res (browser/decode-browser-wire-bounded (make-bytes 0 0))]
      (is (false? (:ok? res)))
      (is (= :rejected (:env2-kind res)))
      (is (= :wire-empty (:error res)))
      (is (map? (:diagnose res)))))

  (testing "Corrupted/undecodable wire bytes fail closed with counted :diagnose"
    (let [bad (make-bytes 16 (unchecked-byte 0xFF))
          res (browser/decode-browser-wire-bounded bad)]
      (is (false? (:ok? res)))
      (is (= :rejected (:env2-kind res)))
      (is (some? (:error res)))
      (is (map? (:diagnose res)))))

  (testing "Detail counter maps backref and bounds errors accurately"
    (is (= :env2-forbidden-wire-backref
           (browser/env2-rejection-detail-counter :env2-forbidden-wire-backref)))
    (is (= :wire-bounds-exceeded
           (browser/env2-rejection-detail-counter :wire-depth-exceeded)))
    (is (nil? (browser/env2-rejection-detail-counter :wire-empty)))))

(deftest browser-pin-flag-truth-contract-test
  (testing "Risk 3 / Wave 36 contract: default policy reports shadow-disabled pin status"
    (let [pol (browser/resolve-browser-env2-policy {:light-state {}})
          counters (browser/build-browser-env2-counters {})]
      (is (= "shadow-disabled" (:env2-pin-status pol)))
      (is (= "shadow-disabled" (get counters "env2_pin_status")))
      (is (false? (:envelope-v2-pin-enforce? pol)))
      (is (false? (:envelope-v2-pin-persist? pol)))))

  (testing "Wave 46: pin-enforce with emit=true enters enforcing, fails closed without emit, and pin-persist enters shadow-active"
    (let [pol-enf (browser/resolve-browser-env2-policy
                   {:config-pointer-env2-override {:envelope-v2-emit? true
                                                   :envelope-v2-pin-enforce? true}
                    :light-state {}})
          pol-enf-no-emit (browser/resolve-browser-env2-policy
                           {:config-pointer-env2-override {:envelope-v2-emit? false
                                                           :envelope-v2-pin-enforce? true}
                            :light-state {}})
          pol-per (browser/resolve-browser-env2-policy
                   {:light-state {:envelope-v2-emit? true
                                  :envelope-v2-pin-persist? true}})]
      (is (true? (:envelope-v2-pin-enforce? pol-enf)))
      (is (nil? (:policy-error pol-enf)))
      (is (= "enforcing" (:env2-pin-status pol-enf)))
      (is (false? (:envelope-v2-pin-enforce? pol-enf-no-emit)))
      (is (= :envelope-v2-pin-requires-emit (:policy-error pol-enf-no-emit)))
      (is (= "shadow-disabled" (:env2-pin-status pol-enf-no-emit)))
      (is (true? (:envelope-v2-pin-persist? pol-per)))
      (is (nil? (:policy-error pol-per)))
      (is (= "shadow-active" (:env2-pin-status pol-per))))))

#?(:clj
   (deftest browser-ingress-bounded-decode-ratchet-test
     (testing "Browser shell replaces unbounded fressian/decode-wire on WebRTC/ingress paths"
       (let [b-src (slurp "src/bitecho/shell/browser.cljc")
             m-src (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? b-src "decode-browser-wire-bounded"))
         (is (not (str/includes? b-src "(fressian/decode-wire (js/Uint8Array. raw))")))
         (is (not (str/includes? b-src "(fressian/decode-wire raw)")))
         (is (not (str/includes? b-src "(fressian/decode-wire raw-payload)")))
         (is (str/includes? m-src "browser/decode-browser-wire-bounded"))))))
