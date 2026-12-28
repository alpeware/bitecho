(ns bitecho.wave32c-browser-compat-and-auth-test
  (:require [bitecho.fressian :as fressian]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest wave32c-v1-compat-large-collection-and-symbol-test
  (testing "BIP-060 Wave 3A: strict v2 decode-browser-wire-bounded rejects >1024 collection entries and symbols fail-closed"
    (let [large-vec (vec (range 1200))
          wire-large (fressian/encode-wire {:type :query-chain-state-res
                                            :entries large-vec})
          res-large (browser/decode-browser-wire-bounded wire-large)]
      (is (false? (:ok? res-large)))
      (is (= :rejected (:env2-kind res-large)))
      (is (some? (:diagnose res-large))))
    (let [wire-sym (fressian/encode-wire {:type :test-sym :sym 'bitecho/alpha})
          res-sym (browser/decode-browser-wire-bounded wire-sym)]
      (is (false? (:ok? res-sym)))
      (is (= :rejected (:env2-kind res-sym)))
      (is (some? (:diagnose res-sym))))))

(deftest wave32c-one-arity-v2-enforces-strict-bounds-test
  (testing "1-arity production path enforces strict v2 bounds automatically on :v 2 frames"
    (let [wire-v2-large (fressian/encode-wire {:v 2 :type :env2-frame :entries (vec (range 1200))})
          res-v2-large (browser/decode-browser-wire-bounded wire-v2-large)]
      (is (false? (:ok? res-v2-large)))
      (is (= :rejected (:env2-kind res-v2-large)))
      (is (some? (:diagnose res-v2-large))))
    (let [wire-v2-sym (fressian/encode-wire {:v 2 :type :env2-frame :sym 'bitecho/alpha})
          res-v2-sym (browser/decode-browser-wire-bounded wire-v2-sym)]
      (is (false? (:ok? res-v2-sym)))
      (is (= :rejected (:env2-kind res-v2-sym)))
      (is (some? (:diagnose res-v2-sym))))
    (let [wire-v2-small (fressian/encode-canonical {:v 2 :t :ping :id "small-1"})
          res-v2-small (browser/decode-browser-wire-bounded wire-v2-small)]
      (is (true? (:ok? res-v2-small)))
      (is (= :v2 (:env2-kind res-v2-small)))
      (is (= 2 (get-in res-v2-small [:value :v]))))
    (let [wire-v2-backref (fressian/encode-wire {:v 2 :t :ping :id "backref-1"})
          res-v2-backref (browser/decode-browser-wire-bounded wire-v2-backref)]
      (is (false? (:ok? res-v2-backref)))
      (is (= :rejected (:env2-kind res-v2-backref)))
      (is (some? (:diagnose res-v2-backref))))))

(deftest wave32c-strict-v2-bounds-always-win-test
  (testing ":strict-v2? true rejects permissive caller overrides (Axiom 3090 L1)"
    (let [wire-large (fressian/encode-wire {:type :env2-frame :entries (vec (range 1200))})
          res-override (browser/decode-browser-wire-bounded
                        wire-large
                        {:strict-v2? true
                         :allow-backrefs? true
                         :max-collection-len 65536
                         :max-nodes 131072})]
      (is (false? (:ok? res-override)))
      (is (= :rejected (:env2-kind res-override)))
      (is (some? (:diagnose res-override))))
    (let [wire-sym (fressian/encode-wire {:type :env2-frame :sym 'bitecho/alpha})
          res-sym (browser/decode-browser-wire-bounded
                   wire-sym
                   {:strict-v2? true
                    :forbidden-tags #{}})]
      (is (false? (:ok? res-sym)))
      (is (= :rejected (:env2-kind res-sym)))
      (is (some? (:diagnose res-sym))))))

#?(:clj
   (deftest wave32c-onmessage-and-register-home-set-guards-test
     (testing "onmessage guards :message dispatch on (:ok? dec-res) so decode failures are not masked as unsupported-wire-format"
       (let [src (slurp "src/bitecho/shell/browser.cljc")]
         (is (str/includes? src "(when (true? (:ok? dec-res))"))
         (is (str/includes? src "unsupported-raw-payload-type"))
         (is (not (str/includes? src "fressian/default-v1-compat-decode-opts")))
         (is (str/includes? src "fressian/default-bounded-decode-opts"))))
     (testing "on-validator-channel-open! emits diagnose events instead of silently swallowing register-home-set failures"
       (let [src (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? src ":register-home-set-send-failed"))
         (is (str/includes? src ":register-home-set-empty"))
         (is (str/includes? src ":register-home-set-skipped"))))))
