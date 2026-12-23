(ns bitecho.wave30c-browser-env2-wiring-test
  "Wave 30C RED-first tests: browser shell Envelope v2 outbound wiring (W1-W5, strictly default-OFF)."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(defn- make-bytes
  [n b]
  #?(:clj (byte-array n (byte b))
     :cljs (let [u (js/Uint8Array. n)] (.fill u b) u)))

(defn- bytes-len
  [bs]
  #?(:clj (alength ^bytes bs)
     :cljs (.-length bs)))

(deftest default-policy-strictly-off-test
  (testing "Default browser env2 policy enforces Stage C hold (emit=false, read=true, pin=false)"
    (let [pol (browser/resolve-browser-env2-policy {:light-state {}})]
      (is (true? (:ok? pol)))
      (is (true? (:envelope-v2-read? pol)))
      (is (false? (:envelope-v2-emit? pol)))
      (is (false? (:envelope-v2-pin-enforce? pol)))
      (is (false? (:envelope-v2-pin-persist? pol)))
      (is (nil? (:envelope-v2-unpin-epoch pol))))))

(deftest config-pointer-and-explicit-false-precedence-test
  (testing "Verified 2-of-3 config pointer toggles emit=true when no explicit override is present"
    (let [pol (browser/resolve-browser-env2-policy
               {:config-pointer-env2-override {:envelope-v2-read? true
                                               :envelope-v2-emit? true
                                               :envelope-v2-pin-enforce? false
                                               :envelope-v2-pin-persist? false}
                :light-state {}})]
      (is (true? (:ok? pol)))
      (is (true? (:envelope-v2-emit? pol)))
      (is (false? (:envelope-v2-pin-enforce? pol)))
      (is (false? (:envelope-v2-pin-persist? pol)))))

  (testing "Explicit local/CLI envelope-v2-emit?=false always wins over config pointer (instant rollback)"
    (let [pol (browser/resolve-browser-env2-policy
               {:config-pointer-env2-override {:envelope-v2-emit? true}
                :light-state {:envelope-v2-emit? false
                              :explicit-env2-keys #{:envelope-v2-emit?}}})]
      (is (true? (:ok? pol)))
      (is (false? (:envelope-v2-emit? pol)))))

  (testing "Malformed config-pointer-env2-override fails closed to emit=false"
    (let [pol (browser/resolve-browser-env2-policy
               {:config-pointer-env2-override {:envelope-v2-emit? "yes"}
                :light-state {}})]
      (is (true? (:ok? pol)))
      (is (false? (:envelope-v2-emit? pol)))
      (is (some? (:policy-error pol))))))

(deftest legacy-ed25519-only-signer-fallback-test
  (testing "Legacy Ed25519-only/passkey browser identity without :live-mldsa65 returns nil (graceful :v1 fallback)"
    (is (nil? (browser/build-browser-mldsa65-signer {:light-state {:pubkey "00"}
                                                     :keypair {:private-key (make-bytes 32 0)}}))))

  (testing "Unlocked :live-mldsa65 identity returns canonical Vector seq 1786 signer shape"
    (let [pk (make-bytes 32 1)
          sk (make-bytes 64 2)
          signer (browser/build-browser-mldsa65-signer
                  {:light-state {:pubkey "00"}
                   :live-mldsa65 {:sig-alg "mldsa65"
                                  :principal-id "ech-test-principal"
                                  :mldsa65-pubkey-bytes pk
                                  :mldsa65-privkey-bytes sk}})]
      (is (map? signer))
      (is (= :mldsa65 (:signer-alg signer)))
      (is (= "ech-test-principal" (:principal-id signer)))
      (is (= 32 (bytes-len (:signer-pk signer))))
      (is (= 64 (bytes-len (:signer-sk signer)))))))

(deftest build-browser-env2-opts-test
  (testing "When emit is OFF, build-browser-env2-opts returns {:envelope-v2-emit? false}"
    (let [opts (browser/build-browser-env2-opts {:light-state {}} {:peer-supports-v2? true})]
      (is (= {:envelope-v2-emit? false} opts))))

  (testing "When emit is ON, build-browser-env2-opts includes signer, env2-state, and peer-supports-v2?"
    (let [pk (make-bytes 32 3)
          sk (make-bytes 64 4)
          opts (browser/build-browser-env2-opts
                {:config-pointer-env2-override {:envelope-v2-emit? true}
                 :env2-state {:peer-caps {"peer-a" {:min-v 1 :max-v 2}}}
                 :light-state {:pubkey "00"}
                 :live-mldsa65 {:sig-alg "mldsa65"
                                :principal-id "ech-test-p"
                                :mldsa65-pubkey-bytes pk
                                :mldsa65-privkey-bytes sk}}
                {:peer-id "peer-a" :peer-supports-v2? true})]
      (is (true? (:envelope-v2-emit? opts)))
      (is (= :mldsa65 (get-in opts [:mldsa65-signer :signer-alg])))
      (is (= "peer-a" (:peer-id opts)))
      (is (true? (:peer-supports-v2? opts)))
      (is (= {:peer-caps {"peer-a" {:min-v 1 :max-v 2}}} (:env2-state opts))))))

(deftest browser-env2-counters-and-inbound-classification-test
  (testing "W5 unified wire JSON counter keys default to 0 and reflect increments"
    (let [n0 {:light-state {}}
          n1 (-> n0
                 (browser/bump-browser-env2-counter :env2-tx-count)
                 (browser/bump-browser-env2-counter :env2-tx-count)
                 (browser/bump-browser-env2-counter :env2-rx-count)
                 (browser/bump-browser-env2-counter :env2-fallback-v1-count)
                 (browser/bump-browser-env2-counter :env2-rejected-count))
          c0 (browser/build-browser-env2-counters (:light-state n0))
          c1 (browser/build-browser-env2-counters (:light-state n1))]
      (is (= 0 (get c0 "env2_tx_count")))
      (is (= 0 (get c0 "env2_rx_count")))
      (is (= 0 (get c0 "env2_fallback_v1_count")))
      (is (= 0 (get c0 "env2_rejected_count")))
      (is (= 0 (get c0 "env2_forbidden_wire_backref")))
      (is (= 0 (get c0 "env2_sign_failed")))
      (is (= 0 (get c0 "wire_bounds_exceeded")))
      (is (= 2 (get c1 "env2_tx_count")))
      (is (= 1 (get c1 "env2_rx_count")))
      (is (= 1 (get c1 "env2_fallback_v1_count")))
      (is (= 1 (get c1 "env2_rejected_count")))))

  (testing "Inbound envelope classification distinguishes :v2, :rejected, and :v1/other"
    (is (= :v2 (browser/classify-inbound-env2-event {:v 2})))
    (is (= :v2 (browser/classify-inbound-env2-event {:wire-version 2})))
    (is (= :rejected (browser/classify-inbound-env2-event {:env2-rejected? true})))
    (is (= :rejected (browser/classify-inbound-env2-event {:error :env2-invalid-signed-envelope})))
    (is (nil? (browser/classify-inbound-env2-event {:v 1})))))

#?(:clj
   (deftest browser-main-all-send-sites-routed-ratchet-test
     (testing "All browser_main.cljs outbound wire encodes go through encode-browser-wire-envelope!"
       (let [src (slurp "src/bitecho/browser_main.cljs")
             raw-calls (count (re-seq #"core-mesh/encode-agent-envelope-wire" src))
             helper-calls (count (re-seq #"encode-browser-wire-envelope!" src))]
         (is (= 1 raw-calls) "Only encode-browser-wire-envelope! should call core-mesh/encode-agent-envelope-wire")
         (is (>= helper-calls 8) "1 defn + 7 send sites must route through encode-browser-wire-envelope!")
         (is (str/includes? src "browser/build-browser-env2-counters"))
         (is (str/includes? src "\"envelope_v2\""))))))

(deftest upgrade-browser-outbound-envelope-agent-pubkey-regression-test
  (testing "M1 regression: standard v1 envelope carrying :agent-pubkey (no :pubkey) upgrades to :v2 and bumps :env2-tx-count"
    (let [pk (make-bytes 32 5)
          sk (make-bytes 64 6)
          ed-priv (make-bytes 32 7)
          v1-env {:protocol-version 1
                  :wire-format "fressian-v1"
                  :agent-pubkey "deadbeef"
                  :event {:type :rpc-req :req-id "m1-1" :op :pointer-get}}
          node-on {:config-pointer-env2-override {:envelope-v2-emit? true}
                   :env2-state {:peer-caps {"peer-a" {:min-v 1 :max-v 2}}}
                   :keypair {:private-key ed-priv}
                   :light-state {:pubkey "00"}
                   :live-mldsa65 {:sig-alg "mldsa65"
                                  :principal-id "ech-m1"
                                  :mldsa65-pubkey-bytes pk
                                  :mldsa65-privkey-bytes sk}}
          seen-pk (atom nil)
          fake-wrap (fn [ev env-pk _priv _dac _opts]
                      (reset! seen-pk env-pk)
                      {:wire-version :v2
                       :envelope {:v 2 :event ev :agent-pubkey env-pk}})
          res-on (browser/upgrade-browser-outbound-envelope node-on v1-env {:peer-id "peer-a"} fake-wrap)
          res-off (browser/upgrade-browser-outbound-envelope (dissoc node-on :config-pointer-env2-override) v1-env {:peer-id "peer-a"} fake-wrap)
          fallback-wrap (fn [_ev _pk _priv _dac _opts] {:wire-version :v1 :envelope v1-env})
          res-fb (browser/upgrade-browser-outbound-envelope node-on v1-env {:peer-id "old-peer"} fallback-wrap)]
      (is (= "deadbeef" @seen-pk))
      (is (= 2 (get-in res-on [:envelope :v])))
      (is (= :env2-tx-count (:counter-k res-on)))
      (is (nil? (:counter-k res-off)))
      (is (= v1-env (:envelope res-off)))
      (is (= :env2-fallback-v1-count (:counter-k res-fb))))))
