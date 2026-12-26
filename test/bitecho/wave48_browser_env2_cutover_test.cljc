(ns bitecho.wave48-browser-env2-cutover-test
  "Gate G-A (Wave 49b) updated suite (formerly Wave 48 Browser Env2 Cutover):
   - `browser/apply-browser-env2-opts` handles kebab-case and camelCase JS boot/reconnect options,
     defaults unconditionally to `:v 2` enforcing when omitted, and ignores deprecated `pin-persist`.
   - `browser/preserve-restored-env2-light-state` preserves active boot/explicit Env2 flags
     across IndexedDB/backup restores (`Vector 1990 M1`), and `build-browser-env2-opts` resolves
     `[:light-state :env2-state]` (`Vector 1990 M2`).
   - `browser/record-browser-inbound-env2-event` unconditionally rejects authenticated `:v 1`
     frames with `:env2-v1-wire-retired` while admitting authenticated `:v 2` frames cleanly."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest browser-env2-boot-opts-generative-test
  (testing "apply-browser-env2-opts handles camelCase/kebab-case and defaults unconditionally to enforcing at t=0"
    (let [res (tc/quick-check
               50
               (prop/for-all [emit? gen/boolean
                              enforce? gen/boolean
                              use-camel? gen/boolean]
                             (let [eff-enforce? (and emit? enforce?)
                                   opts (if use-camel?
                                          {:envelopeV2Emit emit?
                                           :envelopeV2PinEnforce eff-enforce?}
                                          {:envelope-v2-emit? emit?
                                           :envelope-v2-pin-enforce? eff-enforce?})
                                   base-node {:light-state {}
                                              :config-pointer-env2-override {:envelope-v2-emit? true
                                                                             :envelope-v2-pin-persist? true
                                                                             :envelope-v2-pin-enforce? true}}
                                   n-applied (browser/apply-browser-env2-opts base-node opts)
                                   pol (browser/resolve-browser-env2-policy n-applied)
                                   n-unchanged (browser/apply-browser-env2-opts n-applied {})
                                   pol-unchanged (browser/resolve-browser-env2-policy n-unchanged)
                                   pol-default (browser/resolve-browser-env2-policy {:light-state {}})]
                               (and (= emit? (boolean (:envelope-v2-emit? pol)))
                                    (= eff-enforce? (boolean (:envelope-v2-pin-enforce? pol)))
                                    (= pol pol-unchanged)
                                    (true? (:envelope-v2-emit? pol-default))
                                    (true? (:envelope-v2-pin-enforce? pol-default))
                                    (= "enforcing" (:env2-pin-status pol-default))))))]
      (is (:pass? res) (pr-str res)))))

(deftest vector-1972-l2-browser-inbound-v1-retired-test
  (testing "Gate G-A: authenticated :v 1 frames (unicast or broadcast) unconditionally reject with :env2-v1-wire-retired; :v 2 passes cleanly"
    (let [pinned-pk (str "302a300506032b6570032100" (apply str (repeat 64 "a")))
          unpinned-pk (str "302a300506032b6570032100" (apply str (repeat 64 "b")))
          base-node {:light-state {:finalized-epoch 365500}}
          n1 (browser/record-browser-inbound-env2-event
              base-node {:from pinned-pk :type :sealed-message} :v2 nil {:authenticated? true})
          n2 (browser/record-browser-inbound-env2-event
              n1 {:sender pinned-pk :type :p2p-link-bind} :v1 nil {:authenticated? true})
          n3 (browser/record-browser-inbound-env2-event
              n2 {:sender unpinned-pk :type :p2p-link-bind} :v1 nil {:authenticated? true})
          n4 (browser/record-browser-inbound-env2-event
              n3 {:sender pinned-pk :type :broadcast :subnet-id "chat/mixed"} :v1 nil {:authenticated? true})]
      (is (false? (:last-env2-downgrade-rejected? n1)))
      (is (= 1 (get-in n1 [:light-state :diagnostics :env2-rx-count])))
      (is (true? (:last-env2-downgrade-rejected? n2)))
      (is (= :env2-v1-wire-retired (:last-env2-downgrade-reason n2)))
      (is (= 1 (get-in n2 [:light-state :diagnostics :env2-rejected-count])))
      (is (= 1 (get-in n2 [:light-state :diagnostics :env2-v1-wire-retired])))
      (is (true? (:last-env2-downgrade-rejected? n3)))
      (is (= 2 (get-in n3 [:light-state :diagnostics :env2-v1-wire-retired])))
      (is (true? (:last-env2-downgrade-rejected? n4)))
      (is (= 3 (get-in n4 [:light-state :diagnostics :env2-v1-wire-retired]))))))

(deftest wave48-m1-m2-restore-and-counter-parity-test
  (testing "M1: preserve-restored-env2-light-state preserves explicit boot flags across IndexedDB restores"
    (let [boot-on (browser/apply-browser-env2-opts
                   {:light-state {:pubkey "old"}}
                   {:envelopeV2Emit true :envelopeV2PinEnforce true})
          restored-on (browser/preserve-restored-env2-light-state boot-on {:pubkey "saved" :finalized-epoch 365500})
          boot-off (browser/apply-browser-env2-opts
                    {:light-state {:config-pointer-env2-override {:envelope-v2-emit? true
                                                                  :envelope-v2-pin-enforce? true}}}
                    {:envelopeV2Emit false :envelopeV2PinEnforce false})
          restored-off (browser/preserve-restored-env2-light-state
                        boot-off
                        {:pubkey "saved"
                         :config-pointer-env2-override {:envelope-v2-emit? true
                                                        :envelope-v2-pin-enforce? true}})]
      (is (true? (:envelope-v2-emit? restored-on)))
      (is (true? (:envelope-v2-pin-enforce? restored-on)))
      (is (= "enforcing" (get (browser/build-browser-env2-counters restored-on) "env2_pin_status")))
      (is (false? (:envelope-v2-emit? restored-off)))
      (is (= "disabled" (get (browser/build-browser-env2-counters restored-off) "env2_pin_status")))))
  (testing "M2 + L2: build-browser-env2-opts reads [:light-state :env2-state] and nil boolean opts are ignored"
    (let [n0 (browser/apply-browser-env2-opts
              {:light-state {:env2-state {:tier-a-pins {"p1" {:first-v2-epoch 10}}}}}
              {:envelopeV2Emit true :envelopeV2PinPersist nil})
          out (browser/build-browser-env2-opts n0)]
      (is (true? (:envelope-v2-emit? out)))
      (is (= {:tier-a-pins {"p1" {:first-v2-epoch 10}}} (:env2-state out)))
      (is (not (contains? (:explicit-env2-keys n0) :envelope-v2-pin-persist?))))))

#?(:clj
   (deftest wave48-browser-wiring-and-chat-js-defaults-regression-test
     (testing "browser_main.cljs and resources/public/chat.js wire Wave 48 Env2 cutover and Vector 1972 L2"
       (let [bm-src (slurp "src/bitecho/browser_main.cljs")
             chat-src (slurp "resources/public/chat.js")]
         (is (str/includes? bm-src "browser/apply-browser-env2-opts"))
         (is (str/includes? bm-src "browser/preserve-restored-env2-light-state"))
         (is (str/includes? bm-src ":last-env2-downgrade-rejected?"))
         (is (str/includes? bm-src ":env2-v1-wire-retired"))
         (is (str/includes? chat-src "envelopeV2Emit"))
         (is (str/includes? chat-src "envelopeV2PinEnforce"))
         (is (str/includes? chat-src "browser.connectMesh(initOpts)"))
         (is (str/includes? chat-src "urlParams.get(\"env2\")"))))))
