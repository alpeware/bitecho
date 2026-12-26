(ns bitecho.wave48-browser-env2-cutover-test
  "Strict-TDD generative + regression tests for Wave 48 (Browser `/app/ seq 134` Env2 Cutover
   + Vector 1972 L2 browser inbound `:v 2` pin-enforce parity):
   - `browser/apply-browser-env2-opts` parses kebab-case and camelCase JS boot/reconnect options
     onto `[:light-state]`, `[:explicit-env2-keys]`, and `[:light-state :envelope-v2-explicit-cli-keys]`,
     preserves default-OFF when omitted (or nil booleans), and ensures explicit `false` rollback
     overrides beat any `:config-pointer-env2-override` in both `resolve-browser-env2-policy`
     and `build-browser-env2-counters`.
   - `browser/preserve-restored-env2-light-state` preserves active boot/explicit Env2 flags
     across IndexedDB/backup restores (`Vector 1990 M1`), and `build-browser-env2-opts` resolves
     `[:light-state :env2-state]` (`Vector 1990 M2` / `Lumen 769 L4`).
   - `browser/record-browser-inbound-env2-event` enforces `:envelope-v2-pin-enforce? true`
     (Vector 1972 L2): authenticated `:v 1` unicast downgrade from a pinned peer bumps
     `:env2-rejected-count` and sets `:last-env2-downgrade-rejected? true`, while unpinned
     `:v 1`, allowed mixed-subnet `:v 1` gossip, and `:v 2` frames are never rejected.
   - Source-level regression guards verify `browser_main.cljs` wires `apply-browser-env2-opts`
     + `preserve-restored-env2-light-state` + `:p2p-link-bind` downgrade rejection, and
     `resources/public/chat.js` enables Env2 by default with `?env2=false` instant rollback."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest browser-env2-boot-opts-generative-test
  (testing "apply-browser-env2-opts handles camelCase/kebab-case, preserves default-OFF when omitted, and explicit false beats pointer override"
    (let [res (tc/quick-check
               50
               (prop/for-all [emit? gen/boolean
                              persist? gen/boolean
                              enforce? gen/boolean
                              use-camel? gen/boolean]
                             (let [eff-persist? (and emit? (or persist? enforce?))
                                   eff-enforce? (and emit? enforce?)
                                   opts (if use-camel?
                                          {:envelopeV2Emit emit?
                                           :envelopeV2PinPersist eff-persist?
                                           :envelopeV2PinEnforce eff-enforce?}
                                          {:envelope-v2-emit? emit?
                                           :envelope-v2-pin-persist? eff-persist?
                                           :envelope-v2-pin-enforce? eff-enforce?})
                                   base-node {:light-state {}
                                              :config-pointer-env2-override {:envelope-v2-emit? true
                                                                             :envelope-v2-pin-persist? true
                                                                             :envelope-v2-pin-enforce? true}}
                                   n-applied (browser/apply-browser-env2-opts base-node opts)
                                   pol (browser/resolve-browser-env2-policy n-applied)
                                   ;; Empty opts must NOT touch existing flags
                                   n-unchanged (browser/apply-browser-env2-opts n-applied {})
                                   pol-unchanged (browser/resolve-browser-env2-policy n-unchanged)
                                   ;; Explicit false rollback always beats config pointer override
                                   n-rb (browser/apply-browser-env2-opts base-node {:envelopeV2Emit false
                                                                                    :envelopeV2PinPersist false
                                                                                    :envelopeV2PinEnforce false})
                                   pol-rb (browser/resolve-browser-env2-policy n-rb)]
                               (and (= emit? (boolean (:envelope-v2-emit? pol)))
                                    (= eff-persist? (boolean (:envelope-v2-pin-persist? pol)))
                                    (= eff-enforce? (boolean (:envelope-v2-pin-enforce? pol)))
                                    (= pol pol-unchanged)
                                    (false? (:envelope-v2-emit? pol-rb))
                                    (false? (:envelope-v2-pin-enforce? pol-rb))
                                    (= "shadow-disabled" (:env2-pin-status pol-rb))))))]
      (is (:pass? res) (pr-str res)))))

(deftest vector-1972-l2-browser-inbound-pin-enforce-test
  (testing "Vector 1972 L2: pinned peer :v 1 unicast downgrade is rejected when :envelope-v2-pin-enforce? true; unpinned :v 1, mixed gossip, and :v 2 pass"
    (let [pinned-pk (str "302a300506032b6570032100" (apply str (repeat 64 "a")))
          unpinned-pk (str "302a300506032b6570032100" (apply str (repeat 64 "b")))
          base-enf (browser/apply-browser-env2-opts
                    {:light-state {:finalized-epoch 365500}}
                    {:envelopeV2Emit true :envelopeV2PinPersist true :envelopeV2PinEnforce true})
          ;; 1. Pin peer via authenticated :v 2 frame
          n1 (browser/record-browser-inbound-env2-event
              base-enf {:from pinned-pk :type :sealed-message} :v2
              core-mesh/record-shadow-pin-observation {:authenticated? true})
          ;; 2. Pinned peer downgrades to authenticated :v 1 unicast -> REJECTED!
          n2 (browser/record-browser-inbound-env2-event
              n1 {:sender pinned-pk :type :p2p-link-bind} :v1
              core-mesh/record-shadow-pin-observation {:authenticated? true})
          ;; 3. Unpinned peer sends authenticated :v 1 -> allowed (clears reject flag)
          n3 (browser/record-browser-inbound-env2-event
              n2 {:sender unpinned-pk :type :p2p-link-bind} :v1
              core-mesh/record-shadow-pin-observation {:authenticated? true})
          ;; 4. Pinned peer sends allowed mixed-subnet :v 1 broadcast gossip -> allowed
          n4 (browser/record-browser-inbound-env2-event
              n3 {:sender pinned-pk :type :broadcast :subnet-id "chat/mixed"} :v1
              core-mesh/record-shadow-pin-observation {:authenticated? true})
          ;; 5. Shadow-only mode (enforce=false) does NOT reject or bump :env2-rejected-count
          base-shadow (browser/apply-browser-env2-opts
                       {:light-state {:finalized-epoch 365500}}
                       {:envelopeV2Emit true :envelopeV2PinPersist true :envelopeV2PinEnforce false})
          s1 (browser/record-browser-inbound-env2-event
              base-shadow {:from pinned-pk :type :sealed-message} :v2
              core-mesh/record-shadow-pin-observation {:authenticated? true})
          s2 (browser/record-browser-inbound-env2-event
              s1 {:sender pinned-pk :type :p2p-link-bind} :v1
              core-mesh/record-shadow-pin-observation {:authenticated? true})]
      (is (false? (:last-env2-downgrade-rejected? n1)))
      (is (true? (:last-env2-downgrade-rejected? n2)))
      (is (= 1 (get-in n2 [:light-state :diagnostics :env2-rejected-count])))
      (is (= 1 (get-in n2 [:light-state :diagnostics :env2-would-reject-downgrade-count])))
      (is (false? (:last-env2-downgrade-rejected? n3)))
      (is (= 1 (get-in n3 [:light-state :diagnostics :env2-unpinned-v1-rx-count])))
      (is (false? (:last-env2-downgrade-rejected? n4)))
      (is (= 1 (get-in n4 [:light-state :diagnostics :env2-mixed-subnet-v1-gossip-allowed])))
      (is (false? (:last-env2-downgrade-rejected? s2)))
      (is (zero? (long (get-in s2 [:light-state :diagnostics :env2-rejected-count] 0)))))))

(deftest wave48-m1-m2-restore-and-counter-parity-test
  (testing "M1: preserve-restored-env2-light-state preserves boot cutover and ?env2=false rollback across pre-Wave-48 IndexedDB restores"
    (let [boot-on (browser/apply-browser-env2-opts
                   {:light-state {:pubkey "old"}}
                   {:envelopeV2Emit true :envelopeV2PinPersist true :envelopeV2PinEnforce true})
          restored-on (browser/preserve-restored-env2-light-state boot-on {:pubkey "saved" :finalized-epoch 365500})
          boot-off (browser/apply-browser-env2-opts
                    {:light-state {:config-pointer-env2-override {:envelope-v2-emit? true
                                                                  :envelope-v2-pin-persist? true
                                                                  :envelope-v2-pin-enforce? true}}}
                    {:envelopeV2Emit false :envelopeV2PinPersist false :envelopeV2PinEnforce false})
          restored-off (browser/preserve-restored-env2-light-state
                        boot-off
                        {:pubkey "saved"
                         :config-pointer-env2-override {:envelope-v2-emit? true
                                                        :envelope-v2-pin-persist? true
                                                        :envelope-v2-pin-enforce? true}})]
      (is (true? (:envelope-v2-emit? restored-on)))
      (is (true? (:envelope-v2-pin-persist? restored-on)))
      (is (true? (:envelope-v2-pin-enforce? restored-on)))
      (is (= "enforcing" (get (browser/build-browser-env2-counters restored-on) "env2_pin_status")))
      (is (false? (:envelope-v2-emit? restored-off)))
      ;; M2: build-browser-env2-counters agrees with resolve-browser-env2-policy under ?env2=false + pointer override
      (is (= "shadow-disabled" (get (browser/build-browser-env2-counters restored-off) "env2_pin_status")))))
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
         (is (str/includes? bm-src ":env2-downgrade-rejected"))
         (is (str/includes? chat-src "envelopeV2Emit"))
         (is (str/includes? chat-src "envelopeV2PinPersist"))
         (is (str/includes? chat-src "envelopeV2PinEnforce"))
         (is (str/includes? chat-src "browser.connectMesh(initOpts)"))
         (is (str/includes? chat-src "urlParams.get(\"env2\")"))))))
