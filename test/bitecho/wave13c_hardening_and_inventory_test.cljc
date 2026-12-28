(ns bitecho.wave13c-hardening-and-inventory-test
  "Wave 13C cross-platform (.cljc) tests closing all Wave 12 low flags & cross-subnet subscribe polish:
   - `parse-pos-int` safe integer bounds and strict digit-only regex (`Axiom 2958 L1`).
   - `exec-p2p-channel-state` bounded generation jump (`<= cur-gen + 1024`, `Axiom 2956 L1`).
   - `close-p2p-peer-entry!` atomic `swap-vals!` non-clobber (`Lumen 512 L1`, `Axiom 2956 L2`).
   - `dispatch-wire-effects!` unknown-effect counter, passive allowlist, and nil `state-atom` summary (`Axiom 2959 L1`).
   - Automated `io`-map wiring inventory check across Node/JVM `handle-serve-line!` (`Axiom 2959 L2`).
   - `exec-subscribe-subnets` zero-silent-drop hardening (`Axiom 2953`, `Axiom 2961`)."
  (:require [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(def ^:private self-pk
  "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private peer-pk
  "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(deftest test-parse-pos-int-bounds-and-strict-digits
  (testing "project-subnet-keybox-status rejects partial strings, zero, negatives, and huge epoch integers without throwing"
    (let [make-st (fn [ep-val]
                    {:subnet-id "devnet.bitecho.org"
                     :subscribed-subnets #{"chat/team"}
                     :keybox-known-epochs {"chat/team" {:key-epoch ep-val :min-key-epoch ep-val}}
                     :keybox-keyring {:subnets {"chat/team" {:current-key-epoch ep-val :keys {}}}}})]
      (doseq [bad ["2abc" "12px" "" "   " "-3" "0" "9007199254740992" "99999999999999999999999999" 0 -1 9007199254740992]]
        (let [proj (p2p-ring/project-subnet-keybox-status (make-st bad) {})
              entry (get proj "chat/team")]
          (is (= true (get entry "encrypted")))
          (is (= false (get entry "has_key")))
          (is (= "missing-key" (get entry "status")))
          (is (= 0 (get entry "key_epoch")))))
      #?(:clj
         (let [proj (p2p-ring/project-subnet-keybox-status (make-st 99999999999999999999999999N) {})
               entry (get proj "chat/team")]
           (is (= "missing-key" (get entry "status")))
           (is (= 0 (get entry "key_epoch")))))
      (let [good (get (p2p-ring/project-subnet-keybox-status (make-st "7") {}) "chat/team")]
        (is (= 7 (get good "key_epoch")))
        (is (= "missing-key" (get good "status")))))))

(deftest test-exec-p2p-channel-state-bounds-generation-jump
  (testing "rejects ev-gen > cur-gen + 1024 and negative generation without pinning :generation"
    (let [sid "sess-w13c-gen"
          st0 (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {})
                  (assoc-in [:sessions sid] {:session-id sid
                                             :state "open"
                                             :peer peer-pk
                                             :p2p {:phase :open :connected? true :generation 5}}))
          r-huge (hub-msg/exec-p2p-channel-state st0 {"cmd" "p2p-channel-state"
                                                      "session_id" sid
                                                      "connected" false
                                                      "generation" 9007199254740990} nil)
          r-neg (hub-msg/exec-p2p-channel-state st0 {"cmd" "p2p-channel-state"
                                                     "session_id" sid
                                                     "connected" true
                                                     "generation" -4} nil)
          r-ok (hub-msg/exec-p2p-channel-state st0 {"cmd" "p2p-channel-state"
                                                    "session_id" sid
                                                    "connected" true
                                                    "generation" 10} nil)]
      (is (= false (get-in r-huge [:response "ok"])))
      (is (= "p2p-generation-out-of-bounds" (get-in r-huge [:response "error"])))
      (is (= 1 (get-in r-huge [:state :diagnostics :p2p-generation-out-of-bounds])))
      (is (= 5 (get-in r-huge [:state :sessions sid :p2p :generation])))
      (is (= true (get-in r-huge [:state :sessions sid :p2p :connected?])))
      (is (nil? (:p2p-close-peer r-huge)))
      (is (= false (get-in r-neg [:response "ok"])))
      (is (= 1 (get-in r-neg [:state :diagnostics :p2p-generation-out-of-bounds])))
      (is (= true (get-in r-ok [:response "ok"])))
      (is (= 10 (get-in r-ok [:state :sessions sid :p2p :generation]))))))

(deftest test-close-p2p-peer-entry-atomic-non-clobber
  (testing "stale session-id or generation leaves live handle untouched and counts stale diagnostic"
    (let [closed (atom 0)
          st-a (atom (hub-pers/init-light-state {:pubkey-hex self-pk} {}))
          peers-a (atom {peer-pk {:session-id "sess-new"
                                  :generation 4
                                  :close-fn #(swap! closed inc)}})
          d-stale (ln-shared/close-p2p-peer-entry! st-a peers-a nil
                                                   {:peer peer-pk :session-id "sess-new" :generation 3})
          d-old-sid (ln-shared/close-p2p-peer-entry! st-a peers-a nil
                                                     {:peer peer-pk :session-id "sess-old" :generation 4})]
      (is (= :ignore-stale (:action d-stale)))
      (is (= :ignore-stale (:action d-old-sid)))
      (is (= 0 @closed))
      (is (contains? @peers-a peer-pk))
      (is (= 2 (get-in @st-a [:diagnostics :p2p-close-peer-stale-ignored])))
      (let [d-match (ln-shared/close-p2p-peer-entry! st-a peers-a nil
                                                     {:peer peer-pk :session-id "sess-new" :generation 4})]
        (is (= :close (:action d-match)))
        (is (= 1 @closed))
        (is (not (contains? @peers-a peer-pk)))
        (is (= 1 (get-in @st-a [:diagnostics :p2p-peer-closed])))))))

(deftest test-dispatch-wire-effects-unknown-and-nil-state-atom
  (testing "counts genuinely unknown effects, skips passive diagnose, and reports missing state-atom"
    (let [st-a (atom (hub-pers/init-light-state {:pubkey-hex self-pk} {}))
          res1 (ln-shared/dispatch-wire-effects!
                [{:fx/type :fx/diagnose :code :info-only :reason :info-only}
                 {:fx/type :fx/diagnose :reason :passive}
                 {:effect :http/mystery-effect}
                 {:fx/type :fx/send :op :http/fetch-keybox-bundle :subnet-id "chat/team" :key-epoch 2}]
                {:fetch-keybox-bundle! (fn [_ _ _ _ _ _] nil)}
                {:pubkey-hex self-pk} st-a nil nil "https://bitecho.org/relay/v1")
          res-nil (ln-shared/dispatch-wire-effects!
                   [{:fx/type :fx/send :op :http/fetch-keybox-bundle :subnet-id "chat/team" :key-epoch 2}]
                   {} {:pubkey-hex self-pk} nil nil nil "https://bitecho.org/relay/v1")]
      (is (= 1 (:dispatched res1)))
      (is (= 1 (:unknown-effects res1)))
      (is (= 0 (:missing-handler res1)))
      (is (= 1 (get-in @st-a [:diagnostics :wire-effect-unknown])))
      (is (= 1 (:missing-state-atom res-nil)))
      (is (= 1 (:missing-handler res-nil))))))

(deftest test-exec-subscribe-subnets-zero-silent-drops
  (testing "rejects legacy global, counts blank input, preserves cross-subnet subscribe with warning and keybox status"
    (let [st0 (-> (hub-pers/init-light-state {:pubkey-hex self-pk :subnet-id "devnet.bitecho.org"} {})
                  (assoc :subnet-id "devnet.bitecho.org"
                         :subscribed-subnets #{"devnet.bitecho.org"}))
          r-blank (hub-identity/exec-subscribe-subnets st0 {"subnets" " , "})
          r-global (hub-identity/exec-subscribe-subnets st0 {"subnets" "global"})
          r-cross (hub-identity/exec-subscribe-subnets st0 {"subnets" "bitecho.org/welcome-01,global"})]
      (is (= false (get-in r-blank [:response "ok"])))
      (is (= "subscribe-subnets-invalid" (get-in r-blank [:response "error"])))
      (is (= 1 (get-in r-blank [:state :diagnostics :subscribe-subnets-invalid])))
      (is (= false (get-in r-global [:response "ok"])))
      (is (= "legacy-global-subnet-retired" (get-in r-global [:response "error"])))
      (is (= ["global"] (get-in r-global [:response "rejected_subnets"])))
      (is (= 1 (get-in r-global [:state :diagnostics :legacy-global-subnet-rejected])))
      (is (= true (get-in r-cross [:response "ok"])))
      (is (= ["bitecho.org/welcome-01"] (get-in r-cross [:response "added_subnets"])))
      (is (= ["global"] (get-in r-cross [:response "rejected_subnets"])))
      (is (= true (get-in r-cross [:response "cross_subnet_warning"])))
      (is (= ["bitecho.org/welcome-01"] (get-in r-cross [:response "cross_subnet_added"])))
      (is (= "cleartext" (get-in r-cross [:response "subnet_keybox_status" "bitecho.org/welcome-01" "status"]))))))

#?(:clj
   (deftest test-io-map-keybox-fetch-wiring-inventory
     (testing "Every Node and JVM handle-serve-line! io map wires :fetch-keybox-bundle!"
       (doseq [path ["src/bitecho/node_main.cljs" "src/bitecho/shell/light_node.clj"]]
         (let [src (slurp (io/file path))
               idx (str/index-of src "(ln-shared/handle-serve-line!")]
           (is (some? idx) (str "Missing ln-shared/handle-serve-line! call in " path))
           (when idx
             (let [window (subs src idx (min (count src) (+ idx 4500)))]
               (is (str/includes? window ":fetch-keybox-bundle!")
                   (str path " handle-serve-line! io map is missing :fetch-keybox-bundle!")))))))))
