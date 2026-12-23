(ns bitecho.wave17c-unification-and-rollback-test
  "Wave 17C Strict TDD tests (Lumen):
   - BUG-BROADCAST-SEQ-BURN-ON-FAILED-SUBMIT: pure rollback across cleartext + encrypted
     broadcasts, out-of-order seq protection, dedup cache & self-echo inbox cleanup,
     Rule 5 `:broadcast-seq-rolled-back` counter, and generative `test.check` proof.
   - `hub-dispatch/wrap-agent-event-with-opts`: strict default-false 3/4-arity v1
     preservation vs opt-in 5-arity Wave 17B dispatch.
   - `browser-cli/session->list-item`: truthful P2P leg fields for Simon's live
     browser WebRTC P2P badge (plus real Node.js `chat.js/classifySessionP2pLeg` check)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.core :as light-core]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.java.shell :as shell])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]))

(defn- make-id [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)
        pub-hex (basalt/bytes->hex (:public-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :privkey-bytes (:private-key kp)}))

(defn- make-broadcast-state [id encrypted?]
  (let [sub "chat/simon-nexus-axiom"
        base (-> (hub-pers/init-light-state (:identity id)
                                            {:subnet-id sub
                                             :epoch 100
                                             :economy-enabled? false})
                 (assoc :subscribed-subnets #{sub}
                        :account {:balance 5000 :spendable 5000 :seq 0}))]
    (if-not encrypted?
      base
      (let [kr0 (sb/init-keybox-keyring-state)
            mk (crypto/sha256 (fressian/utf8->bytes "wave17c-test-mk-v1"))
            kr1 (assoc-in kr0 [:subnets sub :keys 1] {:key-epoch 1
                                                      :epoch-master-key mk})
            kr2 (assoc-in kr1 [:subnets sub :current-key-epoch] 1)]
        (assoc base :keybox-keyring kr2)))))

(deftest test-failed-cleartext-broadcast-rolls-back-seq-dedup-and-inbox
  (testing "429 / mesh_submitted:false rewinds broadcast-seq, dedup cache, and self-echo inbox"
    (let [alice (make-id "w17c-clear-alice")
          st0 (make-broadcast-state alice false)
          prep1 (hub-msg/prepare-broadcast st0
                                           {"subnet_id" "chat/simon-nexus-axiom"
                                            "text" "hello"
                                            "now_ms" 1795000000000}
                                           (:privkey-bytes alice))
          _ (is (:ok? prep1))
          _ (is (= 1 (get-in prep1 [:response "seq"])))
          _ (is (= 1 (:broadcast-seq (:state prep1))))
          fail1 (hub-dispatch/commit-delivery-outcome
                 (:state prep1)
                 (:fanout-intent prep1)
                 {:mesh-submitted? false :p2p-direct? false :error "rate-limited" :now-ms 1795000000100})
          st1 (:state fail1)]
      (is (false? (:ok? fail1)))
      (is (= 0 (:broadcast-seq st1)))
      (is (empty? (:broadcast-seen st1)))
      (is (empty? (:broadcast-seen-order st1)))
      (is (empty? (:broadcast-inbox st1)))
      (is (= 1 (get-in st1 [:diagnostics :broadcast-seq-rolled-back])))
      ;; Idempotent on repeated rollback of same failed intent
      (let [st1-again (hub-msg/rollback-failed-broadcast st1 (:fanout-intent prep1))]
        (is (= 0 (:broadcast-seq st1-again)))
        (is (= 1 (get-in st1-again [:diagnostics :broadcast-seq-rolled-back]))))
      ;; Retry gets seq 1 again and succeeds cleanly
      (let [prep2 (hub-msg/prepare-broadcast st1
                                             {"subnet_id" "chat/simon-nexus-axiom"
                                              "text" "hello"
                                              "now_ms" 1795000001000}
                                             (:privkey-bytes alice))
            ok2 (hub-dispatch/commit-delivery-outcome
                 (:state prep2)
                 (:fanout-intent prep2)
                 {:mesh-submitted? true :p2p-direct? false :mesh-peers-targeted 1 :now-ms 1795000001100})]
        (is (:ok? ok2))
        (is (= 1 (get-in ok2 [:response "seq"])))
        (is (= 1 (:broadcast-seq (:state ok2))))
        (is (= 1 (count (:broadcast-seen (:state ok2)))))
        (is (= 1 (count (:broadcast-inbox (:state ok2)))))))))

(deftest test-failed-encrypted-broadcast-rolls-back-enc-dedup
  (testing "Encrypted broadcast failure also reverts :encrypted-broadcast-dedup"
    (let [alice (make-id "w17c-enc-alice")
          st0 (make-broadcast-state alice true)
          prep1 (hub-msg/prepare-broadcast st0
                                           {"subnet_id" "chat/simon-nexus-axiom"
                                            "text" "secret-msg"
                                            "now_ms" 1795000002000}
                                           (:privkey-bytes alice))
          _ (is (:ok? prep1))
          _ (is (true? (get-in prep1 [:response "encrypted"])))
          _ (is (= 1 (count (get-in (:state prep1) [:encrypted-broadcast-dedup :seen]))))
          fail1 (hub-dispatch/commit-delivery-outcome
                 (:state prep1)
                 (:fanout-intent prep1)
                 {:mesh-submitted? false :p2p-direct? false :error "429" :now-ms 1795000002100})
          st1 (:state fail1)]
      (is (= 0 (:broadcast-seq st1)))
      (is (empty? (:broadcast-seen st1)))
      (is (empty? (get-in st1 [:encrypted-broadcast-dedup :seen])))
      (is (empty? (get-in st1 [:encrypted-broadcast-dedup :order])))
      (is (empty? (:broadcast-inbox st1)))
      (is (= 1 (get-in st1 [:diagnostics :broadcast-seq-rolled-back]))))))

(deftest test-out-of-order-rollback-does-not-clobber-newer-seq
  (testing "Rolling back an older failed seq never rewinds a newer committed broadcast-seq"
    (let [alice (make-id "w17c-ooo-alice")
          st0 (make-broadcast-state alice false)
          prep1 (hub-msg/prepare-broadcast st0
                                           {"subnet_id" "chat/simon-nexus-axiom"
                                            "text" "first"
                                            "now_ms" 1795000003000}
                                           (:privkey-bytes alice))
          prep2 (hub-msg/prepare-broadcast (:state prep1)
                                           {"subnet_id" "chat/simon-nexus-axiom"
                                            "text" "second"
                                            "now_ms" 1795000003100}
                                           (:privkey-bytes alice))
          ok2 (hub-dispatch/commit-delivery-outcome
               (:state prep2)
               (:fanout-intent prep2)
               {:mesh-submitted? true :p2p-direct? false :mesh-peers-targeted 1 :now-ms 1795000003200})
          fail1 (hub-dispatch/commit-delivery-outcome
                 (:state ok2)
                 (:fanout-intent prep1)
                 {:mesh-submitted? false :p2p-direct? false :error "late-429" :now-ms 1795000003300})
          stf (:state fail1)]
      ;; seq 2 MUST be preserved; only seq 1's self-echo & dedup key are dropped.
      (is (= 2 (:broadcast-seq stf)))
      (is (= 1 (count (:broadcast-inbox stf))))
      (is (= 2 (:seq (first (:broadcast-inbox stf)))))
      (is (= 1 (count (:broadcast-seen stf)))))))

(defspec ^{:doc "Generative proof that broadcast-seq, inbox, and dedup counts equal successful submits."}
  prop-broadcast-seq-equals-successful-submits 25
  (prop/for-all
   [ops (gen/vector
         (gen/hash-map
          :ok? gen/boolean
          :text (gen/not-empty gen/string-alphanumeric))
         1 25)
    encrypted? gen/boolean]
   (let [alice (make-id "w17c-prop-alice")
         st0 (make-broadcast-state alice encrypted?)
         final (reduce
                (fn [{:keys [st idx succ]} op]
                  (let [prep (hub-msg/prepare-broadcast
                              st
                              {"subnet_id" "chat/simon-nexus-axiom"
                               "text" (:text op)
                               "now_ms" (+ 1795000000000 (* idx 1000))}
                              (:privkey-bytes alice))
                        committed (hub-dispatch/commit-delivery-outcome
                                   (:state prep)
                                   (:fanout-intent prep)
                                   {:mesh-submitted? (:ok? op)
                                    :p2p-direct? false
                                    :mesh-peers-targeted (if (:ok? op) 1 0)
                                    :error (when-not (:ok? op) "rate-limited")
                                    :now-ms (+ 1795000000100 (* idx 1000))})]
                    {:st (:state committed)
                     :idx (inc idx)
                     :succ (if (:ok? op) (inc succ) succ)}))
                {:st st0 :idx 0 :succ 0}
                ops)
         stf (:st final)
         succ (:succ final)]
     (and (= succ (long (or (:broadcast-seq stf) 0)))
          (= succ (count (:broadcast-inbox stf)))
          (= succ (count (:broadcast-seen stf)))
          (if encrypted?
            (= succ (count (get-in stf [:encrypted-broadcast-dedup :seen])))
            true)))))

(deftest test-wrap-agent-event-with-opts-arity-contract
  (testing "Strictly preserves 3/4-arity v1 default and only calls 5-arity when :envelope-v2-emit? true"
    (let [calls (atom [])
          fake-wrap (fn
                      ([e pk sk] (swap! calls conj [:v1-3 e pk sk]) :wrapped-3)
                      ([e pk sk dac] (swap! calls conj [:v1-4 e pk sk dac]) :wrapped-4)
                      ([e pk sk dac opts] (swap! calls conj [:v2-5 e pk sk dac opts]) :wrapped-5))]
      (is (= :wrapped-3 (hub-dispatch/wrap-agent-event-with-opts fake-wrap {:type :x} "pk" "sk")))
      (is (= :wrapped-3 (hub-dispatch/wrap-agent-event-with-opts fake-wrap {:type :x} "pk" "sk" nil {:envelope-v2-emit? false})))
      (is (= :wrapped-4 (hub-dispatch/wrap-agent-event-with-opts fake-wrap {:type :x} "pk" "sk" {:dac 1} {:envelope-v2-emit? false})))
      (is (= :wrapped-5 (hub-dispatch/wrap-agent-event-with-opts fake-wrap {:type :x} "pk" "sk" nil {:envelope-v2-emit? true :net-uri "devnet.bitecho.org"})))
      (is (= [:v1-3 :v1-3 :v1-4 :v2-5] (mapv first @calls))))))

(deftest test-light-core-thin-shim-parity
  (testing "light_node/core.cljc remains a pure def shim pointing to bitecho.hub.*"
    (is (fn? light-core/handle-command))
    (is (fn? light-core/rollback-failed-broadcast))
    (is (identical? light-core/handle-command hub-dispatch/handle-command))
    (is (identical? light-core/rollback-failed-broadcast hub-msg/rollback-failed-broadcast))))

(deftest test-session-list-item-preserves-truthful-p2p-leg
  (testing "session->list-item exposes direct P2P / phase / stale / transport for chat.js badge"
    (let [open-item (browser-cli/session->list-item
                     "sid-open"
                     {:peer "pk1"
                      :state "open"
                      :epoch 10
                      :subnet-id "bitecho.org/dev"
                      :p2p {:connected? true :phase :open :transport :webrtc}}
                     {:state "open" :epoch 10 :tx-seq 3 :rx-high-seq 2 :subnet-id "bitecho.org/dev"}
                     {:petname "nexus"})
          stale-item (browser-cli/session->list-item
                      "sid-stale"
                      {:peer "pk1" :state "open" :p2p {:connected? true :stale? true :phase :open}}
                      {:state "open"}
                      {})
          dial-item (browser-cli/session->list-item
                     "sid-dial"
                     {:peer "pk1" :state "open" :p2p {:connected? false :phase :connecting}}
                     {:state "open"}
                     {})]
      (is (= true (get open-item "p2pConnected")))
      (is (= "open" (get open-item "p2pPhase")))
      (is (= "webrtc" (get open-item "p2pTransport")))
      (is (= "bitecho.org/dev" (get open-item "subnetId")))
      (is (= {"connected" true "stale" false "phase" "open" "transport" "webrtc"}
             (get open-item "p2p")))
      ;; Stale MUST NEVER claim p2pConnected true
      (is (= false (get stale-item "p2pConnected")))
      (is (= true (get stale-item "p2pStale")))
      ;; Connecting stays not-connected (omitted p2pConnected so chat.js shows P2P connecting) with phase string
      (is (not (true? (get dial-item "p2pConnected"))))
      (is (nil? (get dial-item "p2pConnected")))
      (is (= "connecting" (get dial-item "p2pPhase"))))))

#?(:clj
   (deftest test-node-exec-chat-js-badge-from-session-list-item
     (testing "Actual resources/public/chat.js classifySessionP2pLeg renders direct P2P · 0 burn"
       (let [chat-js (.getPath (io/file "resources/public/chat.js"))
             item-open (browser-cli/session->list-item
                        "477fe1e8"
                        {:peer "pk" :state "open" :p2p {:connected? true :phase :open :transport :webrtc}}
                        {:state "open" :epoch 1 :tx-seq 2 :rx-high-seq 2}
                        {:petname "nexus"})
             item-stale (browser-cli/session->list-item
                         "477fe1e8"
                         {:peer "pk" :state "open" :p2p {:connected? true :stale? true :phase :open}}
                         {:state "open"}
                         {})
             item-conn (browser-cli/session->list-item
                        "477fe1e8"
                        {:peer "pk" :state "open" :p2p {:connected? false :phase :connecting}}
                        {:state "open"}
                        {})
             js-to-json (fn [m]
                          (str "{"
                               (str/join
                                ","
                                (for [[k v] m]
                                  (str (pr-str k) ":"
                                       (cond
                                         (map? v) (str "{"
                                                       (str/join
                                                        ","
                                                        (for [[kk vv] v]
                                                          (str (pr-str kk) ":"
                                                               (cond
                                                                 (string? vv) (pr-str vv)
                                                                 (boolean? vv) (str vv)
                                                                 (nil? vv) "null"
                                                                 :else (str vv)))))
                                                       "}")
                                         (string? v) (pr-str v)
                                         (boolean? v) (str v)
                                         (nil? v) "null"
                                         :else (str v)))))
                               "}"))
             script (str "const fs=require('fs');"
                         "const src=fs.readFileSync(" (pr-str chat-js) ",'utf8');"
                         "const m=src.match(/function classifySessionP2pLeg\\(s\\)\\s*\\{[\\s\\S]*?\\n\\}/);"
                         "if(!m) throw new Error('missing classifySessionP2pLeg');"
                         "const fn=new Function('return ('+m[0]+')')();"
                         "const out={"
                         "open: fn(" (js-to-json item-open) "),"
                         "stale: fn(" (js-to-json item-stale) "),"
                         "connecting: fn(" (js-to-json item-conn) ")"
                         "};"
                         "console.log(JSON.stringify(out));")
             {:keys [exit out err]} (shell/sh "node" "-e" script)]
         (is (= 0 exit) (str "node failed: " err))
         (is (.contains out "\"label\":\"direct P2P\",\"burnLabel\":\"0 burn\"") out)
         (is (.contains out "\"label\":\"mesh (relay)\",\"burnLabel\":\"metered\"") out)
         (is (.contains out "\"label\":\"P2P connecting\"") out)))))
