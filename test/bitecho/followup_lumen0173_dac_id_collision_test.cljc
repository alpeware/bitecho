(ns bitecho.followup-lumen0173-dac-id-collision-test
  "Strict-TDD tests for `FOLLOWUP-LUMEN0173-DAC-ID-COLLISION-AND-HTTP-FALLBACK` (`MILESTONE-TESTNET` P0):
   Verifies per-issuer collision-free auto-provisioned `dac-id` across Circle/browser users,
   canonical SPKI-vs-raw pubkey normalization parity, isolated server-side `reduce-rpc-voucher-charge`
   accounting without cross-tenant `:voucher-replay` or `[:spent dac-id]` collision, and CLJS
   non-clobbering `:spend-dacs` merge during concurrent `get-artifact-v1` fetches."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer [deftest is testing async]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.shell.light-node-shared :as ln-shared])
            #?(:cljs [goog.object :as gobj])))

(defn- make-deterministic-ed-actor
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "lumen0173|" label)))
        kp (crypto/generate-keypair seed)
        spki-hex (basalt/bytes->hex (:public-key kp))
        raw-hex (if (and (= 88 (count spki-hex))
                         (str/starts-with? spki-hex "302a300506032b6570032100"))
                  (subs spki-hex 24)
                  spki-hex)]
    {:spki-hex spki-hex
     :raw-hex raw-hex
     :priv (:private-key kp)}))

(deftest auto-storage-voucher-dac-id-per-issuer-isolation-test
  (let [alice (make-deterministic-ed-actor "circle-alice")
        bob (make-deterministic-ed-actor "circle-bob")
        ep 300000]
    (testing "Distinct Circle issuers at the same epoch mint distinct auto-provisioned dac-ids (zero collision)"
      (let [expected-alice (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" ep (:spki-hex alice))
            expected-bob (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" ep (:spki-hex bob))
            r-alice (rpc/ensure-self-signed-storage-voucher
                     {:epoch ep}
                     {:op :blob-get-chunk
                      :pubkey-hex (:spki-hex alice)
                      :privkey-bytes (:priv alice)
                      :cap 1000
                      :req-id "alice-req-1"})
            r-alice-raw (rpc/ensure-self-signed-storage-voucher
                         {:epoch ep}
                         {:op :blob-get-chunk
                          :pubkey-hex (:raw-hex alice)
                          :privkey-bytes (:priv alice)
                          :cap 1000
                          :req-id "alice-req-2"})
            r-bob (rpc/ensure-self-signed-storage-voucher
                   {:epoch ep}
                   {:op :blob-get-chunk
                    :pubkey-hex (:spki-hex bob)
                    :privkey-bytes (:priv bob)
                    :cap 1000
                    :req-id "bob-req-1"})]
        (is (true? (:ok? r-alice)))
        (is (true? (:ok? r-bob)))
        (is (= expected-alice (:dac-id r-alice)))
        (is (= expected-bob (:dac-id r-bob)))
        (is (not= (:dac-id r-alice) (:dac-id r-bob))
            "Circle users at identical epoch MUST NOT collide on auto-provisioned dac-id")
        (is (= (:dac-id r-alice) (:dac-id r-alice-raw))
            "SPKI 88-hex and raw 64-hex for the same issuer MUST canonicalize to identical dac-id")

        (testing "Server reduce-rpc-voucher-charge isolates [:spent dac-id] and [:seen-seq-hwm dac-id] between Alice and Bob"
          (let [anchors #{(:spki-hex alice) (:spki-hex bob)}
                [st1 charge-a1] (server-ctx/reduce-rpc-voucher-charge
                                 (rpc/init-voucher-ledger-state)
                                 {:op :blob-get-chunk
                                  :req-id "a-1"
                                  :voucher (assoc (:voucher r-alice) :nonce "n-1" :seq 5)}
                                 {:current-epoch ep
                                  :trusted-dac-anchors anchors
                                  :charge-amount 120})
                [st2 charge-b1] (server-ctx/reduce-rpc-voucher-charge
                                 st1
                                 {:op :blob-get-chunk
                                  :req-id "b-1"
                                  :voucher (assoc (:voucher r-bob) :nonce "n-1" :seq 1)}
                                 {:current-epoch ep
                                  :trusted-dac-anchors anchors
                                  :charge-amount 45})]
            (is (true? (:ok? charge-a1)))
            (is (true? (:ok? charge-b1)) (pr-str charge-b1))
            (is (= 120 (get-in st2 [:channel-hwm (:dac-id r-alice) :spent])))
            (is (= 45 (get-in st2 [:channel-hwm (:dac-id r-bob) :spent])))
            (is (= 5 (get-in st2 [:channel-hwm (:dac-id r-alice) :seq])))
            (is (= 1 (get-in st2 [:channel-hwm (:dac-id r-bob) :seq])))))))))

(deftest prop-circle-auto-dac-ids-never-collide-test
  (testing "Property: Distinct issuer suffixes never collide on auto-provisioned dac-ids or shared ledger charges"
    (let [prop (prop/for-all [ep (gen/choose 100 500000)
                              label-a (gen/not-empty gen/string-alphanumeric)
                              label-b (gen/not-empty gen/string-alphanumeric)
                              amt-a (gen/choose 10 200)
                              amt-b (gen/choose 10 200)]
                             (let [u-a (make-deterministic-ed-actor (str "pa-" label-a))
                                   u-b (make-deterministic-ed-actor (str "pb-" label-b))]
                               (if (= (:spki-hex u-a) (:spki-hex u-b))
                                 true
                                 (let [ra (rpc/ensure-self-signed-storage-voucher
                                           {:epoch ep}
                                           {:op :blob-get-chunk :pubkey-hex (:spki-hex u-a) :privkey-bytes (:priv u-a) :cap 1000})
                                       rb (rpc/ensure-self-signed-storage-voucher
                                           {:epoch ep}
                                           {:op :blob-get-chunk :pubkey-hex (:spki-hex u-b) :privkey-bytes (:priv u-b) :cap 1000})
                                       anchors #{(:spki-hex u-a) (:spki-hex u-b)}
                                       [l1 ca] (server-ctx/reduce-rpc-voucher-charge
                                                (rpc/init-voucher-ledger-state)
                                                {:op :blob-get-chunk :req-id "r1" :voucher (assoc (:voucher ra) :nonce "n-a" :seq 3)}
                                                {:current-epoch ep :trusted-dac-anchors anchors :charge-amount amt-a})
                                       [l2 cb] (server-ctx/reduce-rpc-voucher-charge
                                                l1
                                                {:op :blob-get-chunk :req-id "r2" :voucher (assoc (:voucher rb) :nonce "n-b" :seq 1)}
                                                {:current-epoch ep :trusted-dac-anchors anchors :charge-amount amt-b})]
                                   (and (not= (:dac-id ra) (:dac-id rb))
                                        (true? (:ok? ca))
                                        (true? (:ok? cb))
                                        (= amt-a (get-in l2 [:channel-hwm (:dac-id ra) :spent]))
                                        (= amt-b (get-in l2 [:channel-hwm (:dac-id rb) :spent])))))))]
      (is (:pass? (tc/quick-check 20 prop))))))

#?(:cljs
   (deftest browser-get-artifact-merges-spend-dacs-without-clobbering-test
     (testing "get-artifact-v1 merges auto-provisioned :spend-dacs into [:light-state :spend-dacs] without overwriting existing entries"
       (async done
              (let [alice (make-deterministic-ed-actor "cljs-alice")
                    payload (.encode (js/TextEncoder.) "hello-lumen0173-artifact")
                    cid (basalt/bytes->hex (crypto/sha256 payload))
                    existing-dac-id "vdac-concurrent-existing-1"
                    existing-dac {:dac-id existing-dac-id :cap 500 :holder (:spki-hex alice)}
                    na (atom {:pubkey (:spki-hex alice)
                              :keypair {:public-key (:spki-hex alice)
                                        :private-key (:priv alice)}
                              :identity {:pubkey-hex (:spki-hex alice)
                                         :privkey-bytes (:priv alice)}
                              :relay-url "https://ns1.bitecho.org/relay/v1"
                              :light-state {:pubkey (:spki-hex alice)
                                            :epoch 300000
                                            :spend-dacs {existing-dac-id existing-dac}
                                            :diagnostics {}}})
                    orig-fetch (gobj/get js/globalThis "fetch")
                    orig-rpc-get ln-shared/storage-rpc-get-blob!
                    seen-state-snap (atom nil)
                    restore! (fn []
                               (set! ln-shared/storage-rpc-get-blob! orig-rpc-get)
                               (if orig-fetch
                                 (gobj/set js/globalThis "fetch" orig-fetch)
                                 (js-delete js/globalThis "fetch")))]
                ;; Mock js/fetch presence so get-artifact-v1 takes the Storage-RPC fetch branch
                (gobj/set js/globalThis "fetch" (fn [& _] (js/Promise.reject (js/Error. "unexpected-raw-fetch"))))
                (set! ln-shared/storage-rpc-get-blob!
                      (fn [_sa _req opts _io on-done]
                        (reset! seen-state-snap (:state-snapshot opts))
                        (on-done {:ok? true
                                  :cid cid
                                  :bytes payload
                                  :media-type "text/plain"
                                  :transport :http})))
                (-> (browser-main/get-artifact-v1 {:cid cid
                                                   :baseUrl "https://ns1.bitecho.org"
                                                   :node-atom na})
                    (.then (fn [res-js]
                             (let [dacs (get-in @na [:light-state :spend-dacs])
                                   snap-dacs (:spend-dacs @seen-state-snap)
                                   exp-dac-id (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" 300000 (:spki-hex alice))]
                               (is (true? (gobj/get res-js "ok")))
                               (is (contains? dacs existing-dac-id)
                                   "Existing concurrent :spend-dacs entry MUST NOT be clobbered")
                               (is (contains? dacs exp-dac-id)
                                   "Newly auto-provisioned per-issuer Spend-DAC MUST be merged in")
                               (is (contains? snap-dacs existing-dac-id))
                               (is (contains? snap-dacs exp-dac-id)))))
                    (.catch (fn [err]
                              (is false (str "Unexpected rejection: " err))))
                    (.finally (fn []
                                (restore!)
                                (done)))))))))
