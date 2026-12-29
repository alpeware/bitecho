(ns bitecho.d79-bip039-wave-c-rpc-transport-test
  "BIP-039 Wave C — Strict TDD (Rules 1, 2, 4, 5, 6):
   1. Pure Sans-IO `bitecho.transport.rpc` framing for all 13 RPC ops + 192 KiB
      `:blob-get-chunk` MTU bound (`BIP-022`).
   2. Tier 2 `:voucher` parity across `:wire` (UDP/DataChannel) and `:http` (`POST /rpc/v1`)
      + day-1 Tier 1 allowlist binding on transitional legacy HTTP routes.
   3. Zero HTTP sockets when UDP/DataChannel wire transport is open; automatic HTTP
      `POST /rpc/v1` fallback when wire is unavailable; fail-closed `:no-transport-available`.
   4. Model-based `test.check` command-sequence lifecycle tests on generation-tagged
      `reduce-rpc-client` (stale-gen callbacks, timeouts, transport resets, zero silent drops).
   5. Unified server-side `dispatch-rpc-request` across `:wire` and `:http` including
      remote `:directory-lookup` (`welcome-01` Friction #4) and `:datalog-query`.
   6. Wave A `L3` (`:runtime-root` in `exec-status`) & Wave B `M4` (browser `:legacy-verb-used`
      accumulation across consecutive calls)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.browser-cli :as browser-cli]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.browser :as browser]
            [bitecho.transport.rpc :as rpc]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private expected-15-rpc-ops
  #{:relay-send :relay-poll :relay-ack :chain-state :statusz
    :blob-put :blob-put-chunk :blob-get-chunk :pointer-put :pointer-get :pointer-list
    :directory-register :directory-lookup :datalog-query :capability-invoke})

(def ^:private sample-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- make-id [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:pubkey (fressian/bytes->hex (:public-key kp))
     :privkey-bytes (:private-key kp)}))

(deftest bip039-wave-c-rpc-ops-and-mtu-invariants-test
  (testing "Exact 15 supported RPC ops (incl. :statusz + :blob-put-chunk) and 192 KiB chunk MTU constant"
    (is (= expected-15-rpc-ops rpc/supported-rpc-ops))
    (is (= 196608 rpc/max-blob-chunk-bytes)))

  (testing "Generative: all 15 ops validate cleanly; unknown ops fail closed with :diagnose"
    (let [sample-bytes #?(:clj (byte-array [1 2 3 4]) :cljs (js/Uint8Array. #js [1 2 3 4]))
          sample-bytes-cid (crypto/sha256-hex sample-bytes)
          res (tc/quick-check
               50
               (prop/for-all [op (gen/elements (vec expected-15-rpc-ops))
                              req-id (gen/not-empty gen/string-alphanumeric)]
                             (let [payload (case op
                                             :blob-get-chunk {:cid sample-cid :offset 0 :length 4096}
                                             :blob-put-chunk {:cid sample-bytes-cid :bytes sample-bytes}
                                             :pointer-put {:pointer {:pointer/subnet "bitecho.org/dev"
                                                                     :pointer/path "plans/test.md"
                                                                     :pointer/seq 1}}
                                             :pointer-get {:subnet "bitecho.org/dev" :path "plans/test.md"}
                                             {:subnet-id "bitecho.org/dev"})
                                   req (rpc/make-rpc-req req-id op payload)
                                   v (rpc/validate-rpc-req req)]
                               (and (true? (:ok? v))
                                    (= :rpc-req (:type req))
                                    (= op (:op req))
                                    (= req-id (:req-id req))))))]
      (is (:pass? res) (pr-str res)))
    (let [bad (rpc/validate-rpc-req {:type :rpc-req :req-id "r1" :op :not-a-real-op :payload {}})]
      (is (false? (:ok? bad)))
      (is (= :unsupported-rpc-op (:error bad)))
      (is (= :fx/diagnose (get-in bad [:diagnose :fx/type])))))

  (testing "Generative: :blob-get-chunk strictly enforces 1 <= length <= 196608 (192 KiB)"
    (let [ok-prop (tc/quick-check
                   60
                   (prop/for-all [offset (gen/choose 0 1000000)
                                  length (gen/choose 1 196608)]
                                 (true? (:ok? (rpc/validate-rpc-req
                                               (rpc/make-rpc-req "r-ok" :blob-get-chunk
                                                                 {:cid sample-cid :offset offset :length length}))))))
          bad-prop (tc/quick-check
                    60
                    (prop/for-all [length (gen/one-of [(gen/choose -100 0)
                                                       (gen/choose 196609 2000000)])]
                                  (let [v (rpc/validate-rpc-req
                                           (rpc/make-rpc-req "r-bad" :blob-get-chunk
                                                             {:cid sample-cid :offset 0 :length length}))]
                                    (and (false? (:ok? v))
                                         (some? (:diagnose v))))))]
      (is (:pass? ok-prop) (pr-str ok-prop))
      (is (:pass? bad-prop) (pr-str bad-prop)))))

(deftest bip039-wave-c-voucher-parity-and-route-selection-test
  (testing "Generative: Tier 2 :voucher enforcement is byte-for-byte identical across :wire and :http"
    (let [res (tc/quick-check
               80
               (prop/for-all [op (gen/elements (vec expected-15-rpc-ops))
                              paid-reads? gen/boolean
                              has-voucher? gen/boolean
                              voucher-valid? gen/boolean]
                             (let [voucher (when has-voucher?
                                             {:type :spend-dac
                                              :amount (if voucher-valid? 100 0)
                                              :sig (when voucher-valid? "deadbeef")})
                                   payload (if (= op :blob-get-chunk)
                                             {:cid sample-cid :offset 0 :length 1024}
                                             {:subnet-id "bitecho.org/dev"})
                                   req (rpc/make-rpc-req "r-v" op payload voucher)
                                   opts {:paid-reads-enabled? paid-reads?}
                                   wire-res (rpc/enforce-rpc-voucher-policy :wire req opts)
                                   http-res (rpc/enforce-rpc-voucher-policy :http req opts)]
                               (= wire-res http-res))))]
      (is (:pass? res) (pr-str res))))

  (testing "Day-1 Tier 1 allowlist blocks unauthenticated Tier 2 paid blobs on legacy HTTP"
    (is (true? (rpc/tier-1-legacy-http-allowed? "/relay/v1/poll" {:paid-reads-enabled? true})))
    (is (true? (rpc/tier-1-legacy-http-allowed? "/directory/v1/lookup" {:paid-reads-enabled? true})))
    (is (false? (rpc/tier-1-legacy-http-allowed? "/artifact/v1/blob/deadbeef" {:paid-reads-enabled? true})))
    (is (true? (rpc/tier-1-legacy-http-allowed? "/artifact/v1/blob/deadbeef" {:paid-reads-enabled? false}))))

  (testing "Transport selector: 0 HTTP sockets when UDP/wire open; HTTP POST /rpc/v1 fallback when wire closed"
    (let [r-wire (rpc/select-transport-route {:wire-open? true :http-url "https://ns1.bitecho.org" :relay-only? false})
          r-http (rpc/select-transport-route {:wire-open? false :http-url "https://ns1.bitecho.org" :relay-only? false})
          r-ro (rpc/select-transport-route {:wire-open? true :http-url "https://ns1.bitecho.org" :relay-only? true})
          r-none (rpc/select-transport-route {:wire-open? false :http-url nil :relay-only? false})]
      (is (= :wire (:route r-wire)))
      (is (= 0 (:http-sockets-opened r-wire)))
      (is (= :http (:route r-http)))
      (is (= "https://ns1.bitecho.org/relay/v1/send" (:endpoint r-http)))
      (is (= :http (:route r-ro)))
      (is (= :none (:route r-none)))
      (is (= :no-transport-available (:error r-none)))
      (is (= :fx/diagnose (get-in r-none [:diagnose :fx/type]))))))

(deftest bip039-wave-c-rpc-client-lifecycle-model-test
  (testing "Model-based test.check command sequence: generation-tagged pending correlation, stale callbacks, timeouts, resets (Rules 1, 4, 5)"
    (let [cmd-gen (gen/one-of
                   [(gen/tuple (gen/return :send)
                               (gen/elements (vec expected-15-rpc-ops))
                               (gen/choose 100 5000))
                    (gen/tuple (gen/return :recv-current) gen/boolean)
                    (gen/return [:recv-stale])
                    (gen/return [:recv-unknown])
                    (gen/tuple (gen/return :tick) (gen/choose 50 6000))
                    (gen/return [:reset])])
          res (tc/quick-check
               60
               (prop/for-all [cmds (gen/vector cmd-gen 5 40)]
                             (loop [remaining cmds
                                    st (rpc/init-rpc-client-state)
                                    now-ms 1000
                                    seq-n 0]
                               (if (empty? remaining)
                                 (let [d (:diagnostics st)
                                       accounted (+ (count (:pending st))
                                                    (:completed d)
                                                    (:timed-out d)
                                                    (:reset-failed d))]
                                   (= (:sent d) accounted))
                                 (let [[kind a b] (first remaining)]
                                   (case kind
                                     :send
                                     (let [rid (str "req-" (inc seq-n))
                                           [st' _effs] (rpc/reduce-rpc-client
                                                        st
                                                        {:type :send-req
                                                         :req-id rid
                                                         :op a
                                                         :route :wire
                                                         :now-ms now-ms
                                                         :timeout-ms b})]
                                       (recur (rest remaining) st' (+ now-ms 10) (inc seq-n)))

                                     :recv-current
                                     (if-let [rid (first (keys (:pending st)))]
                                       (let [[st' _effs] (rpc/reduce-rpc-client
                                                          st
                                                          {:type :recv-res
                                                           :gen (:generation st)
                                                           :res (rpc/make-rpc-res rid a {} (when-not a :err))})]
                                         (recur (rest remaining) st' (+ now-ms 10) seq-n))
                                       (recur (rest remaining) st (+ now-ms 10) seq-n))

                                     :recv-stale
                                     (let [stale-gen (dec (:generation st))
                                           rid (or (first (keys (:pending st))) "req-stale")
                                           before-stale (get-in st [:diagnostics :stale-ignored])
                                           [st' effs] (rpc/reduce-rpc-client
                                                       st
                                                       {:type :recv-res
                                                        :gen stale-gen
                                                        :res (rpc/make-rpc-res rid true {} nil)})]
                                       (if (and (= (inc before-stale) (get-in st' [:diagnostics :stale-ignored]))
                                                (some #(= :stale-rpc-response (:reason %)) effs))
                                         (recur (rest remaining) st' (+ now-ms 10) seq-n)
                                         false))

                                     :recv-unknown
                                     (let [before-drop (get-in st [:diagnostics :dropped])
                                           [st' effs] (rpc/reduce-rpc-client
                                                       st
                                                       {:type :recv-res
                                                        :gen (:generation st)
                                                        :res (rpc/make-rpc-res "never-sent-id" true {} nil)})]
                                       (if (and (= (inc before-drop) (get-in st' [:diagnostics :dropped]))
                                                (some #(= :unknown-rpc-req-id (:reason %)) effs))
                                         (recur (rest remaining) st' (+ now-ms 10) seq-n)
                                         false))

                                     :tick
                                     (let [next-now (+ now-ms a)
                                           [st' _effs] (rpc/reduce-rpc-client st {:type :tick-timeout :now-ms next-now})]
                                       (recur (rest remaining) st' next-now seq-n))

                                     :reset
                                     (let [[st' _effs] (rpc/reduce-rpc-client st {:type :transport-reset :reason :link-closed})]
                                       (if (and (empty? (:pending st'))
                                                (= (inc (:generation st)) (:generation st')))
                                         (recur (rest remaining) st' (+ now-ms 10) seq-n)
                                         false))))))))]
      (is (:pass? res) (pr-str res)))))

(deftest bip039-wave-c-server-dispatch-and-directory-lookup-test
  (testing "Unified dispatch-rpc-request returns identical frames across :wire and :http, including remote :directory-lookup (welcome-01 Friction #4) & JSON wire fidelity (Lumen H2/M2)"
    (let [ctx {:paid-reads-enabled? true
               :handlers {:directory-lookup (fn [payload]
                                              (if (= "bitecho.org/nexus" (:name payload))
                                                {:ok? true
                                                 :data {:path "dir/bitecho.org/nexus"
                                                        :pubkey "302a...nexus"
                                                        :descriptor {:pubkey "302a...nexus" :nickname "nexus"}}}
                                                {:ok? false :error :not-found}))
                          :pointer-get (fn [{:keys [path]}]
                                         {:ok? true
                                          :data {:path path
                                                 :pointer {:pointer/seq 7 :pointer/target sample-cid}}})
                          :blob-get-chunk (fn [{:keys [offset length]}]
                                            {:ok? true :data {:offset offset :length length :bytes_hex "deadbeef"}})}}
          req (rpc/make-rpc-req "dir-1" :directory-lookup {:name "bitecho.org/nexus"})
          wire-res (rpc/dispatch-rpc-request :wire req ctx)
          http-res (rpc/dispatch-rpc-request :http req ctx)
          ;; Pure string-keyed JSON wire roundtrip fidelity (exact JS JSON.parse shape, no keyword literals inside raw maps)
          ptr-raw {"type" "rpc-req" "req_id" "ptr-1" "op" "pointer-get" "payload" {"path" "plans/test.md"}}
          ptr-req (rpc/json-map->rpc-req ptr-raw)
          ptr-res (rpc/dispatch-rpc-request :http ptr-req ctx)
          ptr-json (rpc/rpc-res->json-map ptr-res)
          ptr-back (rpc/json-map->rpc-res ptr-json)
          ;; Pure string-keyed JSON :directory-lookup roundtrip (Lumen H1)
          dir-raw {"type" "rpc-req" "req_id" "dir-json-1" "op" "directory-lookup"
                   "payload" {"domain" "bitecho.org" "nickname" "nexus" "name" "bitecho.org/nexus"}}
          dir-json-res (rpc/dispatch-rpc-request :http (rpc/json-map->rpc-req dir-raw) ctx)
          ;; Pure string-keyed JSON :blob-get-chunk + real Ed25519 Spend-DAC voucher roundtrip (Lumen H1 / Wave D L3)
          issuer-id (make-id "d79-dac-issuer")
          holder-id (make-id "d79-dac-holder")
          real-dac (spend-dac/issue-spend-dac
                    (:pubkey issuer-id) (:privkey-bytes issuer-id)
                    {:dac-id "dac-d79-1"
                     :holder (:pubkey holder-id)
                     :cap 1000
                     :issued-epoch 1
                     :expiry-epoch 500})
          chk-json-raw {"type" "rpc-req" "req_id" "chk-json-1" "op" "blob-get-chunk"
                        "payload" {"cid" sample-cid "offset" 0 "length" 1024}
                        "voucher" {"dac_id" (:dac-id real-dac)
                                   "type" "spend-dac"
                                   "issuer" (:issuer real-dac)
                                   "holder" (:holder real-dac)
                                   "cap" (:cap real-dac)
                                   "issued_epoch" (:issued-epoch real-dac)
                                   "expiry_epoch" (:expiry-epoch real-dac)
                                   "spent" (:spent real-dac)
                                   "revoked" false
                                   "signature" (:signature real-dac)}}
          ctx-with-dac (assoc ctx :current-epoch 50 :trusted-dac-anchors #{(:pubkey issuer-id)})
          chk-json-res (rpc/dispatch-rpc-request :http (rpc/json-map->rpc-req chk-json-raw) ctx-with-dac)
          ;; Tier 2 paid read (:blob-get-chunk) without voucher fails identically across :wire and :http
          chunk-no-v (rpc/make-rpc-req "chk-1" :blob-get-chunk {:cid sample-cid :offset 0 :length 1024})
          chk-wire-fail (rpc/dispatch-rpc-request :wire chunk-no-v ctx-with-dac)
          chk-http-fail (rpc/dispatch-rpc-request :http chunk-no-v ctx-with-dac)
          ;; With valid Ed25519 Spend-DAC succeeds identically across :wire and :http
          chunk-ok-v (rpc/make-rpc-req "chk-2" :blob-get-chunk {:cid sample-cid :offset 0 :length 1024} real-dac)
          chk-wire-ok (rpc/dispatch-rpc-request :wire chunk-ok-v ctx-with-dac)
          chk-http-ok (rpc/dispatch-rpc-request :http chunk-ok-v ctx-with-dac)]
      (is (= wire-res http-res))
      (is (true? (:ok? wire-res)))
      (is (= "302a...nexus" (get-in wire-res [:data :pubkey])))
      (is (true? (:ok? dir-json-res)) (pr-str dir-json-res))
      (is (= "302a...nexus" (get-in dir-json-res [:data :pubkey])))
      (is (true? (:ok? chk-json-res)) (pr-str chk-json-res))
      (is (= 1024 (get-in chk-json-res [:data :length])))
      (is (= "ptr-1" (get ptr-json "req_id")))
      (is (true? (get ptr-json "ok")))
      (is (= 7 (get-in ptr-json ["data" "pointer" "pointer_seq"])))
      (is (= sample-cid (get-in ptr-json ["data" "pointer" "pointer_target"])))
      (is (true? (:ok? ptr-back)))
      (is (= 7 (get-in ptr-back [:res :data :pointer :pointer-seq])))
      (is (= chk-wire-fail chk-http-fail))
      (is (= :voucher-required (:error chk-wire-fail)))
      (is (= chk-wire-ok chk-http-ok))
      (is (true? (:ok? chk-wire-ok)))))

  (testing "Axiom L1 & L2: duplicate req-id rejected with :duplicate-rpc-req-id; missing :gen rejected with :missing-rpc-gen"
    (let [st0 (rpc/init-rpc-client-state)
          [st1 _] (rpc/reduce-rpc-client st0 {:type :send-req :req-id "dup-1" :op :chain-state :route :wire :now-ms 100 :timeout-ms 5000})
          [st2 dup-effs] (rpc/reduce-rpc-client st1 {:type :send-req :req-id "dup-1" :op :chain-state :route :wire :now-ms 110 :timeout-ms 5000})
          [st3 nogen-effs] (rpc/reduce-rpc-client st2 {:type :recv-res :res (rpc/make-rpc-res "dup-1" true {} nil)})]
      (is (= 1 (get-in st2 [:diagnostics :sent])))
      (is (= 1 (get-in st2 [:diagnostics :duplicate-req-id])))
      (is (some #(= :duplicate-rpc-req-id (:reason %)) dup-effs))
      (is (= 1 (get-in st3 [:diagnostics :dropped])))
      (is (some #(= :missing-rpc-gen (:reason %)) nogen-effs))
      (is (contains? (:pending st3) "dup-1")))))

(deftest bip039-wave-c-followup-l3-and-m4-test
  (testing "Wave A L3: exec-status surfaces :runtime-root summary when supplied in runtime-ctx"
    (let [id (make-id "d79-l3-status")
          st0 (hub-pers/init-light-state id {:subnet-id "bitecho.org/dev"})
          resp (:payload (first (second (hub-ops/exec-status st0 1000 {:runtime-root {:atom-count 2 :phase :open :generation 3}}))))]
      (is (= {:atom-count 2 :phase :open :generation 3}
             (get resp "runtime_root")))))

  (testing "Wave B M4: browser CLI counts and accumulates :legacy-verb-used across consecutive legacy calls while canonical get does not"
    (let [id (make-id "d79-m4-browser")
          light-st (hub-pers/init-light-state id {:subnet-id "bitecho.org/dev"})
          b0 {:light-state light-st :mesh-conns {}}
          r1 (browser/exec-browser-cli b0 "status" (:privkey-bytes id))
          r2 (browser/exec-browser-cli (:state r1) "status" (:privkey-bytes id))
          r3 (browser/exec-browser-cli (:state r2) "get" (:privkey-bytes id))
          d1 (browser-cli/dispatch-browser-cli b0 "status" {} (:privkey-bytes id))
          d2 (browser-cli/dispatch-browser-cli (:state d1) "status" {} (:privkey-bytes id))
          d3 (browser-cli/dispatch-browser-cli (:state d2) "get" {} (:privkey-bytes id))]
      (is (= 1 (get-in r1 [:state :light-state :diagnostics :legacy-verb-used])))
      (is (= 2 (get-in r2 [:state :light-state :diagnostics :legacy-verb-used])))
      (is (= 2 (get-in r3 [:state :light-state :diagnostics :legacy-verb-used])))
      (is (= 1 (get-in d1 [:state :light-state :diagnostics :legacy-verb-used])))
      (is (= 2 (get-in d2 [:state :light-state :diagnostics :legacy-verb-used])))
      (is (= 2 (get-in d3 [:state :light-state :diagnostics :legacy-verb-used]))))))
