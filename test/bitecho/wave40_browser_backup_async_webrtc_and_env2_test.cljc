(ns bitecho.wave40-browser-backup-async-webrtc-and-env2-test
  "Gate G-A (Wave 49b) updated suite (formerly Wave 40 Browser Backup + Async WebRTC + Env2):
   1. Envelope v2 Storage-RPC signing & Spend-DAC async voucher byte-equivalence.
   2. `execute-storage-rpc-wire-first!` & `storage-rpc-put-artifact!` (`> 192 KiB`
      multi-chunk async pointer re-sign, Vector 1918 M1) with ML-DSA-65 `:v 2` signing,
      WebRTC-first transport selection, `402` fail-closed, and fail-closed missing signer.
   3. Browser `env2_emit` unconditional `:v 2` defaults and `/statusz` `:peer-caps` recording.
   4. Shell wiring & Vector 1918 L1 `persist-node-state!` on `apply-browser-backup-restore!`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.rpc :as transport-rpc]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private fixed-kp (crypto/generate-keypair))
(def ^:private fixed-pub-hex (basalt/bytes->hex (:public fixed-kp)))
(def ^:private fixed-priv (:private fixed-kp))

(def ^:private fixed-mldsa-signer
  (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "w40-mldsa65-seed")))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:signer-alg :mldsa65
     :signer-pk (:public-key kp)
     :signer-sk (:private-key kp)
     :principal-id pid}))

(defspec ^{:fast true
           :doc "Gate G-A: Storage-RPC envelope unconditionally wraps as signed :v 2 and fails closed without ML-DSA-65 signer."}
  prop-storage-rpc-envelope-v2-only-and-fail-closed 40
  (prop/for-all [op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put :pointer-get])
                 req-n (gen/choose 1 100000)
                 sub (gen/elements ["bitecho.org/infra" "bitecho.org/dev" "global"])]
                (let [req {:type :rpc-req
                           :req-id (str "w40-" req-n)
                           :op op
                           :subnet-id sub
                           :payload {:subnet sub :cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str req-n))))}}
                      ok-res (core-mesh/wrap-agent-event-detailed req fixed-pub-hex fixed-priv nil {:mldsa65-signer fixed-mldsa-signer})
                      fail-res (core-mesh/wrap-agent-event-detailed req fixed-pub-hex fixed-priv nil {})
                      wire-bytes (when (:ok? ok-res) (core-mesh/encode-agent-envelope-wire (:envelope ok-res)))
                      unwrapped (when wire-bytes (core-mesh/unwrap-authenticated-agent-event wire-bytes))]
                  (and (true? (:ok? ok-res))
                       (= :v2 (:wire-version ok-res))
                       (= 2 (:envelope-version unwrapped))
                       (= (:req-id req) (:req-id unwrapped))
                       (false? (:ok? fail-res))
                       (nil? (:envelope fail-res))))))

(defspec ^{:fast true
           :doc "Wave 40 D1: Async unsigned self-signed Spend-DAC voucher matches sync ensure-self-signed-storage-voucher and verifies cleanly."}
  prop-async-self-signed-voucher-matches-sync 40
  (prop/for-all [op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put])
                 ep (gen/choose 1 500000)
                 cap (gen/choose 10 10000)]
                (let [st {:epoch ep :spend-dacs {}}
                      sync-res (transport-rpc/ensure-self-signed-storage-voucher
                                st {:op op
                                    :pubkey-hex fixed-pub-hex
                                    :privkey-bytes fixed-priv
                                    :current-epoch ep
                                    :cap cap
                                    :dac-id-prefix "vdac-w40"})
                      prep-res (transport-rpc/prepare-self-signed-storage-voucher-unsigned
                                st {:op op
                                    :pubkey-hex fixed-pub-hex
                                    :current-epoch ep
                                    :cap cap
                                    :dac-id-prefix "vdac-w40"})
                      sig (when (:needs-sign? prep-res)
                            (crypto/sign fixed-priv (:signing-bytes prep-res)))
                      fin-res (when (:needs-sign? prep-res)
                                (transport-rpc/finalize-self-signed-storage-voucher st prep-res sig nil))
                      ver (when (:ok? fin-res)
                            (spend-dac/verify-spend-dac-signature (:voucher fin-res)))]
                  (and (:ok? sync-res)
                       (:ok? prep-res)
                       (true? (:needs-sign? prep-res))
                       (:ok? fin-res)
                       (true? (:provisioned? fin-res))
                       (= (:voucher sync-res) (:voucher fin-res))
                       (true? ver)))))

(defspec ^{:fast true
           :doc "Wave 40 D1 + Gate G-A: Storage RPC with ML-DSA-65 signer prefers open WebRTC wire (0 HTTP calls), falls back on transport error, and fails closed on 402 with zero :v 1 fallback."}
  prop-browser-backup-webrtc-first-and-payment-fail-closed 40
  (prop/for-all [wire-open? gen/boolean
                 wire-outcome (gen/elements [:ok :transport-err :payment-402])
                 req-n (gen/choose 1 99999)]
                (let [st-atom (atom {:diagnostics {}})
                      req-id (str "rpc-w40-" req-n)
                      rpc-req {:type :rpc-req
                               :req-id req-id
                               :op :blob-get-chunk
                               :subnet-id "bitecho.org/infra"
                               :payload {:cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes req-id)))
                                         :subnet "bitecho.org/infra"
                                         :offset 0
                                         :length 1024}}
                      wire-calls (atom 0)
                      http-calls (atom 0)
                      done-calls (atom 0)
                      out-box (atom nil)
                      wire-sender! (fn [_wb _rq cb]
                                     (swap! wire-calls inc)
                                     (case wire-outcome
                                       :ok (cb {:ok? true
                                                :rpc-res {:type :rpc-res :req-id req-id :ok? true :data {:ok true}}})
                                       :transport-err (cb {:ok? false :error :rpc-timeout})
                                       :payment-402 (cb {:ok? true
                                                         :rpc-res {:type :rpc-res :req-id req-id :ok? false :error :payment-required}})))
                      http-sender! (fn [_url _wb _rq cb]
                                     (swap! http-calls inc)
                                     (cb {:ok? true
                                          :rpc-res {:type :rpc-res :req-id req-id :ok? true :data {:ok true}}}))]
                  (ln-shared/execute-storage-rpc-wire-first!
                   st-atom
                   rpc-req
                   {:pubkey-hex fixed-pub-hex
                    :privkey-bytes nil
                    :mldsa65-signer fixed-mldsa-signer
                    :relay-url "https://ns1.bitecho.org/relay/v1"
                    :wire-available? wire-open?}
                   {:send-wire-rpc! wire-sender!
                    :send-http-rpc! http-sender!}
                   (fn [res]
                     (swap! done-calls inc)
                     (reset! out-box res)))
                  (let [res @out-box]
                    (and (= 1 @done-calls)
                         (cond
                           (and wire-open? (= :ok wire-outcome))
                           (and (:ok? res) (= :wire (:transport res)) (= 1 @wire-calls) (= 0 @http-calls))

                           (and wire-open? (= :transport-err wire-outcome))
                           (and (:ok? res) (= :http (:transport res)) (true? (:fallback? res)) (= 1 @wire-calls) (= 1 @http-calls))

                           (and wire-open? (= :payment-402 wire-outcome))
                           (and (not (:ok? res))
                                (= :wire (:transport res))
                                (= 1 @wire-calls)
                                (= 0 @http-calls)
                                (ln-shared/storage-rpc-payment-or-enforce-error? res))

                           :else
                           (and (:ok? res) (= :http (:transport res)) (= 0 @wire-calls) (= 1 @http-calls))))))))

(defspec ^{:fast true
           :doc "Gate G-A: Browser env2 defaults are enforcing at t=0; /statusz records peer v2 cap iff env2_read=true."}
  prop-browser-env2-counters-and-peer-cap-readiness 50
  (prop/for-all [peer-id (gen/elements ["ns1" "ns2" "ns3" "https://ns1.bitecho.org/relay/v1"])
                 env2-read? gen/boolean
                 rx-cnt (gen/choose 0 50)]
                (let [node0 {:light-state {:diagnostics {:env2-rx-count rx-cnt}}}
                      statusz {:ok true :security_flags {:env2_read env2-read?}}
                      node1 (browser/record-browser-peer-env2-cap-from-statusz node0 peer-id statusz)
                      counters (browser/build-browser-env2-counters (:light-state node1))
                      norm-k (ln-shared/normalize-env2-peer-key peer-id)
                      cap (get-in node1 [:light-state :env2-state :peer-caps norm-k])
                      pol (browser/resolve-browser-env2-policy node1)]
                  (and (= rx-cnt (get counters "env2_rx_count"))
                       (= "enforcing" (get counters "env2_pin_status"))
                       (true? (:envelope-v2-emit? pol))
                       (true? (:envelope-v2-pin-enforce? pol))
                       (if env2-read?
                         (= {:min-v 1 :max-v 2} cap)
                         (nil? cap))))))

(deftest ^:fast missing-pqc-signer-fails-closed-single-callback-test
  (testing "Gate G-A: Storage RPC without ML-DSA-65 signer fails closed (NEVER falls back to :v 1) and invokes on-done once"
    (let [st-atom (atom {:diagnostics {}})
          done-calls (atom 0)
          out-box (atom nil)
          rpc-req {:type :rpc-req :req-id "bad-sig-1" :op :blob-get-chunk :subnet-id "bitecho.org/infra"
                   :payload {:cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "bad-sig-1")))
                             :subnet "bitecho.org/infra"
                             :offset 0
                             :length 1024}}]
      (ln-shared/execute-storage-rpc-wire-first!
       st-atom rpc-req
       {:pubkey-hex fixed-pub-hex :privkey-bytes nil :relay-url "https://ns1.bitecho.org/relay/v1"}
       {:send-http-rpc! (fn [_ _ _ cb] (cb {:ok? true}))}
       (fn [r]
         (swap! done-calls inc)
         (reset! out-box r)))
      (is (= 1 @done-calls) "on-done must be called at most once")
      (is (false? (:ok? @out-box))))))

(deftest ^:fast multichunk-backup-put-async-pointer-resign-m1-test
  (testing "Vector 1918 M1 + Gate G-A: storage-rpc-put-artifact! (> 192 KiB) with privkey-bytes=nil & ML-DSA-65 signer re-signs manifest pointer via :sign-bytes-async! so server verify-pointer PASSES"
    (let [raw-bytes (let [s (apply str (repeat 205000 "A"))]
                      (fressian/utf8->bytes s))
          blob (data/make-blob raw-bytes "application/x-bitecho-e2ee-fressian")
          orig-ptr {:pointer/subnet "bitecho.org/infra"
                    :pointer/path (str "backups/" fixed-pub-hex "/default")
                    :pointer/authority fixed-pub-hex
                    :pointer/seq 1
                    :pointer/leader-term 1
                    :pointer/target (:blob/cid blob)
                    :pointer/proof {:proof/type :self}
                    :pointer/sig "0000"}
          published-ptr (atom nil)
          chunks-uploaded (atom 0)
          out-box (atom nil)
          sign-async! (fn [sb cb]
                        (cb {:ok? true :sig (crypto/sign fixed-priv sb)}))
          http-sender! (fn [_url _wb rpc-req cb]
                         (case (:op rpc-req)
                           :blob-put-chunk
                           (do
                             (swap! chunks-uploaded inc)
                             (cb {:ok? true
                                  :rpc-res {:type :rpc-res :req-id (:req-id rpc-req) :ok? true
                                            :data {:cid (get-in rpc-req [:payload :cid])}}}))
                           :pointer-put
                           (do
                             (reset! published-ptr (get-in rpc-req [:payload :pointer]))
                             (cb {:ok? true
                                  :rpc-res {:type :rpc-res :req-id (:req-id rpc-req) :ok? true
                                            :data {:seq 1}}}))))]
      (ln-shared/storage-rpc-put-artifact!
       (atom {:diagnostics {}})
       {:blob blob :pointer orig-ptr :subnet "bitecho.org/infra"}
       {:pubkey-hex fixed-pub-hex
        :privkey-bytes nil
        :mldsa65-signer fixed-mldsa-signer
        :relay-url "https://ns1.bitecho.org/relay/v1"
        :wire-available? false}
       {:sign-bytes-async! sign-async!
        :send-http-rpc! http-sender!}
       (fn [r] (reset! out-box r)))
      (is (true? (:ok? @out-box)) (str "Multi-chunk async put must succeed: " @out-box))
      (is (true? (:chunked? @out-box)))
      (is (>= @chunks-uploaded 3) "205 KiB blob requires >= 2 chunks + 1 manifest upload")
      (is (= (:cid @out-box) (:pointer/target @published-ptr))
          "Published pointer must target manifest blob CID")
      (is (not= "0000" (:pointer/sig @published-ptr))
          "Published pointer signature must be freshly re-signed asynchronously")
      (is (true? (:ok? (data/verify-pointer @published-ptr)))
          "Re-signed multi-chunk pointer MUST verify cleanly under data/verify-pointer!"))))

(deftest ^:fast select-open-storage-rpc-peer-and-wiring-test
  (testing "Pure browser/select-open-storage-rpc-peer picks open relay ns1..ns3 deterministically, ignoring closed/validator peers"
    (is (= "ns1" (browser/select-open-storage-rpc-peer #{"node1" "ns2" "ns1"} {})))
    (is (= "ns2" (browser/select-open-storage-rpc-peer #{"node1" "ns2" "ns3"} {:relay-url "https://ns2.bitecho.org/relay/v1"})))
    (is (= "ns3" (browser/select-open-storage-rpc-peer #{"node1" "ns3"} {:relay-url "https://ns1.bitecho.org/relay/v1"})))
    (is (nil? (browser/select-open-storage-rpc-peer #{"node1" "node2"} {})))
    (is (nil? (browser/select-open-storage-rpc-peer #{"ns1" "ns2"} {:relay-only? true}))))
  #?(:clj
     (testing "Shell wiring: browser_main.cljs wires async-sign, WebRTC-first backup RPC, L1 persist-node-state!, and /statusz peer-caps"
       (let [bm (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? bm "select-open-storage-rpc-peer")
             "browser_main.cljs must use browser/select-open-storage-rpc-peer for WebRTC-first backup RPC")
         (is (str/includes? bm ":sign-bytes-async!")
             "browser_main.cljs must pass :sign-bytes-async! backed by kp/sign-async for non-extractable WebCrypto/WebAuthn")
         (is (str/includes? bm "record-browser-peer-env2-cap-from-statusz")
             "browser_main.cljs query-statusz! must record peer v2 read capability from /statusz")
         (is (re-find #"(?s)apply-browser-backup-restore!.*?persist-node-state!" bm)
             "Vector 1918 L1: apply-browser-backup-restore! must persist restored state to IndexedDB via persist-node-state!")))))
