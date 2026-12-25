(ns bitecho.wave40-browser-backup-async-webrtc-and-env2-test
  "Wave 40 Strict TDD Suite (Rule 1):
   1. Async-sign envelope & Spend-DAC voucher byte-equivalence (`core/mesh.cljc`,
      `economy/spend_dac.cljc`, `transport/rpc.cljc`, `core/record_codec.cljc`).
   2. `execute-storage-rpc-wire-first!` & `storage-rpc-put-artifact!` (`> 192 KiB`
      multi-chunk async pointer re-sign, Vector 1918 M1) with `privkey-bytes == nil`
      and `:sign-bytes-async!`, WebRTC-first transport selection, `402` fail-closed,
      signer failure / wrong-length rejection + single-call `on-done` guard (Lumen 710 #1),
      and `:env2-fallback-v1-count` parity (Vector 1918 L2).
   3. Browser `env2_emit` readiness (default-OFF), `env2_unpinned_v1_rx_count` counter
      parity, and `/statusz` `:peer-caps` recording (`shell/browser.cljc`, `browser_main.cljs`).
   4. Shell wiring & Vector 1918 L1 `persist-node-state!` on `apply-browser-backup-restore!`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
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

;; =============================================================================
;; 1. Generative Property: Async vs Sync Envelope & Spend-DAC Byte-Equivalence
;; =============================================================================

(defspec ^{:fast true
           :doc "Wave 40 D1: Unsigned prepare + async sign + finalize yields byte-for-byte identical v1 wire bytes to sync wrap-agent-event-detailed."}
  prop-async-signed-storage-rpc-envelope-matches-sync 40
  (prop/for-all [op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put :pointer-get])
                 req-n (gen/choose 1 100000)
                 sub (gen/elements ["bitecho.org/infra" "bitecho.org/dev" "global"])]
                (let [req {:type :rpc-req
                           :req-id (str "w40-" req-n)
                           :op op
                           :subnet-id sub
                           :payload {:subnet sub :cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str req-n))))}}
                      sync-res (core-mesh/wrap-agent-event-detailed req fixed-pub-hex fixed-priv nil {:envelope-v2-emit? false})
                      sync-bytes (core-mesh/encode-agent-envelope-wire (:envelope sync-res))
                      prep (core-mesh/prepare-agent-event-v1-unsigned req fixed-pub-hex nil)
                      sig (crypto/sign fixed-priv (:signing-bytes prep))
                      async-env (core-mesh/finalize-agent-event-v1-with-sig prep sig)
                      async-bytes (core-mesh/encode-agent-envelope-wire async-env)
                      unwrapped (core-mesh/unwrap-authenticated-agent-event async-env)]
                  (and (= (basalt/bytes->hex sync-bytes) (basalt/bytes->hex async-bytes))
                       (= fixed-pub-hex (:sender unwrapped))
                       (= (:req-id req) (:req-id unwrapped))))))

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

;; =============================================================================
;; 2. Generative Property: WebRTC-First Async-Sign Storage RPC & 402 Fail-Closed
;; =============================================================================

(defspec ^{:fast true
           :doc "Wave 40 D1 + Lumen 710 #1 + Vector 1918 L2: Async-sign storage RPC prefers open WebRTC wire (0 HTTP calls), falls back on transport error with counted diagnose, fails closed on 402 & invalid async sigs (single on-done), and counts env2-fallback-v1."}
  prop-browser-backup-webrtc-first-and-payment-fail-closed 50
  (prop/for-all [wire-open? gen/boolean
                 wire-outcome (gen/elements [:ok :transport-err :payment-402])
                 emit-v2? gen/boolean
                 req-n (gen/choose 1 99999)]
                (let [st-atom (atom {:diagnostics {} :envelope-v2-emit? emit-v2?})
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
                      sign-async! (fn [sb cb]
                                    (cb {:ok? true :sig (crypto/sign fixed-priv sb)}))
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
                    :relay-url "https://ns1.bitecho.org/relay/v1"
                    :wire-available? wire-open?
                    :envelope-v2-emit? emit-v2?}
                   {:sign-bytes-async! sign-async!
                    :send-wire-rpc! wire-sender!
                    :send-http-rpc! http-sender!}
                   (fn [res]
                     (swap! done-calls inc)
                     (reset! out-box res)))
                  (let [res @out-box
                        fb-v1 (long (or (get-in @st-atom [:diagnostics :env2-fallback-v1-count]) 0))]
                    (and (= 1 @done-calls)
                         (= (if emit-v2? 1 0) fb-v1)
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

;; =============================================================================
;; 3. Generative Property: Browser env2_emit Readiness & Gate 2 Counter Split
;; =============================================================================

(defspec ^{:fast true
           :doc "Wave 40 D2: Browser env2 counters expose env2_unpinned_v1_rx_count; /statusz records peer v2 cap iff env2_read=true; default-OFF emits :v1 always."}
  prop-browser-env2-counters-and-peer-cap-readiness 50
  (prop/for-all [peer-id (gen/elements ["ns1" "ns2" "ns3" "https://ns1.bitecho.org/relay/v1"])
                 env2-read? gen/boolean
                 unpinned-cnt (gen/choose 0 50)]
                (let [node0 {:light-state {:diagnostics {:env2-unpinned-v1-rx-count unpinned-cnt}
                                           :env2-state {:shadow-pin-stats {:unpinned-v1-rx-count unpinned-cnt}}}}
                      statusz {:ok true :security_flags {:env2_read env2-read?}}
                      node1 (browser/record-browser-peer-env2-cap-from-statusz node0 peer-id statusz)
                      counters (browser/build-browser-env2-counters (:light-state node1))
                      norm-k (ln-shared/normalize-env2-peer-key peer-id)
                      cap (get-in node1 [:light-state :env2-state :peer-caps norm-k])
                      pol (browser/resolve-browser-env2-policy node1)]
                  (and (= unpinned-cnt (get counters "env2_unpinned_v1_rx_count"))
                       (false? (:envelope-v2-emit? pol))
                       (false? (:envelope-v2-pin-enforce? pol))
                       (if env2-read?
                         (= {:min-v 1 :max-v 2} cap)
                         (nil? cap))))))

;; =============================================================================
;; 4. Unit Tests: Async Sign Fail-Closed, Multi-Chunk >192KiB M1, Peer Selection
;; =============================================================================

(deftest ^:fast async-sign-failure-and-double-callback-guard-test
  (testing "Lumen 710 #1: Invalid/short/rejected async sig fails closed with counted :storage-rpc-async-sign-failed and invokes on-done at most once"
    (doseq [bad-outcome [{:ok? false :error :user-cancelled}
                         {:ok? true :sig nil}
                         {:ok? true :sig (fressian/utf8->bytes "too-short")}]]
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
         {:sign-bytes-async! (fn [_sb cb]
                               (cb bad-outcome)
                               ;; Hostile double-callback attempt must be ignored!
                               (cb {:ok? true :sig (crypto/sign fixed-priv (fressian/utf8->bytes "x"))}))
          :send-http-rpc! (fn [_ _ _ cb] (cb {:ok? true}))}
         (fn [r]
           (swap! done-calls inc)
           (reset! out-box r)))
        (is (= 1 @done-calls) "on-done must be called at most once")
        (is (false? (:ok? @out-box)))
        (is (= :storage-rpc-async-sign-failed (:error @out-box)))
        (is (= 1 (get-in @st-atom [:diagnostics :storage-rpc-async-sign-failed])))))))

(deftest ^:fast multichunk-backup-put-async-pointer-resign-m1-test
  (testing "Vector 1918 M1: storage-rpc-put-artifact! (> 192 KiB) with privkey-bytes=nil re-signs manifest pointer via :sign-bytes-async! so server verify-pointer PASSES"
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
     (testing "Shell wiring: browser_main.cljs wires async-sign, WebRTC-first backup RPC, L1 persist-node-state!, and /statusz peer-caps while keeping env2_emit default-OFF"
       (let [bm (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? bm "select-open-storage-rpc-peer")
             "browser_main.cljs must use browser/select-open-storage-rpc-peer for WebRTC-first backup RPC")
         (is (str/includes? bm ":sign-bytes-async!")
             "browser_main.cljs must pass :sign-bytes-async! backed by kp/sign-async for non-extractable WebCrypto/WebAuthn")
         (is (str/includes? bm "record-browser-peer-env2-cap-from-statusz")
             "browser_main.cljs query-statusz! must record peer v2 read capability from /statusz")
         (is (re-find #"(?s)apply-browser-backup-restore!.*?persist-node-state!" bm)
             "Vector 1918 L1: apply-browser-backup-restore! must persist restored state to IndexedDB via persist-node-state!")))))
