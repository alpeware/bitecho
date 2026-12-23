(ns bitecho.wave35-env2-rpc-rotation-and-gossip-test
  "Wave 35 (strictly default-OFF, 0 new atoms) RED-first TDD suite closing both Phase C3/C1 blockers:
   - 35A: Verified §2.4 `:rotation-registry` principal equivalence in Storage RPCs
          (`verify-storage-rpc-voucher-balance`, `spend-rpc-voucher`, `pointer-sender-authorized?`),
          `rpc/server_ctx` + Node/JVM parity (`full_node_main.cljs`, `shell/http.clj`),
          and `server-shared/rpc-pointer-get` delegating to `core-infra/lookup-hosted-pointer`.
   - 35B: Lossless `:receive-gossip` <-> `:gossip/msg` Envelope v2 round-trip through strict
          v2 Fressian wire bounds (zero backrefs) while preserving `:broadcast` compatibility."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.rpc.server-ctx :as rpc-server-ctx]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.sieve.core :as sieve]
            [bitecho.transport.rpc :as rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-rotated-seat []
  (let [ed (crypto/generate-keypair)
        ed-pk-hex (basalt/bytes->hex (:public ed))
        ed-sk (:private ed)
        prov (pqc/default-mldsa65-provider)
        ml (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key ml)))
        rot-rec (principal/sign-rotation-record
                 {:prev-principal-id ed-pk-hex
                  :prev-signer {:signer-alg :ed25519
                                :signer-pk (:public ed)
                                :signer-sk ed-sk}
                  :new-principal-id pid
                  :new-signer {:signer-alg :mldsa65
                               :signer-pk (:public-key ml)
                               :signer-sk (:private-key ml)}
                  :epoch 346800}
                 prov)
        _ (assert (:ok? rot-rec) (pr-str rot-rec))
        reg-res (principal/apply-rotation-binding (principal/init-rotation-registry) (:record rot-rec) prov)
        _ (assert (:ok? reg-res) (pr-str reg-res))]
    {:ed-pk-hex ed-pk-hex
     :ed-sk ed-sk
     :principal-id pid
     :mldsa-signer {:signer-alg :mldsa65
                    :signer-pk (:public-key ml)
                    :signer-sk (:private-key ml)
                    :principal-id pid}
     :rot-reg (:registry reg-res)}))

(defn- make-spend-dac-voucher [anchor-kp holder-id cap]
  (spend-dac/issue-spend-dac
   (basalt/bytes->hex (:public anchor-kp))
   (:private anchor-kp)
   {:dac-id (str "dac-w35-" (subs holder-id 0 12))
    :holder holder-id
    :cap cap
    :issued-epoch 346800
    :expiry-epoch 999999}))

(deftest wave35a-cold-cache-v2-storage-rpc-with-verified-rotation-registry-test
  (testing "35A: cold-cache :pointer-get, :blob-get-chunk (Spend-DAC), and :pointer-put over Envelope v2 succeed for verified rotated principal and fail closed for unrotated/unrelated principal"
    (let [seat (make-rotated-seat)
          other-seat (make-rotated-seat)
          anchor (crypto/generate-keypair)
          anchor-pk (basalt/bytes->hex (:public anchor))
          voucher (make-spend-dac-voucher anchor (:ed-pk-hex seat) 50000)
          blob-bytes (fressian/utf8->bytes "{:actor :lumen :seq 138 :cold-cache true}")
          blob-cid (data/compute-cid blob-bytes)
          ptr (data/sign-pointer
               (:ed-sk seat)
               {:pointer/subnet "bitecho.org/dev"
                :pointer/path "plans/tracker/actors/lumen.edn"
                :pointer/seq 138
                :pointer/target blob-cid
                :pointer/authority (:ed-pk-hex seat)
                :pointer/timestamp 1798061000000})
          ;; Pointer stored under [:pointers k] (not [:data :pointers k]) to prove lookup-hosted-pointer parity!
          subnet-st {:subnet-id "bitecho.org/infra"
                     :pointers {["bitecho.org/dev" "plans/tracker/actors/lumen.edn"] ptr}}
          meter-atom (atom (rpc/init-storage-metering-state))
          voucher-atom (atom (rpc/init-voucher-ledger-state))
          make-ctx (fn [rot-reg-val]
                     (rpc-server-ctx/build-server-rpc-ctx
                      {:runtime-name "test"
                       :config {:paid-reads-enabled? true
                                :storage-metering-mode :enforce
                                :read-ech-per-kib 10
                                :pointer-read-ech 0
                                :pointer-write-ech 0
                                :trusted-dac-anchors #{anchor-pk}
                                :envelope-v2-read? true}
                       :subnet-read-fn (constantly subnet-st)
                       :rotation-registry-fn (when rot-reg-val (constantly rot-reg-val))
                       :current-epoch-fn (constantly 346850)
                       :now-ms-fn (constantly 1798061500000)
                       :meter-step-fn #(server-shared/step-atom-pair! meter-atom %)
                       :meter-read-fn #(deref meter-atom)
                       :voucher-step-fn #(server-shared/step-atom-pair! voucher-atom %)
                       :voucher-read-fn #(deref voucher-atom)
                       :pointer-get-fn server-shared/rpc-pointer-get
                       :resolve-cid-blob-fn (fn [c]
                                              (when (= c blob-cid)
                                                {:ok? true :blob {:blob/cid blob-cid :blob/bytes blob-bytes :blob/media-type "application/edn"}}))
                       :submit-event-fn (fn [_] {:ok? true :applied? true})}))
          wrap-v2 (fn [req s]
                    (ln-shared/build-signed-storage-rpc-envelope
                     req {:pubkey-hex (:ed-pk-hex s)
                          :privkey-bytes (:ed-sk s)
                          :envelope-v2-emit? true
                          :mldsa65-signer (:mldsa-signer s)
                          :peer-id "https://ns1.bitecho.org/relay/v1"
                          :peer-supports-v2? true}))]

      ;; 1. Cold-cache :pointer-get over :v2 -> 200 OK
      (let [req (rpc/make-rpc-req "w35-pg-1" :pointer-get {:subnet-id "bitecho.org/dev" :path "plans/tracker/actors/lumen.edn"})
            built (wrap-v2 req seat)
            _ (is (= :v2 (:wire-version built)))
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (true? (:handled? disp)))
        (is (= 200 (:status disp)) (pr-str disp))
        (is (= blob-cid (get-in disp [:rpc-res :data :pointer :pointer/target]))))

      ;; 2. Cold-cache :blob-get-chunk over :v2 WITH Spend-DAC issued to legacy Ed25519 holder:
      ;;    (a) WITH verified server :rotation-registry -> 200 OK + exact uncached bytes!
      (let [req (rpc/make-rpc-req "w35-bg-1" :blob-get-chunk {:cid blob-cid :offset 0 :length 4096 :subnet "bitecho.org/dev"} voucher)
            built (wrap-v2 req seat)
            _ (is (= :v2 (:wire-version built)))
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 200 (:status disp)) (pr-str disp))
        (is (= (vec blob-bytes) (vec (get-in disp [:rpc-res :data :bytes])))))

      ;;    (b) WITHOUT server :rotation-registry (even if attacker smuggles :rotation-registry in payload!) -> FAIL CLOSED!
      (let [req (rpc/make-rpc-req "w35-bg-2" :blob-get-chunk
                                  {:cid blob-cid :offset 0 :length 4096 :subnet "bitecho.org/dev"
                                   :rotation-registry (:rot-reg seat)}
                                  voucher)
            built (wrap-v2 req seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx nil) {:envelope-v2-read? true})]
        (is (= 400 (:status disp)) (str "must fail closed without server rot-reg, got: " (pr-str disp)))
        (is (= :voucher-holder-mismatch (get-in disp [:rpc-res :error]))))

      ;;    (c) Unrelated/unrotated ML-DSA-65 sender using seat's Spend-DAC -> FAIL CLOSED!
      (let [req (rpc/make-rpc-req "w35-bg-3" :blob-get-chunk {:cid blob-cid :offset 0 :length 4096 :subnet "bitecho.org/dev"} voucher)
            built (wrap-v2 req other-seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 400 (:status disp)) (str "unrelated sender must fail closed, got: " (pr-str disp)))
        (is (= :voucher-holder-mismatch (get-in disp [:rpc-res :error]))))

      ;; 3. :pointer-put over :v2 with legacy Ed25519 :pointer/authority:
      ;;    (a) Verified rotated principal -> 200 OK
      (let [req (rpc/make-rpc-req "w35-pp-1" :pointer-put {:subnet-id "bitecho.org/dev" :pointer ptr} voucher)
            built (wrap-v2 req seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 200 (:status disp)) (pr-str disp)))

      ;;    (b) Unrelated ML-DSA-65 sender -> FAIL CLOSED 403 :unauthorized-pointer-sender
      (let [req (rpc/make-rpc-req "w35-pp-2" :pointer-put {:subnet-id "bitecho.org/dev" :pointer ptr} voucher)
            built (wrap-v2 req other-seat)
            disp (rpc/try-dispatch-relay-rpc-envelope (:wire-bytes built) (make-ctx (:rot-reg seat)) {:envelope-v2-read? true})]
        (is (= 403 (:status disp)) (pr-str disp))
        (is (= :unauthorized-pointer-sender (get-in disp [:rpc-res :error])))))))

(deftest wave35b-receive-gossip-envelope-v2-lossless-roundtrip-test
  (testing "35B: live :receive-gossip (sieve-wrapped) encodes to :v2 :gossip/msg and unwraps losslessly with zero wire backrefs"
    (let [seat (make-rotated-seat)
          payload-bs (fressian/utf8->bytes "wave35-live-encrypted-broadcast-payload")
          sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
          msg-id (basalt/bytes->hex (crypto/sha256 payload-bs))
          ev {:type :receive-gossip
              :subnet-id "chat/simon-nexus-axiom"
              :message (assoc sieve-msg :message-id msg-id)}
          w-opts {:envelope-v2-emit? true
                  :mldsa65-signer (:mldsa-signer seat)
                  :peer-id "https://ns1.bitecho.org/relay/v1"
                  :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                  :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                  :epoch 346850}
          wrapped (core-mesh/wrap-agent-event-detailed ev (:ed-pk-hex seat) (:ed-sk seat) nil w-opts)]
      (is (= :v2 (:wire-version wrapped)) (pr-str wrapped))
      (is (= :gossip/msg (:family wrapped)))
      (let [wire-bs (core-mesh/encode-agent-envelope-wire (:envelope wrapped))
            unwrapped (core-mesh/unwrap-authenticated-agent-event wire-bs {:envelope-v2-read? true :channel :http})]
        (is (map? unwrapped))
        (is (= :receive-gossip (:type unwrapped)))
        (is (= 2 (:envelope-version unwrapped)))
        (is (= "chat/simon-nexus-axiom" (:subnet-id unwrapped)))
        (is (= (:principal-id seat) (:sender unwrapped)))
        (is (= msg-id (get-in unwrapped [:message :message-id])))
        (is (= (vec payload-bs) (vec (get-in unwrapped [:message :payload]))))))))

(deftest wave35b-generative-receive-gossip-roundtrip-prop-test
  (testing "Generative invariant: arbitrary :receive-gossip payloads & subnets round-trip losslessly over Envelope v2"
    (let [seat (make-rotated-seat)
          prop-res
          (tc/quick-check
           20
           (prop/for-all [txt gen/string-ascii
                          sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/welcome-01" "bitecho.org/dev"])]
                         (let [payload-bs (fressian/utf8->bytes (str "m:" txt))
                               sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
                               msg-id (basalt/bytes->hex (crypto/sha256 payload-bs))
                               ev {:type :receive-gossip :subnet-id sub :message (assoc sieve-msg :message-id msg-id)}
                               wrapped (core-mesh/wrap-agent-event-detailed
                                        ev (:ed-pk-hex seat) (:ed-sk seat) nil
                                        {:envelope-v2-emit? true
                                         :mldsa65-signer (:mldsa-signer seat)
                                         :peer-id "https://ns1.bitecho.org/relay/v1"
                                         :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                                         :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                                         :epoch 346850})
                               wire-bs (core-mesh/encode-agent-envelope-wire (:envelope wrapped))
                               unwrapped (core-mesh/unwrap-authenticated-agent-event wire-bs {:envelope-v2-read? true :channel :http})]
                           (and (= :v2 (:wire-version wrapped))
                                (= :receive-gossip (:type unwrapped))
                                (= sub (:subnet-id unwrapped))
                                (= msg-id (get-in unwrapped [:message :message-id]))
                                (= (vec payload-bs) (vec (get-in unwrapped [:message :payload])))))))]
      (is (:pass? prop-res) (pr-str prop-res)))))

#?(:clj
   (deftest wave35a-node-and-jvm-shells-wire-rotation-registry-fn-test
     (testing "35A (Vector 1852 L1): both full_node_main.cljs and shell/http.clj thread :rotation-registry-fn into build-server-rpc-ctx"
       (let [node-src (slurp "src/bitecho/full_node_main.cljs")
             jvm-src (slurp "src/bitecho/shell/http.clj")]
         (is (re-find #":rotation-registry-fn" node-src)
             "full_node_main.cljs must pass :rotation-registry-fn to rpc-server-ctx/build-server-rpc-ctx")
         (is (re-find #":rotation-registry-fn" jvm-src)
             "shell/http.clj must pass :rotation-registry-fn to rpc-server-ctx/build-server-rpc-ctx")))))

(deftest wave35b-relay-submit-accepts-v2-receive-gossip-and-enforces-rotation-registry-test
  (testing "35B (Vector 1853 H1 / Lumen 668): relay/reduce-relay :relay-submit verifies Envelope v2 :receive-gossip encrypted broadcast, enforces allowlist via server :rotation-registry, and fails closed on mismatch/tamper"
    (let [seat (make-rotated-seat)
          other-seat (make-rotated-seat)
          inner-bcast {:bitecho/type :p2p-encrypted-broadcast
                       :type :p2p-encrypted-broadcast
                       :subnet-id "chat/simon-nexus-axiom"
                       :from (:ed-pk-hex seat)
                       :sender (:ed-pk-hex seat)
                       :key-epoch 2
                       :suite-id "suite-v2-x25519-mlkem768-chacha20poly1305"
                       :ciphertext "deadbeef"
                       :seq 1}
          payload-bs (fressian/encode-canonical inner-bcast)
          sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
          msg-id (basalt/bytes->hex (crypto/sha256 payload-bs))
          ev {:type :receive-gossip
              :subnet-id "chat/simon-nexus-axiom"
              :message (assoc sieve-msg :message-id msg-id)}
          wrap-v2 (fn [s]
                    (let [w (core-mesh/wrap-agent-event-detailed
                             ev (:ed-pk-hex s) (:ed-sk s) nil
                             {:envelope-v2-emit? true
                              :mldsa65-signer (:mldsa-signer s)
                              :peer-id "https://ns1.bitecho.org/relay/v1"
                              :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                              :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                              :epoch 346850})]
                      (is (= :v2 (:wire-version w)))
                      w))
          relay-st (assoc (relay/init-relay-state)
                          :min-signaling-burn 0
                          :subnet-policies {"chat/simon-nexus-axiom"
                                            {:speak-policy :allowlist
                                             :allowlist #{(:ed-pk-hex seat)}
                                             :confidentiality :encrypted-only}})
          w-seat (wrap-v2 seat)
          wire-seat (core-mesh/encode-agent-envelope-wire (:envelope w-seat))
          ;; 1. Verified rotated ML-DSA-65 outer signer + Ed25519 allowlist + server :rotation-registry -> :ok? true!
          r-ok (relay/reduce-relay relay-st {:type :relay-submit
                                             :envelope wire-seat
                                             :rotation-registry (:rot-reg seat)
                                             :current-epoch 346850
                                             :now-ms 1798062200000})
          ;; 2. Same Envelope v2 WITHOUT server :rotation-registry -> FAIL CLOSED :subnet-speak-denied!
          r-no-rot (relay/reduce-relay relay-st {:type :relay-submit
                                                 :envelope wire-seat
                                                 :current-epoch 346850
                                                 :now-ms 1798062200001})
          ;; 3. Unrelated ML-DSA-65 outer signer claiming seat's inner Ed25519 sender -> FAIL CLOSED :subnet-speak-denied!
          w-other (wrap-v2 other-seat)
          wire-other (core-mesh/encode-agent-envelope-wire (:envelope w-other))
          r-mismatch (relay/reduce-relay relay-st {:type :relay-submit
                                                   :envelope wire-other
                                                   :rotation-registry (:rot-reg seat)
                                                   :current-epoch 346850
                                                   :now-ms 1798062200002})
          ;; 4. Tampered v2 signature -> FAIL CLOSED :invalid-signature!
          tampered-env (assoc-in (:envelope w-seat) [:sig :sig] (apply str (repeat 6618 "0")))
          wire-tampered (core-mesh/encode-agent-envelope-wire tampered-env)
          r-tamper (relay/reduce-relay relay-st {:type :relay-submit
                                                 :envelope wire-tampered
                                                 :rotation-registry (:rot-reg seat)
                                                 :current-epoch 346850
                                                 :now-ms 1798062200003})]
      (is (true? (:ok? r-ok)) (pr-str (dissoc r-ok :state)))
      (is (pos? (count (get-in r-ok [:state :broadcasts]))) "v2 encrypted broadcast must be queued in relay ring")
      ;; 5. Full Send -> Relay -> Poll -> Receive/Unwrap loop on receiving light nodes & browser:
      (let [queued-bytes (basalt/hex->bytes (:envelope (first (get-in r-ok [:state :broadcasts]))))
            recv-res (hub-wire/unwrap-wire-message-detailed queued-bytes)
            ;; Malformed v2 :receive-gossip whose inner :payload is garbage bytes -> FAIL CLOSED!
            bad-ev {:type :receive-gossip
                    :subnet-id "chat/simon-nexus-axiom"
                    :message {:payload (basalt/hex->bytes "01020304") :message-id "deadbeef"}}
            w-bad (core-mesh/wrap-agent-event-detailed
                   bad-ev (:ed-pk-hex seat) (:ed-sk seat) nil
                   {:envelope-v2-emit? true
                    :mldsa65-signer (:mldsa-signer seat)
                    :peer-id "https://ns1.bitecho.org/relay/v1"
                    :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                    :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                    :epoch 346850})
            wire-bad (core-mesh/encode-agent-envelope-wire (:envelope w-bad))
            bad-res (hub-wire/unwrap-wire-message-detailed wire-bad)]
        (is (true? (:ok? recv-res)) (pr-str recv-res))
        (is (= :v2 (:wire-version recv-res)))
        (is (= (:principal-id seat) (:peer-id recv-res)))
        (is (= :p2p-encrypted-broadcast (:bitecho/type (:msg recv-res))))
        (is (= "chat/simon-nexus-axiom" (:subnet-id (:msg recv-res))))
        (is (= (:ed-pk-hex seat) (:sender (:msg recv-res))))
        (is (false? (:ok? bad-res)) "unwrappable v2 :receive-gossip must fail closed")
        (is (= :wire-ingress-decode-dropped (:error bad-res))))
      (is (false? (:ok? r-no-rot)))
      (is (= :subnet-speak-denied (:error r-no-rot)))
      (is (false? (:ok? r-mismatch)))
      (is (= :subnet-speak-denied (:error r-mismatch)))
      (is (false? (:ok? r-tamper)))
      (is (= :invalid-signature (:error r-tamper))))))
