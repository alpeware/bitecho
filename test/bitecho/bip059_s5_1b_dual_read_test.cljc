(ns bitecho.bip059-s5-1b-dual-read-test
  "Strict TDD generative and unit tests for BIP-059-S5-1b (Track 1):
   1. Overflow-safe `prescan-fressian-bounds` (`L1`: `(> clen (- len p1))`) + v1-compat
      scalar-only priority-cache pre-scanner hardening on `fressian/decode-wire-strict`.
   2. Pure dual-read inbound adapter (`env2/decode-inbound-wire-v1-or-v2`), forged
      `:dtls-attestation` stripping, polyglot rejection, pin-enforce downgrade guard,
      and `/statusz` `envelope-v2-status-summary` (`env2_tx == 0` default).
   3. Thin core dual-read adapters in `core/mesh` (`unwrap-authenticated-agent-event`)
      and `transport/rpc` (`try-dispatch-relay-rpc-envelope`) sharing v1 auth & ledgers.
   4. Rule 6 CLI flag inventory & strict parsing (`--envelope-v2-{read,emit,pin-enforce,pin-persist,unpin-epoch}`).
   5. Static acyclicity CI guard (`bip-059-s5-envelope-v2.md` §5.7): bootstrap/update/JCS
      edge namespaces have 0 transitive requires on `bitecho.rpc.{envelope-v2,pipeline,service-gateway}`."
  (:require [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fr]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [fressian.core :as fcore]))

(defn- u8-bytes
  [xs]
  #?(:clj (byte-array (map unchecked-byte xs))
     :cljs (js/Uint8Array. (clj->js xs))))

(defn- deterministic-ed25519-signer
  [seed-byte]
  (let [seed (u8-bytes (repeat 32 seed-byte))
        kp (crypto/pure-ed25519-keypair seed)
        pk-bytes (:public kp)
        pid (:principal-id (principal/derive-principal-id :ed25519 pk-bytes))]
    {:principal-id pid
     :pubkey-hex (str "302a300506032b6570032100" (str/lower-case (fr/bytes->hex pk-bytes)))
     :signer-alg :ed25519
     :signer-pk pk-bytes
     :signer-sk (:private kp)}))

(defn- deterministic-mldsa65-signer
  [seed-byte]
  (let [seed (u8-bytes (repeat 32 seed-byte))
        kp (pqc/mldsa65-keygen-deterministic seed)
        pk-bytes (:public-key kp)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk-bytes))]
    {:principal-id pid
     :pubkey-hex (str/lower-case (fr/bytes->hex pk-bytes))
     :signer-alg :mldsa65
     :signer-pk pk-bytes
     :signer-sk (:private-key kp)}))

(defn- build-signed-v2-rpc-call
  [signer {:keys [net-uri op req-id args timestamp-ms]
           :or {net-uri env2/default-net-uri
                op :chain-state
                req-id "req-s5-1b-1"
                args {:subnet "bitecho.org/dev"}
                timestamp-ms 1797910000000}}]
  (let [unsigned {:v 2
                  :t :rpc/call
                  :net net-uri
                  :id req-id
                  :to {:kind :validator :id "ns1"}
                  :from (:principal-id signer)
                  :ts-ms timestamp-ms
                  :body {:id req-id
                         :op op
                         :payload args}}
        sres (env2/sign-envelope-v2 unsigned signer)]
    (assert (:ok? sres) (str "sign-envelope-v2 failed: " (pr-str sres)))
    (:envelope sres)))

;; =============================================================================
;; 1. L1 Overflow-Safe Prescan & V1-Compat Hardening on decode-wire-strict
;; =============================================================================

(deftest prescan-l1-overflow-safe-length-bounds-test
  (testing "L1: tag-bytes / tag-string / chunked with Long/MAX_VALUE length fails closed without signed int64 overflow"
    (let [max-i64 [0x7f 0xff 0xff 0xff 0xff 0xff 0xff 0xff]
          ;; tag-bytes (215) + tag-int (248) + Long/MAX_VALUE
          bomb-bytes (u8-bytes (concat [fcore/tag-bytes fcore/tag-int] max-i64))
          ;; tag-string (227) + tag-int (248) + Long/MAX_VALUE
          bomb-str (u8-bytes (concat [fcore/tag-string fcore/tag-int] max-i64))
          ;; tag-bytes-chunk (214) + tag-int (248) + Long/MAX_VALUE
          bomb-bchunk (u8-bytes (concat [fcore/tag-bytes-chunk fcore/tag-int] max-i64))
          ;; tag-string-chunk (226) + tag-int (248) + Long/MAX_VALUE
          bomb-schunk (u8-bytes (concat [fcore/tag-string-chunk fcore/tag-int] max-i64))]
      (doseq [[label bs] [[:tag-bytes bomb-bytes]
                          [:tag-string bomb-str]
                          [:tag-bytes-chunk bomb-bchunk]
                          [:tag-string-chunk bomb-schunk]]]
        (let [res (fr/prescan-fressian-bounds bs)]
          (is (false? (:ok? res)) (str label " must fail closed"))
          (is (= :wire-truncated (:error res)) (str label " must return :wire-truncated")))))))

(deftest decode-wire-strict-v1-compat-blocks-bombs-and-keeps-v1-corpus-test
  (testing "Billion Laughs container priority-cache bomb is rejected even on v1-compat decode-wire-strict"
    ;; 205 (put-priority-cache) wrapping a 2-element list (230) of ints [1 2] -> container cached!
    (let [container-cache-bomb (u8-bytes [fcore/tag-put-priority-cache
                                          (+ fcore/tag-list-packed-length-start 2)
                                          1 2])
          scan (fr/prescan-fressian-bounds container-cache-bomb fr/default-v1-compat-decode-opts)]
      (is (false? (:ok? scan)))
      (is (= :wire-container-backref-forbidden (:error scan)))
      (is (nil? (fr/decode-wire container-cache-bomb)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                            #"wire|bounds|backref"
                            (fr/decode-wire-strict container-cache-bomb)))))

  (testing "Deep nested list (depth 200) is rejected before fcore/read (zero StackOverflowError)"
    (let [depth-bomb (u8-bytes (concat (repeat 200 (+ fcore/tag-list-packed-length-start 1)) [1]))]
      (is (nil? (fr/decode-wire depth-bomb)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                            #"wire|depth"
                            (fr/decode-wire-strict depth-bomb)))))

  (testing "Forbidden tags (tag-regex, tag-bigdec, tag-structtype) rejected on v1-compat decode-wire-strict"
    (let [regex-wire (u8-bytes [fcore/tag-regex (+ fcore/tag-string-packed-length-start 1) 97])
          bigdec-wire (u8-bytes [fcore/tag-bigdec (+ fcore/tag-bytes-packed-length-start 1) 1 0])
          struct-wire (u8-bytes [fcore/tag-structtype (+ fcore/tag-string-packed-length-start 1) 97 0])]
      (doseq [bs [regex-wire bigdec-wire struct-wire]]
        (is (nil? (fr/decode-wire bs)))
        (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                     (fr/decode-wire-strict bs))))))

  (testing "Legitimate v1 frames with repeated keyword priority-cache backrefs still decode cleanly"
    (let [v1-msg {:version 1
                  :type :rpc-req
                  :req-id "req-v1-1"
                  :op :chain-state
                  :entries (vec (for [i (range 10)] {:epoch (+ 332000 i) :hash "abcd" :ok true}))}
          wire (fr/encode-wire v1-msg)
          decoded (fr/decode-wire-strict wire)]
      (is (= v1-msg decoded)))))

(defspec ^{:doc "Property: legitimate v1 wire frames with repeated keyword cache backrefs roundtrip cleanly under v1-compat decode-wire-strict."}
  prop-v1-compat-prescan-accepts-legitimate-v1-wire-corpus 30
  (prop/for-all [ks (gen/vector (gen/elements [:epoch :seq :type :from :subnet :hash :ok :count]) 1 6)
                 vals (gen/vector (gen/one-of [gen/small-integer
                                               gen/boolean
                                               (gen/such-that #(<= (count %) 32) gen/string-alphanumeric)])
                                  1 6)
                 rows (gen/choose 1 8)]
                (let [entry (zipmap ks vals)
                      payload {:version 1 :type :gossip :items (vec (repeat rows entry))}
                      wire (fr/encode-wire payload)]
                  (= payload (fr/decode-wire-strict wire)))))

;; =============================================================================
;; 2. Pure Dual-Read Inbound Adapter & Forged DTLS Attestation Stripping
;; =============================================================================

(deftest dual-read-inbound-adapter-and-dtls-stripping-test
  (let [pqc-signer (deterministic-mldsa65-signer 42)
        ed-signer (deterministic-ed25519-signer 43)
        v2-rpc (build-signed-v2-rpc-call pqc-signer {})
        v2-bytes (fr/encode-canonical v2-rpc)
        v2-ed-rpc (build-signed-v2-rpc-call ed-signer {})
        v2-ed-bytes (fr/encode-canonical v2-ed-rpc)
        v1-msg {:version 1 :type :rpc-req :req-id "v1-r1" :op :chain-state
                :dtls-attestation {:forged true}
                :nested {"dtls_attestation" {:forged true}}}]
    (testing "Signed PQC ML-DSA-65 Envelope v2 decodes v2-natively without :v1-message projection (Axiom M4, P6-B)"
      (let [res (env2/decode-inbound-wire-v1-or-v2 v2-bytes {:net-uri env2/default-net-uri})]
        (is (true? (:ok? res)))
        (is (= 2 (:wire-version res)))
        (is (= :rpc/call (:type res)))
        (is (= (:principal-id pqc-signer) (:verified-sender res)))
        (is (not (contains? res :v1-message)))
        (is (= :rpc/call (get-in res [:envelope :t])))
        (is (= :chain-state (get-in res [:envelope :body :op])))
        (is (= "req-s5-1b-1" (get-in res [:envelope :body :id])))))

    (testing "Axiom M4: classical Ed25519 Envelope v2 fails closed by default (:allow-v0? false) unless explicitly opted in"
      (let [r-default (env2/decode-inbound-wire-v1-or-v2 v2-ed-bytes {:net-uri env2/default-net-uri})
            r-opt-in (env2/decode-inbound-wire-v1-or-v2 v2-ed-bytes {:net-uri env2/default-net-uri :allow-v0? true})]
        (is (false? (:ok? r-default)))
        (is (true? (:ok? r-opt-in)))))

    (testing "Signed Envelope v2 fails closed when :envelope-v2-read? false"
      (let [res (env2/decode-inbound-wire-v1-or-v2 v2-bytes {:envelope-v2-read? false})]
        (is (false? (:ok? res)))
        (is (= :env2-read-disabled (:error res)))
        (is (seq (:effects res)))))

    (testing "Polyglot map (:v 2 + :agent-pubkey) rejected fail-closed"
      (let [poly (assoc v2-rpc :agent-pubkey (:pubkey-hex pqc-signer))
            res (env2/decode-inbound-wire-v1-or-v2 poly {:net-uri env2/default-net-uri})]
        (is (false? (:ok? res)))
        (is (= :env2-polyglot-rejected (:error res)))))

    (testing "Gate G-A: Retired v1 agent frames fail closed with :env2-v1-wire-retired while non-agent payloads strip forged :dtls-attestation"
      (let [res-v1 (env2/decode-inbound-wire-v1-or-v2 v1-msg {})
            non-agent {:type :checkpoint-response :epoch 332100 :dtls-attestation {:forged true}
                       :nested {"dtls_attestation" {:forged true}}}
            res-na (env2/decode-inbound-wire-v1-or-v2 non-agent {})]
        (is (false? (:ok? res-v1)))
        (is (= :env2-v1-wire-retired (:error res-v1)))
        (is (true? (:ok? res-na)))
        (is (= 1 (:wire-version res-na)))
        (is (not (contains? (:v1-message res-na) :dtls-attestation)))
        (is (not (contains? (get-in res-na [:v1-message :nested]) "dtls_attestation")))))

    (testing "Vector H1: 192 KiB v1 :artifact-blob-chunk-res & 200 KiB v1 :checkpoint-response decode cleanly"
      (let [chunk-v1 {:type :artifact-blob-chunk-res
                      :cid (apply str (repeat 64 "a"))
                      :offset 0
                      :bytes (u8-bytes (repeat 196608 7))}
            snap-v1 {:type :checkpoint-response
                     :epoch 332100
                     :snapshot (u8-bytes (repeat 204800 9))}
            r-chunk (env2/decode-inbound-wire-v1-or-v2 (fr/encode-wire chunk-v1) {})
            r-snap (env2/decode-inbound-wire-v1-or-v2 (fr/encode-wire snap-v1) {})]
        (is (true? (:ok? r-chunk)))
        (is (= 1 (:wire-version r-chunk)))
        (is (= :artifact-blob-chunk-res (get-in r-chunk [:v1-message :type])))
        (is (true? (:ok? r-snap)))
        (is (= 1 (:wire-version r-snap)))
        (is (= :checkpoint-response (get-in r-snap [:v1-message :type])))))

    (testing "Lumen M3: :v 2 frame with 1200-element vector (> max-collection-len 1024) fails closed"
      (let [big-v2 (build-signed-v2-rpc-call pqc-signer {:args {:items (vec (range 1200))}})
            big-bytes (fr/encode-canonical big-v2)
            r-dual (env2/decode-wire-dual big-bytes {:allow-backrefs? true
                                                     :max-collection-len 65536
                                                     :max-nodes 131072})
            r-in (env2/decode-inbound-wire-v1-or-v2 big-bytes {:net-uri env2/default-net-uri})]
        (is (false? (:ok? r-dual)))
        (is (= :wire-collection-len-exceeded (:error r-dual)))
        (is (false? (:ok? r-in)))
        (is (= :wire-collection-len-exceeded (:error r-in)))))

    (testing "Pin-after-first-auth with alias-closure blocks authenticated v1 downgrade, ignoring spoofed unauth v1 (Lumen L4)"
      (let [alias-set #{(:principal-id pqc-signer) (:pubkey-hex pqc-signer)}
            alias-fn (fn [id] (if (contains? alias-set id) alias-set #{id}))
            pin0 (env2/init-peer-wire-caps)
            r1 (env2/decode-inbound-wire-v1-or-v2
                v2-bytes
                {:net-uri env2/default-net-uri
                 :pin-state pin0
                 :pin-enforce? true
                 :alias-fn alias-fn
                 :epoch 332100})
            pin1 (:pin-state r1)
            ;; Gate G-A: ALL v1 agent frames (unauthenticated or authenticated) fail closed with :env2-v1-wire-retired
            r-unauth (env2/decode-inbound-wire-v1-or-v2
                      {:version 1 :type :rpc-req :agent-pubkey (:pubkey-hex pqc-signer) :op :chain-state}
                      {:pin-state pin1
                       :pin-enforce? true
                       :alias-fn alias-fn
                       :epoch 332101})
            r-down (env2/decode-inbound-wire-v1-or-v2
                    {:version 1 :type :rpc-req :agent-pubkey (:pubkey-hex pqc-signer) :op :chain-state}
                    {:pin-state pin1
                     :pin-enforce? true
                     :alias-fn alias-fn
                     :v1-authenticated-sender (:pubkey-hex pqc-signer)
                     :epoch 332101})]
        (is (true? (:ok? r1)))
        (is (false? (:ok? r-unauth)))
        (is (= :env2-v1-wire-retired (:error r-unauth)))
        (is (false? (:ok? r-down)))
        (is (= :env2-v1-wire-retired (:error r-down)))
        (is (seq (:effects r-down)))))

    (testing "Gate G-A: Default status summary reports unconditional :v 2 defaults & survives malformed config (Axiom L2)"
      (let [st (env2/envelope-v2-status-summary {})
            st-bad (env2/envelope-v2-status-summary {:env2-tx "bad" :env2-rx -1})]
        (is (true? (:env2_read st)))
        (is (true? (:env2_emit st)))
        (is (true? (:env2_pin_enforce st)))
        (is (= 0 (:env2_tx st)))
        (is (= 0 (:env2_tx st-bad)))
        (is (= 0 (:env2_rx st-bad)))
        (is (not (contains? st-bad :env2_unpin_epoch)))))

    (testing "Axiom L2: v2-native agent ingress allowlists :session/msg :kind and fails closed with :diagnose"
      (let [bad-sess {:v 2
                      :t :session/msg
                      :id "sess-l2-1"
                      :net env2/default-net-uri
                      :from (:principal-id pqc-signer)
                      :to {:kind :peer :id "peer-1"}
                      :cap {:min-v 1 :max-v 2}
                      :body {:session-id "s1"
                             :counter 1
                             :ciphertext (u8-bytes [1 2 3])
                             :kind :reconfigure-membership}}
            res (core-mesh/unwrap-authenticated-agent-event-detailed (fr/encode-canonical bad-sess))]
        (is (false? (:ok? res)))
        (is (= :env2-invalid-body (:error res)))
        (is (some? (:diagnose res)))
        (is (seq (:effects res)))))))

;; =============================================================================
;; 3. Thin Core Adapters: core/mesh & transport/rpc Dual-Read
;; =============================================================================

(deftest core-mesh-and-rpc-dual-read-adapters-test
  (let [pqc-signer (deterministic-mldsa65-signer 77)
        ed-signer (deterministic-ed25519-signer 78)
        v2-rpc (build-signed-v2-rpc-call pqc-signer {:req-id "req-dual-mesh-1" :op :chain-state})
        v2-bytes (fr/encode-canonical v2-rpc)]
    (testing "core-mesh/unwrap-authenticated-agent-event accepts signed PQC v2 :rpc/call and binds verified :sender"
      (let [ev (core-mesh/unwrap-authenticated-agent-event v2-bytes)]
        (is (map? ev))
        (is (= :rpc-req (:type ev)))
        (is (= :chain-state (:op ev)))
        (is (= "req-dual-mesh-1" (:req-id ev)))
        (is (= (:principal-id pqc-signer) (:sender ev)))
        (is (= 2 (:envelope-version ev)))))

    (testing "Axiom M4: core-mesh/unwrap-authenticated-agent-event rejects Ed25519 v2 by default"
      (let [ed-v2 (fr/encode-canonical (build-signed-v2-rpc-call ed-signer {}))]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event ed-v2)))
        (is (map? (core-mesh/unwrap-authenticated-agent-event ed-v2 {:allow-v0? true})))))

    (testing "Lumen H2: core-mesh/unwrap-authenticated-agent-event enforces allowed-agent-events on v2"
      (let [rec-v2 {:v 2
                    :t :record/put
                    :net env2/default-net-uri
                    :id "rec-1"
                    :to {:kind :validator :id "ns1"}
                    :from (:principal-id pqc-signer)
                    :body {:subnet "bitecho.org/dev"
                           :path "a/b"
                           :seq 1
                           :target-cid (apply str (repeat 64 "a"))}}
            signed-rec (:envelope (env2/sign-envelope-v2 rec-v2 pqc-signer))]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event (fr/encode-canonical signed-rec))))))

    (testing "core-mesh/unwrap-authenticated-agent-event rejects v2 when :envelope-v2-read? false"
      (is (nil? (core-mesh/unwrap-authenticated-agent-event v2-bytes {:envelope-v2-read? false}))))

    (testing "core-mesh/unwrap-authenticated-agent-event rejects polyglot map (:v 2 + :agent-pubkey)"
      (is (nil? (core-mesh/unwrap-authenticated-agent-event
                 (assoc v2-rpc :agent-pubkey (:pubkey-hex pqc-signer))))))

    (testing "rpc/try-dispatch-relay-rpc-envelope dispatches signed PQC v2 :rpc/call through shared :http handler"
      (let [seen-sender (atom nil)
            rpc-ctx {:handlers {:chain-state (fn [_payload auth-ctx]
                                               (reset! seen-sender (:sender auth-ctx))
                                               {:ok? true :data {:finalized-epoch 332100}})}}
            res (rpc/try-dispatch-relay-rpc-envelope v2-bytes rpc-ctx)]
        (is (true? (:handled? res)))
        (is (false? (:replicate? res)))
        (is (= 200 (:status res)))
        (is (= (:principal-id pqc-signer) (:sender res)))
        (is (= (:principal-id pqc-signer) @seen-sender))
        (is (= 332100 (get-in res [:rpc-res :data :finalized-epoch])))))

    (testing "Vector M1: relay rejects v2 :rpc/call with wrong :net, Fressian backrefs, or E2EE-only :sci-eval on :http"
      (let [handler-ctx {:handlers {:chain-state (fn [_ _] {:ok? true :data {}})
                                    :sci-eval (fn [_ _] {:ok? true :data {}})}}
            wrong-net-v2 (build-signed-v2-rpc-call pqc-signer {:net-uri "evil-other-network.org"})
            sci-v2 (build-signed-v2-rpc-call pqc-signer {:op :sci-eval})
            r-wrong-net (rpc/try-dispatch-relay-rpc-envelope (fr/encode-canonical wrong-net-v2) handler-ctx)
            r-sci-http (rpc/try-dispatch-relay-rpc-envelope (fr/encode-canonical sci-v2) handler-ctx)]
        (is (false? (:handled? r-wrong-net)))
        (is (false? (:handled? r-sci-http)))
        ;; Standard Fressian write emits priority-cache backrefs (205); relay MUST reject non-canonical v2 bytes!
        #?(:clj
           (let [with-backrefs (fr/write-standard-fressian (fr/normalize-for-wire v2-rpc))
                 r-br (rpc/try-dispatch-relay-rpc-envelope with-backrefs handler-ctx)]
             (is (false? (:handled? r-br)))))))

    (testing "rpc/try-dispatch-relay-rpc-envelope fails closed on tampered v2 :rpc/call"
      (let [tampered (assoc-in v2-rpc [:body :payload :subnet] "evil.subnet")
            res (rpc/try-dispatch-relay-rpc-envelope (fr/encode-canonical tampered)
                                                     {:handlers {:chain-state (fn [_ _] {:ok? true :data {}})}})]
        (is (false? (:handled? res)))))))

;; =============================================================================
;; 4. Rule 6 CLI Flag Registration & Strict Parsing
;; =============================================================================

(deftest envelope-v2-cli-flags-inventory-and-strict-parsing-test
  (let [s5-flags ["--envelope-v2-read"
                  "--envelope-v2-pin-enforce"]
        reg-map (into {} (map (juxt :flag identity) flags/flag-registry))
        known-set (set cli/known-command-flags)]
    (testing "Active S5 flags registered in flags/flag-registry & cli/known-command-flags; --envelope-v2-emit & --envelope-v2-unpin-epoch hard-deleted; --envelope-v2-pin-persist deprecated no-op"
      (doseq [f s5-flags]
        (is (contains? reg-map f) (str "Missing from flags/flag-registry: " f))
        (is (true? (:security-relevant? (get reg-map f))) (str f " must be :security-relevant? true"))
        (is (contains? known-set f) (str "Missing from cli/known-command-flags: " f)))
      (is (not (contains? reg-map "--envelope-v2-emit")))
      (is (not (contains? known-set "--envelope-v2-emit")))
      (is (not (contains? reg-map "--envelope-v2-unpin-epoch")))
      (is (not (contains? known-set "--envelope-v2-unpin-epoch")))
      (is (contains? known-set "--envelope-v2-pin-persist")))

    (testing "Gate G-A / N4: Defaults unconditionally enable :v 2 (read=true, emit=true, pin-enforce=true)"
      (let [d (flags/parse-envelope-v2-flags [])]
        (is (true? (:ok? d)))
        (is (true? (:envelope-v2-read? d)))
        (is (true? (:envelope-v2-emit? d)))
        (is (true? (:envelope-v2-pin-enforce? d)))))

    (testing "Explicit overrides and light-args/parse-light-node-args integration (including deprecated --envelope-v2-pin-persist=true no-op)"
      (let [p (light-args/parse-light-node-args
               ["serve" "--envelope-v2-read=false"
                "--envelope-v2-pin-enforce=false" "--envelope-v2-pin-persist=true"]
               {:getenv-fn (constantly nil) :default-bootstrap "https://bitecho.org/devnet/bootstrap.txt"})]
        (is (false? (:envelope-v2-read? p)))
        (is (true? (:envelope-v2-emit? p)))
        (is (false? (:envelope-v2-pin-enforce? p)))))

    (testing "Retired --envelope-v2-emit and malformed flag values fail closed (N4 + Vector M2 + Lumen M2b)"
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-emit=false"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-emit=yes"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-read" "fasle"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-read" "0"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-pin-enforce" "no"]))))
      (let [bad2 (light-args/parse-light-node-args
                  ["serve" "--envelope-v2-read" "fasle"]
                  {:getenv-fn (constantly nil) :default-bootstrap "https://bitecho.org/devnet/bootstrap.txt"})]
        (is (= :invalid-cli-flags (:mode bad2)))
        (is (map? (:cli-flag-error bad2)))))))

(defspec ^{:doc "Property: parse-envelope-v2-flags faithfully roundtrips active S5 CLI flags and tolerates deprecated --envelope-v2-pin-persist."}
  prop-envelope-v2-flags-roundtrip 30
  (prop/for-all [r? gen/boolean
                 pe? gen/boolean
                 pp? gen/boolean]
                (let [argv [(str "--envelope-v2-read=" r?)
                            (str "--envelope-v2-pin-enforce=" pe?)
                            (str "--envelope-v2-pin-persist=" pp?)]
                      res (flags/parse-envelope-v2-flags argv)]
                  (and (:ok? res)
                       (= r? (:envelope-v2-read? res))
                       (true? (:envelope-v2-emit? res))
                       (= pe? (:envelope-v2-pin-enforce? res))))))

;; =============================================================================
;; 5. Static Acyclicity CI Guard (bip-059-s5-envelope-v2.md §5.7)
;; =============================================================================

#?(:clj
   (defn- extract-ns-requires
     [file]
     (try
       (let [form (binding [*read-eval* false]
                    (read {:eof nil :read-cond :preserve}
                          (java.io.PushbackReader. (io/reader file))))]
         (when (and (list? form) (= 'ns (first form)))
           (let [ns-sym (second form)
                 req-syms (atom #{})
                 walk (fn walk [x]
                        (cond
                          (and (sequential? x) (= :require (first x)))
                          (doseq [item (rest x)]
                            (cond
                              (symbol? item) (swap! req-syms conj item)
                              (and (sequential? item) (symbol? (first item)))
                              (swap! req-syms conj (first item))))
                          (instance? clojure.lang.ReaderConditional x)
                          (doseq [v (take-nth 2 (rest (:form x)))] (walk v))
                          (sequential? x)
                          (doseq [el x] (walk el))))]
             (walk (drop 2 form))
             [ns-sym @req-syms])))
       (catch Exception _ nil))))

#?(:clj
   (deftest static-bootstrap-edge-acyclicity-ci-guard-test
     (testing "BIP-059-S5 §5.7: JCS/bootstrap/update edge has 0 transitive requires on rpc.{envelope-v2,pipeline,service-gateway}"
       (let [src-files (->> (file-seq (io/file "src"))
                            (filter #(.isFile ^java.io.File %))
                            (filter #(or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                         (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                         (str/ends-with? (.getName ^java.io.File %) ".cljs"))))
             graph (into {} (keep extract-ns-requires src-files))
             forbidden #{'bitecho.rpc.envelope-v2
                         'bitecho.rpc.pipeline
                         'bitecho.rpc.service-gateway}
             transitive (fn [root]
                          (loop [q [root] seen #{root}]
                            (if (empty? q)
                              seen
                              (let [cur (peek q)
                                    nxt (remove seen (get graph cur #{}))]
                                (recur (into (pop q) nxt) (into seen nxt))))))]
         (doseq [edge-ns ['bitecho.storage.chunk-constants
                          'bitecho.storage.app-release
                          'bitecho.shell.discovery]]
           (let [deps (transitive edge-ns)
                 bad (filter forbidden deps)]
             (is (contains? graph edge-ns) (str "Expected namespace in src graph: " edge-ns))
             (is (empty? bad)
                 (str edge-ns " must NEVER transitively require " forbidden ", found: " (vec bad)))))))))

;; =============================================================================
;; 6. S5-1b Carry-Over Hygiene (L1 single-pass mesh unwrap & L2 pre-decoded bounds)
;; =============================================================================

(deftest s5-1b-hygiene-l2-predecoded-map-bounds-test
  (testing "Axiom 2880 L2 / Prism 155 L2: pre-decoded :v 2 maps enforce strict iterative depth, collection-len, nodes, and payload-bytes bounds"
    (let [mldsa (deterministic-mldsa65-signer 51)
          deep-payload (reduce (fn [acc _] {:nest acc}) {:leaf 1} (range 40))
          deep-env (build-signed-v2-rpc-call mldsa {:args deep-payload})
          deep-res (env2/decode-inbound-wire-v1-or-v2 deep-env {:envelope-v2-read? true
                                                                :net-uri env2/default-net-uri})
          wide-payload {:items (vec (range 1050))}
          wide-env (build-signed-v2-rpc-call mldsa {:args wide-payload})
          wide-res (env2/decode-inbound-wire-v1-or-v2 wide-env {:envelope-v2-read? true
                                                                :net-uri env2/default-net-uri})
          big-str (apply str (repeat 70000 "a"))
          big-env (build-signed-v2-rpc-call mldsa {:args {:blob big-str}})
          big-res (env2/decode-inbound-wire-v1-or-v2 big-env {:envelope-v2-read? true
                                                              :net-uri env2/default-net-uri})
          valid-env (build-signed-v2-rpc-call mldsa {:args {:ok true}})
          valid-res (env2/decode-inbound-wire-v1-or-v2 valid-env {:envelope-v2-read? true
                                                                  :net-uri env2/default-net-uri})]
      (is (false? (:ok? deep-res)))
      (is (= :wire-bounds-exceeded (:error deep-res)))
      (is (false? (:ok? wide-res)))
      (is (= :wire-bounds-exceeded (:error wide-res)))
      (is (false? (:ok? big-res)))
      (is (= :wire-bounds-exceeded (:error big-res)))
      (is (true? (:ok? valid-res)))
      (is (= 2 (:wire-version valid-res))))))

#?(:clj
   (deftest s5-1b-hygiene-l1-single-pass-mesh-unwrap-test
     (testing "Lumen 444 L1 / Axiom 2880 L1: unwrap-authenticated-agent-event does NOT invoke unbounded fressian/decode-wire before decode-inbound-wire-v1-or-v2"
       (let [mldsa (deterministic-mldsa65-signer 52)
             env (build-signed-v2-rpc-call mldsa {:op :chain-state :args {:subnet "bitecho.org/dev"}})
             raw-bytes (fr/encode-canonical env)
             unbounded-calls (atom 0)
             orig-decode fr/decode-wire]
         (with-redefs [fr/decode-wire (fn [& args]
                                        (swap! unbounded-calls inc)
                                        (apply orig-decode args))]
           (let [ev (core-mesh/unwrap-authenticated-agent-event raw-bytes {:envelope-v2-read? true
                                                                           :net-uri env2/default-net-uri})]
             (is (map? ev))
             (is (= 2 (:envelope-version ev)))
             (is (= :rpc-req (:type ev)))
             (is (zero? @unbounded-calls)
                 "unwrap-authenticated-agent-event must decode raw bytes in a single bounded pass via decode-inbound-wire-v1-or-v2 without calling unbounded fressian/decode-wire")))))))
