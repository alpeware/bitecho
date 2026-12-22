(ns bitecho.bip-unified-storage-rpc-phase2-pr3-test
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3 — Strict TDD (Rules 1, 2, 5):
   1. Axiom L1/L2 hardening: `extract-quorum-signers-for-pointer` reuses canonical
      `data/match-path-pattern`, unions all matching ACL rules (no first-match shadowing),
      supports `:signers`, `:pubkeys`, `:pubkey`, `<pubkey>` owner extraction, and `:signers-path`.
   2. Axiom L3 hardening: Metering check vs commit (`:commit? false` on check; commit only after
      submit succeeds) + remaining voucher balance (`max 0 (- cap spent)`).
   3. Client cutover (`bitecho.shell.light-node-shared`):
      - Pure `split-bytes-into-rpc-chunks` (every chunk <= 192 KiB, exact reassembly & CID match).
      - Pure `build-signed-storage-rpc-envelope` (fail-closed validation + signed binary Fressian).
      - Wire-first `execute-storage-rpc-wire-first!` (`:wire` zero-HTTP -> `:http` `/relay/v1/send`
        transparent fallback with counted `:rpc-http-fallback` diagnostic; `--relay-only` direct HTTP)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.shell.light-node-shared :as shared]
            [bitecho.transport.rpc :as rpc]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- gen-kp []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- make-bytes
  [n fill-byte]
  #?(:clj (let [arr (byte-array n)]
            (dotimes [i n]
              (aset-byte arr i (unchecked-byte (mod (+ fill-byte i) 256))))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (dotimes [i n]
               (aset arr i (bit-and (+ fill-byte i) 0xff)))
             arr)))

(defn- concat-byte-arrays
  [chunks]
  #?(:clj (let [total (reduce + 0 (map #(alength ^bytes %) chunks))
                out (byte-array total)]
            (loop [cs chunks off 0]
              (if-let [^bytes c (first cs)]
                (do
                  (System/arraycopy c 0 out off (alength c))
                  (recur (rest cs) (+ off (alength c))))
                out)))
     :cljs (let [total (reduce + 0 (map #(.-length %) chunks))
                 out (js/Uint8Array. total)]
             (loop [cs chunks off 0]
               (if-let [c (first cs)]
                 (do
                   (.set out c off)
                   (recur (rest cs) (+ off (.-length c))))
                 out)))))

(defn- bytes-equal?
  [a b]
  (= (basalt/bytes->hex a) (basalt/bytes->hex b)))

;; =============================================================================
;; 1. Axiom L1/L2: Canonical match-path-pattern + Union ACL + :pubkeys/:signers-path
;; =============================================================================

(deftest axiom-l1-l2-extract-quorum-signers-hardening-test
  (testing "unions all matching ACL rules, handles :pubkeys, :signers-path, <pubkey> owner, and canonical match-path-pattern"
    (let [owner-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          policy {:subnet/path-acl
                  [{:pattern "config/devnet/*"
                    :principal {:type :quorum :pubkeys #{"pk-a" "pk-b"}}}
                   {:pattern "config/devnet/active.edn"
                    :principal {:type :quorum :signers #{"pk-c"}}}
                   {:pattern "dns/NS/inc.ingress"
                    :principal {:type :quorum :signers-path "circles/inc/signers"}}
                   {:pattern "head/<pubkey>/*"
                    :principal {:type :self-path-owner}}
                   {:pattern "foo*"
                    :principal {:type :allowlist :signers #{"should-not-match-bare-wildcard"}}}]}
          opts {:signers-by-path {"circles/inc/signers" {:signers #{"inc-1" "inc-2"} :threshold 2}}}
          opts-bare {:signers-by-path {"circles/inc/signers" #{"inc-1" "inc-2"}}}]
      ;; Union across non-shadowed matching rules + :pubkeys support
      (is (= #{"pk-a" "pk-b" "pk-c"}
             (rpc/extract-quorum-signers-for-pointer
              policy {:pointer/path "config/devnet/active.edn"} opts)))
      ;; :signers-path resolution: exact subnet/resolve-circle-signers-map {:signers #{...} :threshold n} shape AND bare set
      (is (= #{"inc-1" "inc-2"}
             (rpc/extract-quorum-signers-for-pointer
              policy {:pointer/path "dns/NS/inc.ingress"} opts)))
      (is (= #{"inc-1" "inc-2"}
             (rpc/extract-quorum-signers-for-pointer
              policy {:pointer/path "dns/NS/inc.ingress"} opts-bare)))
      ;; <pubkey> owner extraction via canonical data/match-path-pattern
      (is (= #{owner-pk}
             (rpc/extract-quorum-signers-for-pointer
              policy {:pointer/path (str "head/" owner-pk "/latest")} opts)))
      ;; Canonical match-path-pattern does NOT treat bare "foo*" as prefix wildcard
      (is (empty? (rpc/extract-quorum-signers-for-pointer
                   policy {:pointer/path "foobar"} opts))))))

;; =============================================================================
;; 2. Axiom L3: Metering Check-Before-Submit & Remaining Voucher Balance
;; =============================================================================

(deftest axiom-l3-metering-check-vs-commit-and-remaining-balance-test
  (testing ":commit? false checks metering without consuming dedupe slot on failed submit"
    (let [policy {:metering-mode :enforce :write-ech-per-kib 5}
          evt {:op :blob-put-chunk
               :sender "sender-1"
               :cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
               :bytes-count 2048
               :voucher-balance (rpc/remaining-voucher-balance {:cap 15 :spent 5})}
          st0 (rpc/init-storage-metering-state)
          [st-checked r-chk] (rpc/reduce-storage-rpc-metering st0 evt (assoc policy :commit? false))
          ;; Suppose submit-event! failed -> st-checked must NOT have recorded the dedupe key!
          [st-committed r-com] (rpc/reduce-storage-rpc-metering st-checked evt (assoc policy :commit? true))
          [_ r-retry] (rpc/reduce-storage-rpc-metering st-committed (assoc evt :voucher-balance 0) policy)]
      (is (= 10 (rpc/remaining-voucher-balance {:cap 15 :spent 5})))
      (is (= 0 (rpc/remaining-voucher-balance {:cap 10 :spent 15})))
      ;; Axiom PR3 L2: non-integer / string cap or spent fails closed to 0 without throwing
      (is (= 0 (rpc/remaining-voucher-balance {:cap "100" :spent 0})))
      (is (= 0 (rpc/remaining-voucher-balance {:cap 100 :spent "5"})))
      (is (= 0 (rpc/remaining-voucher-balance {:cap 100 :spent 5} "2")))
      (is (= 0 (rpc/remaining-voucher-balance nil)))
      (is (true? (:ok? r-chk)))
      (is (empty? (:seen-keys st-checked)))
      (is (true? (:ok? r-com)))
      (is (= 10 (:charged-ech r-com)))
      (is (true? (:idempotent-hit? r-retry)))
      (is (= 0 (:charged-ech r-retry))))))

;; =============================================================================
;; 3. Client Cutover: Pure 192 KiB Chunking & Wire-First Storage RPC Execution
;; =============================================================================

(deftest split-bytes-into-rpc-chunks-prop-test
  (testing "Generative: split-bytes-into-rpc-chunks produces <= 192 KiB chunks with exact SHA-256 CIDs and lossless reassembly"
    (let [res (tc/quick-check
               20
               (prop/for-all
                [sz (gen/elements [1 128 4096 196608 196609 400000])
                 fill (gen/choose 0 255)]
                (let [orig (make-bytes sz fill)
                      chunks (shared/split-bytes-into-rpc-chunks orig)
                      reassembled (concat-byte-arrays (mapv :bytes chunks))]
                  (and (pos? (count chunks))
                       (every? (fn [c]
                                 (and (<= (:size-bytes c) rpc/max-blob-chunk-bytes)
                                      (= (:cid c) (crypto/sha256-hex (:bytes c)))))
                               chunks)
                       (bytes-equal? orig reassembled)))))]
      (is (:pass? res) (pr-str res)))))

(deftest execute-storage-rpc-wire-first-and-http-fallback-test
  (testing "wire open executes :blob-put-chunk over :wire with 0 HTTP calls and 0 fallback diagnostics"
    (let [agent (gen-kp)
          st (atom {:diagnostics {}})
          chunk (make-bytes 1024 7)
          cid (crypto/sha256-hex chunk)
          req (rpc/make-rpc-req "w-1" :blob-put-chunk {:cid cid :bytes chunk})
          http-calls (atom 0)
          wire-calls (atom 0)
          result (atom nil)
          io {:send-wire-rpc!
              (fn [signed-bytes _rpc-req cb]
                (swap! wire-calls inc)
                ;; Server-side verification via try-dispatch-relay-rpc-envelope
                (let [out (rpc/try-dispatch-relay-rpc-envelope
                           signed-bytes
                           {:blob-put-chunk-fn (fn [p auth]
                                                 {:ok? true
                                                  :data {:cid (:cid p)
                                                         :stored? true
                                                         :sender (:sender auth)}})}
                           {})]
                  (cb {:ok? true :rpc-res (:rpc-res out)})))
              :send-http-rpc!
              (fn [_url _signed-bytes _rpc-req cb]
                (swap! http-calls inc)
                (cb {:ok? false :error :should-not-call-http}))}]
      (shared/execute-storage-rpc-wire-first!
       st req
       {:pubkey-hex (:pubkey-hex agent)
        :privkey-bytes (:privkey-bytes agent)
        :wire-available? true
        :http-url "https://ns1.bitecho.org"}
       io
       #(reset! result %))
      (is (true? (:ok? @result)))
      (is (= :wire (:transport @result)))
      (is (false? (:fallback? @result)))
      (is (= 1 @wire-calls))
      (is (= 0 @http-calls))
      (is (= cid (get-in @result [:data :cid])))
      (is (= (:pubkey-hex agent) (get-in @result [:data :sender])))
      (is (nil? (get-in @st [:diagnostics :rpc-http-fallback])))))

  (testing "wire failure falls back transparently to HTTP POST /relay/v1/send with counted :rpc-http-fallback diagnostic"
    (let [agent (gen-kp)
          st (atom {:diagnostics {}})
          chunk (make-bytes 512 9)
          cid (crypto/sha256-hex chunk)
          req (rpc/make-rpc-req "f-1" :blob-put-chunk {:cid cid :bytes chunk})
          result (atom nil)
          io {:send-wire-rpc!
              (fn [_signed-bytes _rpc-req cb]
                (cb {:ok? false :error :wire-disconnected}))
              :send-http-rpc!
              (fn [url signed-bytes _rpc-req cb]
                (let [out (rpc/try-dispatch-relay-rpc-envelope
                           signed-bytes
                           {:blob-put-chunk-fn (fn [p auth]
                                                 {:ok? true
                                                  :data {:cid (:cid p)
                                                         :url url
                                                         :sender (:sender auth)}})}
                           {})]
                  (cb {:ok? true :rpc-res (:rpc-res out)})))}]
      (shared/execute-storage-rpc-wire-first!
       st req
       {:pubkey-hex (:pubkey-hex agent)
        :privkey-bytes (:privkey-bytes agent)
        :wire-available? true
        :http-url "https://ns1.bitecho.org"}
       io
       #(reset! result %))
      (is (true? (:ok? @result)))
      (is (= :http (:transport @result)))
      (is (true? (:fallback? @result)))
      (is (= cid (get-in @result [:data :cid])))
      (is (= (:pubkey-hex agent) (get-in @result [:data :sender])))
      (is (= 1 (get-in @st [:diagnostics :rpc-http-fallback]))))))

#?(:clj
   (deftest axiom-pr3-m2-l1-shell-wiring-audit-test
     (testing "both JVM http.clj and Node.js full_node_main.cljs delegate to server_ctx.cljc wiring resolve-circle-signers-map (zero raw :cap metering)"
       (let [http-src (slurp "src/bitecho/shell/http.clj")
             node-src (slurp "src/bitecho/full_node_main.cljs")
             ctx-src (slurp "src/bitecho/rpc/server_ctx.cljc")]
         (is (.contains http-src "rpc-server-ctx/build-server-rpc-ctx"))
         (is (.contains node-src "rpc-server-ctx/build-server-rpc-ctx"))
         (is (.contains ctx-src "subnet/resolve-circle-signers-map"))
         (is (not (.contains http-src "(get-in auth-ctx [:voucher :cap])")))
         (is (not (.contains node-src "(get-in auth-ctx [:voucher :cap])")))
         (is (not (.contains ctx-src "(get-in auth-ctx [:voucher :cap])")))))))
