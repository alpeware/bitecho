(ns bitecho.bip-unified-storage-rpc-phase2-pr1-test
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 1 — Strict TDD (Rules 1, 2, 5):
   Pure Sans-IO invariants for transport-agnostic signed storage RPC & ECH metering,
   incorporating all 3/3 Circle Consent amendments (Vector 887, Axiom 2335, Lumen 723):
   1. Stateless <= 192 KiB chunk-CID `:blob-put-chunk` (SHA-256(:bytes) == :cid, zero partial reassembly)
      plus `:blob-put` n+1 compatibility alias (Axiom D).
   2. Encoded binary Fressian envelope <= 256 KiB SCTP MTU test for full 192 KiB `:blob-put-chunk` (Axiom Q1).
   3. Verified sender binding in `dispatch-rpc-request` (fail-closed `:rpc-unverified-sender`) (Axiom E).
   4. Multisig-compatible `:pointer-put` sender authorization (single authority OR ACL quorum signer) (Axiom A).
   5. Idempotent storage RPC metering reducer (`sender + cid` dedupe, shadow mode with zero voucher secrets) (Axiom C).
   6. Strict read-only public-web HTTP allowlist with clean-path normalization & public CID transitive closure (Axiom Q2)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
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
            (when (pos? n)
              (java.util.Arrays/fill arr (unchecked-byte fill-byte)))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (.fill arr (bit-and fill-byte 0xff))
             arr)))

(defn- bytes-len
  [b]
  #?(:clj (alength ^bytes b)
     :cljs (.-length b)))

(defn- sha256-bytes-hex
  [b]
  (crypto/sha256-hex b))

;; =============================================================================
;; 1. Stateless <= 192 KiB Chunk-CID `:blob-put-chunk` + `:blob-put` Alias (Vector + Axiom B/D)
;; =============================================================================

(deftest stateless-blob-put-chunk-validation-prop-test
  (testing "supported-rpc-ops keeps :blob-put alias alongside :blob-put-chunk and matches 192 KiB constant"
    (is (contains? rpc/supported-rpc-ops :blob-put))
    (is (contains? rpc/supported-rpc-ops :blob-put-chunk))
    (is (= 196608 chunk-const/max-rpc-storage-chunk-bytes))
    (is (= chunk-const/max-rpc-storage-chunk-bytes rpc/max-blob-chunk-bytes)))

  (testing "valid 1B..192 KiB chunks with matching SHA-256 :cid pass stateless validation"
    (let [res (tc/quick-check
               25
               (prop/for-all
                [sz (gen/elements [1 64 1024 65536 131072 rpc/max-blob-chunk-bytes])
                 fill (gen/choose 0 255)]
                (let [b (make-bytes sz fill)
                      cid (sha256-bytes-hex b)
                      req (rpc/make-rpc-req (str "put-" sz) :blob-put-chunk {:cid cid :bytes b})
                      v (rpc/validate-rpc-req req)]
                  (true? (:ok? v)))))]
      (is (:pass? res) (pr-str res))))

  (testing "oversized (> 192 KiB), tampered-CID, empty, or non-byte :blob-put-chunk fail closed with :diagnose"
    (let [over-b (make-bytes (inc rpc/max-blob-chunk-bytes) 7)
          over-req (rpc/make-rpc-req "over-1" :blob-put-chunk
                                     {:cid (sha256-bytes-hex over-b) :bytes over-b})
          over-res (rpc/validate-rpc-req over-req)

          good-b (make-bytes 128 42)
          bad-cid (sha256-bytes-hex (make-bytes 128 43))
          mismatch-req (rpc/make-rpc-req "mis-1" :blob-put-chunk
                                         {:cid bad-cid :bytes good-b})
          mismatch-res (rpc/validate-rpc-req mismatch-req)

          empty-b (make-bytes 0 0)
          empty-req (rpc/make-rpc-req "emp-1" :blob-put-chunk
                                      {:cid (sha256-bytes-hex empty-b) :bytes empty-b})
          empty-res (rpc/validate-rpc-req empty-req)

          str-req (rpc/make-rpc-req "str-1" :blob-put-chunk
                                    {:cid (sha256-bytes-hex good-b) :bytes "not-bytes"})
          str-res (rpc/validate-rpc-req str-req)]
      (is (false? (:ok? over-res)))
      (is (= :chunk-length-exceeds-mtu (:error over-res)))
      (is (= :fx/diagnose (get-in over-res [:diagnose :fx/type])))

      (is (false? (:ok? mismatch-res)))
      (is (= :chunk-cid-mismatch (:error mismatch-res)))
      (is (= :fx/diagnose (get-in mismatch-res [:diagnose :fx/type])))

      (is (false? (:ok? empty-res)))
      (is (= :invalid-chunk-bytes (:error empty-res)))
      (is (= :fx/diagnose (get-in empty-res [:diagnose :fx/type])))

      (is (false? (:ok? str-res)))
      (is (= :invalid-chunk-bytes (:error str-res)))
      (is (= :fx/diagnose (get-in str-res [:diagnose :fx/type]))))))

;; =============================================================================
;; 2. Encoded Binary Fressian Envelope <= 256 KiB SCTP MTU Test (Axiom Q1)
;; =============================================================================

(deftest encoded-fressian-envelope-192k-sctp-mtu-test
  (testing "Full 192 KiB binary :blob-put-chunk inside signed outer Fressian envelope stays <= 256 KiB SCTP limit"
    (let [agent (gen-kp)
          chunk-192k (make-bytes rpc/max-blob-chunk-bytes 0xab)
          cid (sha256-bytes-hex chunk-192k)
          req (rpc/make-rpc-req "sctp-192k-1" :blob-put-chunk
                                {:cid cid
                                 :bytes chunk-192k
                                 :media-type "application/octet-stream"})
          signer (env2-h/signer-for-key (:privkey-bytes agent))
          env (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent) nil {:mldsa65-signer signer})
          encoded (core-mesh/encode-agent-envelope-wire env)
          sctp-limit 262144
          seen-auth (atom nil)
          out (rpc/try-dispatch-relay-rpc-envelope
               encoded
               {:blob-put-chunk-fn (fn [payload auth-ctx]
                                     (reset! seen-auth auth-ctx)
                                     {:ok? true
                                      :data {:cid (:cid payload)
                                             :stored? true
                                             :bytes-received (bytes-len (:bytes payload))}})}
               {})]
      (is (<= (bytes-len encoded) sctp-limit)
          (str "Encoded 192 KiB Fressian envelope exceeded 256 KiB SCTP limit: " (bytes-len encoded)))
      (is (true? (:handled? out)))
      (is (= 200 (:status out)))
      (is (true? (get-in out [:rpc-res :ok?])))
      (is (= cid (get-in out [:rpc-res :data :cid])))
      (is (= rpc/max-blob-chunk-bytes (get-in out [:rpc-res :data :bytes-received])))
      (is (= (:principal-id signer) (:sender @seen-auth)))
      (is (= :http (:transport @seen-auth))))))

;; =============================================================================
;; 3. Verified Sender Binding in `dispatch-rpc-request` (Axiom E)
;; =============================================================================

(deftest verified-sender-binding-dispatch-test
  (testing "mutating storage ops fail closed with :rpc-unverified-sender when verified sender is missing"
    (let [chunk (make-bytes 64 5)
          cid (sha256-bytes-hex chunk)
          req-put (rpc/make-rpc-req "s1" :blob-put-chunk {:cid cid :bytes chunk :sender "spoofed-in-payload"})
          req-ptr (rpc/make-rpc-req "s2" :pointer-put {:pointer {:pointer/subnet "bitecho.org/dev"
                                                                 :pointer/path "a/b"
                                                                 :pointer/seq 1}})
          ctx {:require-verified-sender? true
               :handlers {:blob-put-chunk (fn [_ _] {:ok? true :data {}})
                          :pointer-put (fn [_ _] {:ok? true :data {}})}}
          res-put (rpc/dispatch-rpc-request :wire req-put ctx)
          res-ptr (rpc/dispatch-rpc-request :http req-ptr ctx)]
      (is (false? (:ok? res-put)))
      (is (= :rpc-unverified-sender (:error res-put)))
      (is (= :fx/diagnose (get-in res-put [:diagnose :fx/type])))
      (is (false? (:ok? res-ptr)))
      (is (= :rpc-unverified-sender (:error res-ptr)))
      (is (= :fx/diagnose (get-in res-ptr [:diagnose :fx/type])))))

  (testing "verified outer sender context is delivered to 2-arity handlers and ignores spoofed payload :sender"
    (let [chunk (make-bytes 32 9)
          cid (sha256-bytes-hex chunk)
          req (rpc/make-rpc-req "s3" :blob-put-chunk {:cid cid :bytes chunk :sender "spoofed"})
          captured (atom nil)
          ctx {:require-verified-sender? true
               :verified-sender "verified-pubkey-hex"
               :verified-principal-id "echp1verified"
               :now-ms 1700000000000
               :handlers {:blob-put-chunk (fn [p auth]
                                            (reset! captured {:payload p :auth auth})
                                            {:ok? true :data {:cid (:cid p)}})}}
          res (rpc/dispatch-rpc-request :wire req ctx)]
      (is (true? (:ok? res)))
      (is (= "verified-pubkey-hex" (get-in @captured [:auth :sender])))
      (is (= "echp1verified" (get-in @captured [:auth :principal-id])))
      (is (= :wire (get-in @captured [:auth :transport])))
      (is (= 1700000000000 (get-in @captured [:auth :now-ms])))))

  (testing "legacy 1-arity handlers remain backward-compatible"
    (let [req (rpc/make-rpc-req "s4" :chain-state {})
          res (rpc/dispatch-rpc-request :wire req {:handlers {:chain-state (fn [_p] {:ok? true :data {:epoch 1}})}})]
      (is (true? (:ok? res)))
      (is (= 1 (get-in res [:data :epoch]))))))

;; =============================================================================
;; 4. Multisig-Compatible `:pointer-put` Sender Authorization (Axiom A)
;; =============================================================================

(deftest pointer-sender-authorization-multisig-test
  (let [auth-pk (apply str (repeat 64 "a"))
        other-pk (apply str (repeat 64 "d"))
        nexus-pk (apply str (repeat 64 "1"))
        vector-pk (apply str (repeat 64 "2"))
        axiom-pk (apply str (repeat 64 "3"))
        attacker-pk (apply str (repeat 64 "9"))
        ms-root-pk (apply str (repeat 64 "f"))]
    (testing "single-authority pointers authorize exact canonical principal match and reject spoofers / non-principals"
      (let [ptr {:pointer/authority (str/upper-case auth-pk)
                 :pointer/proof {:proof/type :self}}]
        (is (true? (rpc/pointer-sender-authorized? ptr auth-pk {})))
        (is (false? (rpc/pointer-sender-authorized? ptr other-pk {})))
        (is (false? (rpc/pointer-sender-authorized? ptr "aabbcc" {})))
        (is (false? (rpc/pointer-sender-authorized? ptr nil {})))
        (is (false? (rpc/pointer-sender-authorized? ptr "   " {})))))

    (testing "multisig/quorum pointers authorize ACL quorum signers without allowing untrusted self-authorization"
      (let [ms-ptr {:pointer/authority ms-root-pk
                    :pointer/proof {:proof/type :quorum
                                    :signatures {nexus-pk "sig1"
                                                 vector-pk "sig2"
                                                 attacker-pk "forged"}}}
            acl-signers #{nexus-pk vector-pk axiom-pk}]
        ;; Authorized quorum member passes (case-insensitive canonical principal match)
        (is (true? (rpc/pointer-sender-authorized? ms-ptr nexus-pk {:quorum-signers acl-signers})))
        (is (true? (rpc/pointer-sender-authorized? ms-ptr (str/upper-case vector-pk) {:quorum-signers acl-signers})))
        ;; Attacker listed in untrusted proof map but NOT in ACL quorum-signers fails closed
        (is (false? (rpc/pointer-sender-authorized? ms-ptr attacker-pk {:quorum-signers acl-signers})))
        ;; Without ACL quorum-signers, non-authority sender fails closed
        (is (false? (rpc/pointer-sender-authorized? ms-ptr nexus-pk {})))))))

;; =============================================================================
;; 5. Idempotent Storage RPC Metering + Shadow Mode (Axiom C)
;; =============================================================================

(deftest storage-rpc-metering-idempotency-and-shadow-prop-test
  (testing "compute-storage-rpc-cost is monotonic in bytes and honors zero-burn subnets & public allowlist"
    (let [policy {:write-ech-per-kib 2
                  :read-ech-per-kib 1
                  :pointer-write-ech 5
                  :pointer-read-ech 1
                  :zero-burn-subnets #{"bitecho.org/welcome-01"}}
          res (tc/quick-check
               50
               (prop/for-all
                [b1 (gen/choose 1 196608)
                 b2 (gen/choose 1 196608)]
                (let [lo (min b1 b2)
                      hi (max b1 b2)
                      c-lo (rpc/compute-storage-rpc-cost :blob-put-chunk lo policy)
                      c-hi (rpc/compute-storage-rpc-cost :blob-put-chunk hi policy)
                      c-welcome (rpc/compute-storage-rpc-cost :blob-put-chunk hi (assoc policy :subnet "bitecho.org/welcome-01"))
                      c-pub-read (rpc/compute-storage-rpc-cost :blob-get-chunk hi (assoc policy :public-web-allowlisted? true))]
                  (and (>= c-lo 2)
                       (>= c-hi c-lo)
                       (= 0 c-welcome)
                       (= 0 c-pub-read)))))]
      (is (:pass? res) (pr-str res))))

  (testing "retries/duplicates (sender + cid) are charged once only; shadow mode logs zero voucher secrets"
    (let [policy {:metering-mode :shadow
                  :write-ech-per-kib 3
                  :max-dedupe-entries 100}
          evt {:op :blob-put-chunk
               :sender "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
               :cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
               :bytes-count 2048
               :subnet "bitecho.org/dev"
               :voucher {:dac-id "secret-dac" :signature "secret-sig-do-not-log"}}
          [st1 r1] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) evt policy)
          [st2 r2] (rpc/reduce-storage-rpc-metering st1 evt policy)]
      ;; Shadow mode never rejects
      (is (true? (:ok? r1)))
      (is (false? (:idempotent-hit? r1)))
      (is (= 0 (:charged-ech r1)))
      (is (= 6 (:would-charge-ech r1)))
      (is (= :storage-rpc-meter-shadow (get-in r1 [:diagnose :reason])))
      ;; Zero voucher secrets leaked in shadow diagnostic
      (is (nil? (get-in r1 [:diagnose :voucher])))
      (is (nil? (get-in r1 [:diagnose :signature])))
      (is (nil? (get-in r1 [:diagnose :dac-id])))

      ;; Retry/duplicate is an idempotent hit with 0 would-be charge
      (is (true? (:ok? r2)))
      (is (true? (:idempotent-hit? r2)))
      (is (= 0 (:would-charge-ech r2)))
      (is (= 1 (get-in st2 [:diagnostics :idempotent-hits])))))

  (testing "enforce mode charges once on first put, 0 on retry, and rejects when voucher balance < cost"
    (let [policy {:metering-mode :enforce
                  :write-ech-per-kib 5}
          evt {:op :blob-put-chunk
               :sender "sender-a"
               :cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
               :bytes-count 2048
               :voucher-balance 10}
          [st1 r1] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) evt policy)
          [_ r-retry] (rpc/reduce-storage-rpc-metering st1 (assoc evt :voucher-balance 0) policy)
          [_ r-insuff] (rpc/reduce-storage-rpc-metering
                        st1
                        (assoc evt
                               :cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                               :voucher-balance 9)
                        policy)]
      (is (true? (:ok? r1)))
      (is (= 10 (:charged-ech r1)))
      (is (true? (:ok? r-retry)))
      (is (true? (:idempotent-hit? r-retry)))
      (is (= 0 (:charged-ech r-retry)))
      (is (false? (:ok? r-insuff)))
      (is (= :storage-voucher-insufficient (:error r-insuff)))
      (is (= :fx/diagnose (get-in r-insuff [:diagnose :fx/type]))))))

;; =============================================================================
;; 6. Strict Read-Only Public-Web HTTP Allowlist (Axiom Q2)
;; =============================================================================

(deftest public-web-http-read-allowlist-prop-test
  (testing "traversal, NUL, and dotfiles are always rejected fail-closed"
    (let [bad-paths ["/../etc/passwd"
                     "/dist/%2e%2e/secret"
                     "/app/.env"
                     "/artifact/v1/blob/../../etc/hosts"
                     "/dist/foo\u0000bar"]]
      (doseq [p bad-paths]
        (let [r (infra/public-web-http-read-allowed? p {:allow-unauthenticated-blob-get? true})]
          (is (false? (:allowed? r)) (str "Expected rejection for " p))
          (is (= :invalid-public-web-path (:reason r)))
          (is (= :fx/diagnose (get-in r [:diagnose :fx/type])))))))

  (testing "static public-web prefixes are allowed; arbitrary private /artifact/v1/blob/<cid> are rejected unless allowlisted"
    (let [pub-cid "1111111111111111111111111111111111111111111111111111111111111111"
          priv-cid "2222222222222222222222222222222222222222222222222222222222222222"
          opts {:public-blob-cids #{pub-cid}
                :allow-unauthenticated-blob-get? false}]
      (doseq [p ["/" "/app/index.html" "/dist/install-macos-mcp.sh" "/config/devnet/active.edn"
                 "/devnet/bootstrap.txt" "/skill" "/skill/SKILL.md" "/incidents/index.edn"
                 "/docs/README.md" "/healthz" "/statusz" "/bootstrap.txt"
                 (str "/artifact/v1/blob/" pub-cid)]]
        (is (true? (:allowed? (infra/public-web-http-read-allowed? p opts)))
            (str "Expected allow for " p)))

      ;; Non-allowlisted blob CID fails closed
      (let [r-priv (infra/public-web-http-read-allowed? (str "/artifact/v1/blob/" priv-cid) opts)
            r-priv-compat (infra/public-web-http-read-allowed? (str "/artifact/v1/blob/" priv-cid)
                                                               (assoc opts :allow-unauthenticated-blob-get? true))
            r-other (infra/public-web-http-read-allowed? "/internal/admin" opts)]
        (is (false? (:allowed? r-priv)))
        (is (= :blob-not-in-public-allowlist (:reason r-priv)))
        (is (= :fx/diagnose (get-in r-priv [:diagnose :fx/type])))

        (is (true? (:allowed? r-priv-compat)))

        (is (false? (:allowed? r-other)))
        (is (= :not-in-public-web-allowlist (:reason r-other)))
        (is (= :fx/diagnose (get-in r-other [:diagnose :fx/type])))))))
