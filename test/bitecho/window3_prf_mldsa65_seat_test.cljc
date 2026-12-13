(ns bitecho.window3-prf-mldsa65-seat-test
  "Window 3 Gate W3-0 (Strict TDD):
   - Cross-platform deterministic FIPS 204 ML-DSA-65 keygen (JVM BouncyCastle <-> CLJS Noble)
   - Fail-closed WebAuthn PRF -> ML-DSA-65 0x03 principal derivation (never falls back to userHandle)
   - Domain-separated PRF assertion options & 0x04 2-of-3 multisig proof compatibility
   - Browser ceremony UI wiring & strict CSP invariants."
  (:require [bitecho.config :as config]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.webauthn :as webauthn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [bitecho.crypto :as crypto]
               :cljs [bitecho.crypto :as crypto])))

(defn- vec->bytes
  [v]
  #?(:clj (let [arr (byte-array (count v))]
            (dotimes [i (count v)]
              (aset arr i (unchecked-byte (nth v i))))
            arr)
     :cljs (js/Uint8Array. (clj->js v))))

(defn- sha256-hex
  [bs]
  (fressian/bytes->hex (crypto/sha256 bs)))

(def ^:private gen-32-bytes
  (gen/fmap vec->bytes (gen/vector (gen/choose 0 255) 32)))

(defspec ^{:doc "Deterministic ML-DSA-65 keygen produces reproducible 1952B pk / 4032B sk pairs that sign and verify."}
  prop-mldsa65-keygen-deterministic-reproducible-and-sign-verify 10
  (prop/for-all [seed-a gen-32-bytes
                 seed-b gen-32-bytes
                 msg (gen/not-empty gen/string-ascii)]
                (let [r1 (pqc/mldsa65-keygen-deterministic seed-a)
                      r2 (pqc/mldsa65-keygen-deterministic seed-a)
                      rb (pqc/mldsa65-keygen-deterministic seed-b)
                      dsa (pqc/default-mldsa65-provider)
                      msg-bytes (fressian/utf8->bytes msg)
                      sig-res (when (:ok? r1) (pqc/mldsa65-sign dsa (:private-key r1) msg-bytes))
                      ver-res (when (:ok? sig-res) (pqc/mldsa65-verify dsa (:public-key r1) msg-bytes (:signature sig-res)))]
                  (and (:ok? r1)
                       (:ok? r2)
                       (:ok? rb)
                       (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key r1)))
                       (= pqc/mldsa65-sk-bytes (fressian/count-bytes (:private-key r1)))
                       (= (fressian/bytes->hex (:public-key r1))
                          (fressian/bytes->hex (:public-key r2)))
                       (= (fressian/bytes->hex (:private-key r1))
                          (fressian/bytes->hex (:private-key r2)))
                       (or (= (fressian/bytes->hex seed-a) (fressian/bytes->hex seed-b))
                           (not= (fressian/bytes->hex (:public-key r1))
                                 (fressian/bytes->hex (:public-key rb))))
                       (:ok? sig-res)
                       (:ok? ver-res)))))

(deftest test-mldsa65-keygen-deterministic-bc-noble-cross-vector-parity
  (testing "Fixed 32-byte seed produces identical FIPS 204 ML-DSA-65 pk & sk across JVM BC and CLJS Noble"
    (let [seed (vec->bytes (vec (repeat 32 42)))
          res (pqc/mldsa65-keygen-deterministic seed)]
      (is (true? (:ok? res)))
      (is (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key res))))
      (is (= pqc/mldsa65-sk-bytes (fressian/count-bytes (:private-key res))))
      (is (= "b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66"
             (sha256-hex (:public-key res))))
      (is (= "3513e0881fb738ae2979779f76c221eca35bd4563e198ba1b1d9f8699cbe5b85"
             (sha256-hex (:private-key res))))))
  (testing "Invalid seeds fail closed with counted :diagnose"
    (doseq [bad [nil "not-bytes" (vec->bytes []) (vec->bytes (vec (repeat 31 1))) (vec->bytes (vec (repeat 33 1)))]]
      (let [res (pqc/mldsa65-keygen-deterministic bad)]
        (is (false? (:ok? res)))
        (is (= :pqc-dsa-invalid-seed (:error res)))
        (is (= :pqc-dsa-invalid-seed (get-in res [:diagnose :reason])))))))

(defspec ^{:doc "WebAuthn PRF ML-DSA-65 derivation is deterministic, domain-separated, and signs verifiable 0x03 proofs."}
  prop-webauthn-derive-mldsa65-from-prf-deterministic-and-multisig-ready 8
  (prop/for-all [prf-a gen-32-bytes
                 prf-b gen-32-bytes]
                (let [opts (webauthn/build-prf-mldsa65-assertion-options {:rp-id "bitecho.org"})
                      salt (get-in opts [:extensions :prf :eval :first])
                      r1 (webauthn/derive-mldsa65-from-prf {:clientExtensionResults {:prf {:results {:first prf-a}}}})
                      r2 (webauthn/derive-mldsa65-from-prf {:prfOutput prf-a})
                      rb (webauthn/derive-mldsa65-from-prf {:extensions {:prf {:results {:first prf-b}}}})
                      payload (fressian/utf8->bytes "window3-prf-probe-payload")
                      proof-res (when (:ok? r1)
                                  (principal/sign-principal-proof
                                   {:signer-alg :mldsa65
                                    :signer-pk (:public-key r1)
                                    :signer-sk (:private-key r1)
                                    :context :pointer}
                                   payload))
                      ver-res (when (:ok? proof-res)
                                (principal/verify-principal-proof
                                 (:principal-id r1)
                                 payload
                                 (:proof proof-res)
                                 (pqc/default-mldsa65-provider)
                                 {:context :pointer :allow-v0? false}))]
                  (and (= "required" (:userVerification opts))
                       (= [] (:allowCredentials opts))
                       (fressian/bytes? salt)
                       (= 32 (fressian/count-bytes salt))
                       (= (fressian/bytes->hex salt) (fressian/bytes->hex (webauthn/mldsa65-prf-salt-bytes)))
                       (:ok? r1)
                       (:ok? r2)
                       (:ok? rb)
                       (= :mldsa65 (:signer-alg r1))
                       (= :webauthn-prf (:recovery-source r1))
                       (str/starts-with? (:principal-id r1) "echp1")
                       (= (:principal-id r1) (:principal-id r2))
                       (= (:pk-hex r1) (:pk-hex r2))
                       (or (= (fressian/bytes->hex prf-a) (fressian/bytes->hex prf-b))
                           (not= (:principal-id r1) (:principal-id rb)))
                       (:ok? proof-res)
                       (:ok? ver-res)))))

(deftest test-webauthn-derive-mldsa65-from-prf-strictly-rejects-user-handle-fallback
  (testing "Fail-closed: assertion with userHandle ONLY and no PRF output MUST be rejected"
    (let [fake-uh (vec->bytes (vec (repeat 32 7)))
          res (webauthn/derive-mldsa65-from-prf {:response {:userHandle fake-uh}})]
      (is (false? (:ok? res)))
      (is (= :prf-output-missing (:error res)))
      (is (= :prf-output-missing (get-in res [:diagnose :reason])))))
  (testing "Fail-closed: nil, empty, and short (<32B) PRF outputs are rejected"
    (doseq [bad [nil
                 {}
                 {:prfOutput (vec->bytes [])}
                 {:prfOutput (vec->bytes (vec (repeat 16 9)))}
                 {:clientExtensionResults {:prf {:results {:first (vec->bytes (vec (repeat 31 3)))}}}}]]
      (let [res (webauthn/derive-mldsa65-from-prf bad)]
        (is (false? (:ok? res)))
        (is (= :prf-output-missing (:error res)))
        (is (= :prf-output-missing (get-in res [:diagnose :reason])))))))

#?(:clj
   (deftest test-ceremony-html-and-js-window3-prf-wiring-and-strict-csp
     (let [html (slurp (io/file "resources/public/ceremony.html"))
           js (slurp (io/file "resources/public/ceremony.js"))]
       (testing "Strict CSP: zero inline <script> blocks in ceremony.html"
         (is (not (re-find #"<script(?![^>]*\bsrc=)[^>]*>" html))))
       (testing "Window 3 PRF ML-DSA-65 Seat & Proof Signer controls wired"
         (is (str/includes? html "btn-w3-derive-prf"))
         (is (str/includes? html "btn-w3-sign-proof"))
         (is (str/includes? html "w3-principal-id"))
         (is (str/includes? js "derivePrfMldsa65Seat"))
         (is (str/includes? js "signPrfMldsa65Proof"))))))

(deftest test-gate-w3-2-dual-anchor-and-node22-proxy-agent-fix
  (testing "Gate W3-2: default-trusted-deploy-authorities pins BOTH W2_MS and W3_MS"
    (let [desc {:version 1
                :threshold 2
                :members ["echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
                          "echp1xme8p24m3rr4j7ezpqx85qdpl68ehm48jpyp7vy0jgpxahkvx9tsea4m8q"
                          "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]}
          derived (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
      (is (= "echp1dn6rgajvzwsn795erywvxevp3dt44v0tsekq98gt3ltw7vp2770qq9rl5y" derived))
      (is (= derived config/devnet-w3-pqc-deploy-authority-principal))
      (is (contains? config/default-trusted-deploy-authorities config/devnet-pqc-deploy-authority-principal))
      (is (contains? config/default-trusted-deploy-authorities config/devnet-w3-pqc-deploy-authority-principal))))
  #?(:clj
     (testing "Gate W3-2: node_main.cljs routes all 4 proxy helpers via Agent.createConnection + keepAlive:true"
       (let [src (slurp (io/file "src/bitecho/node_main.cljs"))]
         (is (str/includes? src "(defn- make-proxy-tls-agent"))
         (is (str/includes? src ":keepAlive true"))
         (is (not (str/includes? src "(set! (.-createConnection opts-obj)")))
         (is (not (str/includes? src "(set! (.-createConnection options)")))
         (is (not (str/includes? src "(gobj/set opts-obj \"createConnection\"")))))))
