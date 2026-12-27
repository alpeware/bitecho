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
            [bitecho.hub.federation :as hub-fed]
            [bitecho.webauthn :as webauthn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.shell.discovery :as discovery])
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
  (testing "Historical W3_MS derivation constant preserved while post-grace defaults pin strictly W4_MS"
    (let [desc {:version 1
                :threshold 2
                :members ["echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
                          "echp1xme8p24m3rr4j7ezpqx85qdpl68ehm48jpyp7vy0jgpxahkvx9tsea4m8q"
                          "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]}
          derived (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
      (is (= "echp1dn6rgajvzwsn795erywvxevp3dt44v0tsekq98gt3ltw7vp2770qq9rl5y" derived))
      (is (= derived config/devnet-w3-pqc-deploy-authority-principal))
      (is (= #{config/devnet-w4-pqc-deploy-authority-principal}
             config/default-trusted-deploy-authorities))))
  #?(:clj
     (testing "Gate W3-2: node_main.cljs routes all 4 proxy helpers via Agent.createConnection + keepAlive:true"
       (let [src (slurp (io/file "src/bitecho/node_main.cljs"))]
         (is (str/includes? src "(defn- make-proxy-tls-agent"))
         (is (str/includes? src ":keepAlive true"))
         (is (not (str/includes? src "(set! (.-createConnection opts-obj)")))
         (is (not (str/includes? src "(set! (.-createConnection options)")))
         (is (not (str/includes? src "(gobj/set opts-obj \"createConnection\"")))))))

;; ---------------------------------------------------------------------------
;; 7. Post-Grace W4_MS-Only Authority Pin & Format Parity (Strict TDD)
;; ---------------------------------------------------------------------------

(deftest test-default-devnet-bootstrap-authorities-includes-w3-and-legacy
  (testing "Post-grace default-devnet-bootstrap-authorities pins strictly W4_MS and rejects revoked anchors"
    (is (set? config/default-devnet-bootstrap-authorities))
    (is (= #{config/devnet-w4-pqc-deploy-authority-principal}
           config/default-devnet-bootstrap-authorities))
    (doseq [revoked ["302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9"
                     "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                     "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b"
                     config/devnet-pqc-deploy-authority-principal
                     config/devnet-w3-pqc-deploy-authority-principal]]
      (is (not (contains? config/default-devnet-bootstrap-authorities revoked)))
      (is (not (contains? config/default-trusted-deploy-authorities revoked)))))
  (testing "W4_MS derivation matches pinned [Vector, Nexus, Simon_PRF] 2-of-3 principal and is sole deploy authority"
    (let [members (vec (sort ["echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
                              "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
                              "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]))
          derived (principal/derive-principal-id :multisig-mldsa65
                                                 {:version 1 :threshold 2 :members members})]
      (is (:ok? derived))
      (is (= (:principal-id derived) config/devnet-w4-pqc-deploy-authority-principal))
      (is (= #{config/devnet-w4-pqc-deploy-authority-principal}
             config/default-trusted-deploy-authorities))))
  (testing "verify-bootstrap-descriptor rejects revoked W2/W3/Ed25519 and unknown authorities against defaults"
    (doseq [bad-auth ["302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9"
                      config/devnet-pqc-deploy-authority-principal
                      config/devnet-w3-pqc-deploy-authority-principal
                      "echp1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]]
      (let [bad-desc {:network :devnet
                      :domain "bitecho.org"
                      :authority-pubkey bad-auth
                      :issued-epoch 264990
                      :expires-epoch 1000000000
                      :principal-proof {:signer-alg :mldsa65}
                      :treasury-pubkey config/devnet-w4-pqc-deploy-authority-principal
                      :custody-pubkey config/devnet-w4-pqc-deploy-authority-principal
                      :nodes {}}
            res (hub-fed/verify-bootstrap-descriptor
                 config/default-devnet-bootstrap-authorities bad-desc 270000 {:require-pqc-identity? true})]
        (is (false? (:ok? res)))
        (is (= :authority-pubkey-mismatch (:error res)))))))

#?(:clj
   (deftest test-coldstart-bootstrap-authority-wiring-and-format-parity
     (testing "All 3 bootstrap verify sites use config/default-devnet-bootstrap-authorities"
       (doseq [path ["src/bitecho/node_main.cljs"
                     "src/bitecho/browser_main.cljs"
                     "src/bitecho/shell/discovery.clj"]]
         (let [src (slurp (io/file path))]
           (is (str/includes? src "config/default-devnet-bootstrap-authorities")
               (str path " must pin config/default-devnet-bootstrap-authorities")))))
     (testing "Node.js and JVM light-node shells forward :trusted-directory-pubkeys to bootstrap verification"
       (doseq [path ["src/bitecho/node_main.cljs"
                     "src/bitecho/shell/light_node.clj"]]
         (let [src (slurp (io/file path))]
           (is (str/includes? src "bootstrap-load-opts")
               (str path " must build bootstrap load opts with :trusted-directory-pubkeys forwarding")))))
     (testing "parse-bootstrap-descriptor accepts both canonical format-bootstrap-txt and bitecho-bootstrap-v1:<base64-edn>"
       (let [sample-desc {:network :devnet
                          :domain "bitecho.org"
                          :authority-pubkey config/devnet-w3-pqc-deploy-authority-principal
                          :issued-epoch 264348
                          :expires-epoch 1000000000
                          :treasury-pubkey config/devnet-w3-pqc-deploy-authority-principal
                          :custody-pubkey config/devnet-w3-pqc-deploy-authority-principal
                          :directory-pubkey config/devnet-w3-pqc-deploy-authority-principal
                          :relay-url "https://bitecho.org/relay/v1"
                          :nodes {:node1 {:ip "35.212.129.138"
                                          :port 5000
                                          :agent-port 5010
                                          :agent-tcp-port 5010
                                          :ingress-host "node1.ingress.bitecho.org"
                                          :ingress-port 443
                                          :pubkey "302a300506032b6570032100d869c1cc916523907f9c4a44b6c9963daf430a08d9d15567b017b6599f87e086"
                                          :fingerprint "80:60:37:04:F2:4E:17:9F:74:E4:51:B7:F2:6E:09:3E:87:B8:5E:A4:8E:CE:96:85:67:04:61:26:DC:45:B0:FE"
                                          :ice-ufrag "b4441963"
                                          :ice-pwd "37034e63f401d5278ce54927"}}}
             txt (discovery/format-bootstrap-txt sample-desc)
             b64-str (str "bitecho-bootstrap-v1:"
                          (.encodeToString (java.util.Base64/getEncoder)
                                           (.getBytes (pr-str sample-desc) java.nio.charset.StandardCharsets/UTF_8)))
             parsed-txt (discovery/parse-bootstrap-descriptor txt)
             parsed-b64 (discovery/parse-bootstrap-descriptor b64-str)]
         (is (= (:authority-pubkey parsed-txt) config/devnet-w3-pqc-deploy-authority-principal))
         (is (= (:custody-pubkey parsed-txt) config/devnet-w3-pqc-deploy-authority-principal))
         (is (= (:treasury-pubkey parsed-txt) config/devnet-w3-pqc-deploy-authority-principal))
         (is (= parsed-txt parsed-b64))
         (is (thrown? clojure.lang.ExceptionInfo
                      (discovery/parse-bootstrap-descriptor "bitecho-bootstrap-v1:!!!not-base64!!!")))))))
