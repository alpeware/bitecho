(ns bitecho.window2-bootstrap-and-browser-pqc-test
  "Strict-TDD tests for Step 3 Window 2 Bootstrap PQC, `app_release` `:require-pqc-identity?`
   state-machine forwarding, and Browser PQC policy/boundary hardening (B1, B2, B3)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.discovery :as discovery])
            #?(:cljs [bitecho.browser-main :as browser-main])
            [bitecho.storage.app-release :as app-release]
            [bitecho.storage.chunk-constants :as cc]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- det-bytes-32
  [label]
  (crypto/sha256 (fressian/utf8->bytes label)))

(defn- make-mldsa65-signer
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (det-bytes-32 (str "w2-b1-" label)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(defn- make-ed25519-signer
  [label]
  (let [kp (crypto/generate-keypair)]
    {:label label
     :priv (:private kp)
     :pub (:public kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(defn- make-0x04-multisig
  [threshold signers]
  (let [desc (:descriptor (principal/build-mldsa65-multisig-descriptor threshold (mapv :pk signers)))
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:threshold threshold
     :signers signers
     :descriptor desc
     :principal-id pid}))

(defn- sign-0x03
  [signer payload-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :mldsa65
            :signer-pk (:pk signer)
            :signer-sk (:sk signer)
            :context :pointer}
           payload-bytes
           (pqc/default-mldsa65-provider))))

(defn- sample-nodes-map
  []
  (let [kp1 (make-ed25519-signer "val1")
        kp2 (make-ed25519-signer "val2")]
    {:node1 {:node-id "node1"
             :ip "35.212.129.138"
             :port 5000
             :agent-port 5010
             :pubkey (:pub-hex kp1)
             :fingerprint (str/join ":" (repeat 32 "AA"))
             :ice-ufrag "ufrag111"
             :ice-pwd "password11112222"}
     :node2 {:node-id "node2"
             :ip "35.206.120.143"
             :port 5000
             :agent-port 5010
             :pubkey (:pub-hex kp2)
             :fingerprint (str/join ":" (repeat 32 "BB"))
             :ice-ufrag "ufrag222"
             :ice-pwd "password33334444"}}))

(defn- make-release-bundle-fixture
  [{rel-seq :seq :keys [genesis assets-content pqc-signers ed-signers]
    :or {rel-seq 1}}]
  (let [hdr-cfg (app-release/default-app-headers-config)
        hdr-bytes (cc/jcs-canonical-bytes hdr-cfg)
        hdr-cid (crypto/sha256-hex hdr-bytes)
        js-str (or assets-content "/* browser */ globalThis.BitechoBrowser={v:1};")
        js-bytes (fressian/utf8->bytes js-str)
        js-cid (crypto/sha256-hex js-bytes)
        js-sz (fressian/count-bytes js-bytes)
        js-sri (app-release/compute-sri-sha384 js-bytes)
        html-str (str "<!DOCTYPE html><html><head><title>App</title></head><body>"
                      "<script src=\"/app/bitecho-browser.js\" integrity=\"" js-sri "\" crossorigin=\"anonymous\"></script>"
                      "</body></html>")
        html-bytes (fressian/utf8->bytes html-str)
        html-cid (crypto/sha256-hex html-bytes)
        html-sz (fressian/count-bytes html-bytes)
        assets {"bitecho-browser.js" {"cid" js-cid
                                      "size" js-sz
                                      "content_type" "application/javascript; charset=utf-8"
                                      "sri" js-sri}
                "index.html" {"cid" html-cid
                              "size" html-sz
                              "content_type" "text/html; charset=utf-8"}}
        total-bytes (+ js-sz html-sz)
        release {"version" 1
                 "seq" (long rel-seq)
                 "genesis_anchor_cid" genesis
                 "headers_config_cid" hdr-cid
                 "bytes_at_rest" total-bytes
                 "assets" assets}
        rcid (app-release/release-cid release)
        payload (app-release/release-envelope-signing-payload rcid)
        payload-bytes (if (string? payload) (fressian/utf8->bytes payload) payload)
        envelope (if (seq pqc-signers)
                   {:release-cid rcid
                    :sigs (mapv (fn [s]
                                  {:owner-pubkey (:principal-id s)
                                   :principal-proof (sign-0x03 s payload-bytes)})
                                pqc-signers)}
                   (app-release/sign-release-envelope
                    rcid
                    (mapv (fn [ed] {:owner-pubkey (:pub-hex ed) :privkey (:priv ed)}) ed-signers)))]
    {:release release
     :release-cid rcid
     :envelope envelope
     :blobs {hdr-cid hdr-bytes
             js-cid js-bytes
             html-cid html-bytes}}))

(deftest test-b1-bootstrap-descriptor-pqc-verification-and-roundtrip
  (let [s1 (make-mldsa65-signer "dir-1")
        s2 (make-mldsa65-signer "dir-2")
        s3 (make-mldsa65-signer "dir-3")
        cust-s (make-mldsa65-signer "custody")
        tr-s (make-mldsa65-signer "treasury")
        ms (make-0x04-multisig 2 [s1 s2 s3])
        ed-auth (make-ed25519-signer "ed-auth")
        nodes (sample-nodes-map)]

    (testing "B1a: verify-bootstrap-descriptor accepts 0x03 ML-DSA-65 and 0x04 2-of-3 multisig under require-pqc-identity?"
      (let [base-03 {:network :devnet
                     :domain "bitecho.org"
                     :authority-pubkey (:principal-id s1)
                     :directory-pubkey (:principal-id s1)
                     :custody-pubkey (:principal-id cust-s)
                     :treasury-pubkey (:principal-id tr-s)
                     :issued-epoch 10
                     :expires-epoch 1000
                     :nodes nodes}
            signed-03 (hub-fed/sign-bootstrap-descriptor
                       {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                       base-03)
            base-04 (assoc base-03
                           :authority-pubkey (:principal-id ms)
                           :directory-pubkey (:principal-id ms))
            signed-04 (hub-fed/sign-bootstrap-descriptor
                       {:signer-alg :multisig-mldsa65
                        :multisig-descriptor (:descriptor ms)
                        :signers [{:signer-pk (:pk s1) :signer-sk (:sk s1)}
                                  {:signer-pk (:pk s2) :signer-sk (:sk s2)}]}
                       base-04)]
        (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id s1) signed-03 50))))
        (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id s1) signed-03 50 {:require-pqc-identity? true}))))
        (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id ms) signed-04 50 {:require-pqc-identity? true}))))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor (str/upper-case (:principal-id s1)) signed-03 50))))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id s1) (assoc signed-03 :domain "evil.org") 50 {:require-pqc-identity? true}))))
        (is (= :authority-pubkey-mismatch
               (:error (hub-fed/verify-bootstrap-descriptor (:principal-id s2) signed-03 50 {:require-pqc-identity? true}))))))

    (testing "B1b: Classical Ed25519 descriptor passes when dormant and fails closed under require-pqc-identity?"
      (let [base-ed {:network :devnet
                     :domain "bitecho.org"
                     :authority-pubkey (:pub-hex ed-auth)
                     :directory-pubkey (:pub-hex ed-auth)
                     :custody-pubkey (:pub-hex ed-auth)
                     :treasury-pubkey (:pub-hex ed-auth)
                     :issued-epoch 10
                     :expires-epoch 1000
                     :nodes nodes}
            signed-ed (hub-fed/sign-bootstrap-descriptor (:priv ed-auth) base-ed)
            dual-set #{(:pub-hex ed-auth) (:principal-id s1)}]
        (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:pub-hex ed-auth) signed-ed 50))))
        (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor dual-set signed-ed 50 {:require-pqc-identity? false}))))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor (:pub-hex ed-auth) signed-ed 50 {:require-pqc-identity? true}))))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor dual-set signed-ed 50 {:require-pqc-identity? true}))))))

    (testing "B1c: format-bootstrap-txt-pure -> parse-bootstrap-descriptor-pure roundtrip + verify-federated-domain-bootstrap 5-arity"
      (let [base {:network :devnet
                  :domain "bitecho.org"
                  :authority-pubkey (:principal-id s1)
                  :directory-pubkey (:principal-id s1)
                  :custody-pubkey (:principal-id cust-s)
                  :treasury-pubkey (:principal-id tr-s)
                  :issued-epoch 10
                  :expires-epoch 1000
                  :nodes nodes}
            signed (hub-fed/sign-bootstrap-descriptor
                    {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                    base)
            txt (hub-fed/format-bootstrap-txt-pure signed)
            parsed (hub-fed/parse-bootstrap-descriptor-pure txt)]
        (is (= (:principal-id s1) (:authority-pubkey parsed)))
        (is (= (:principal-id cust-s) (:custody-pubkey parsed)))
        (is (map? (:principal-proof parsed)))
        (is (true? (:ok? (hub-fed/verify-federated-domain-bootstrap
                          "bitecho.org" txt 50 (:principal-id s1) {:require-pqc-identity? true}))))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor
                           (:principal-id s1) signed 999999999999999999999999N {:require-pqc-identity? true}))))))

    #?(:clj
       (testing "B1d: shell/discovery.clj parses echp1 principals + Authority Principal Proof with 0 diagnostics & verifies PQC"
         (let [base {:network :devnet
                     :domain "bitecho.org"
                     :authority-pubkey (:principal-id s1)
                     :directory-pubkey (:principal-id s1)
                     :custody-pubkey (:principal-id cust-s)
                     :treasury-pubkey (:principal-id tr-s)
                     :issued-epoch 10
                     :expires-epoch 1000
                     :nodes nodes}
               signed (hub-fed/sign-bootstrap-descriptor
                       {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                       base)
               txt (hub-fed/format-bootstrap-txt-pure signed)
               diag-res (discovery/parse-bootstrap-descriptor-with-diagnostics txt)
               parsed-edn (discovery/parse-bootstrap-edn signed)
               parsed-txt (discovery/parse-bootstrap-txt txt)]
           (is (= 0 (:dropped diag-res)))
           (is (= (vec (fressian/encode-wire parsed-edn))
                  (vec (fressian/encode-wire parsed-txt))))
           (is (= (:principal-id s1) (:authority-pubkey parsed-txt)))
           (is (= (:principal-id cust-s) (:custody-pubkey parsed-txt)))
           (is (= (:principal-id tr-s) (:treasury-pubkey parsed-txt)))
           (is (map? (:principal-proof parsed-txt)))
           (is (thrown-with-msg?
                Exception #"Invalid descriptor"
                (discovery/parse-bootstrap-edn (assoc signed :authority-pubkey (str/upper-case (:principal-id s1))))))
           (is (true? (map? (discovery/load-bootstrap-descriptor!
                             parsed-txt
                             {:expected-authority-pubkey (:principal-id s1)
                              :verify-signature? true
                              :require-pqc-identity? true
                              :current-epoch 50}))))
           (let [signed-ed (hub-fed/sign-bootstrap-descriptor
                            (:priv ed-auth)
                            (assoc base
                                   :authority-pubkey (:pub-hex ed-auth)
                                   :directory-pubkey (:pub-hex ed-auth)
                                   :custody-pubkey (:pub-hex ed-auth)
                                   :treasury-pubkey (:pub-hex ed-auth)))]
             (is (thrown-with-msg?
                  Exception #"Bootstrap descriptor verification failed"
                  (discovery/load-bootstrap-descriptor!
                   signed-ed
                   {:expected-authority-pubkey (:pub-hex ed-auth)
                    :verify-signature? true
                    :require-pqc-identity? true
                    :current-epoch 50})))))))))

(deftest test-b2-app-release-transition-require-pqc-identity
  (let [s1 (make-mldsa65-signer "rel-1")
        s2 (make-mldsa65-signer "rel-2")
        s3 (make-mldsa65-signer "rel-3")
        ed1 (make-ed25519-signer "rel-ed1")
        ed2 (make-ed25519-signer "rel-ed2")
        genesis (crypto/sha256-hex "bitecho/genesis-policy/v1:b2-test")
        ed-bundle (make-release-bundle-fixture {:seq 1 :genesis genesis :ed-signers [ed1 ed2]})
        pqc-bundle (make-release-bundle-fixture {:seq 1 :genesis genesis :pqc-signers [s1 s2]})]

    (testing "B2a: init-release-state defaults :require-pqc-identity? to false (dormant)"
      (let [st0 (app-release/init-release-state
                 {:genesis-anchor-cid genesis
                  :trusted-signers [(:pub-hex ed1) (:pub-hex ed2)]
                  :threshold 2})
            [st1 _] (app-release/transition st0 {:type :apply-release
                                                 :generation 0
                                                 :release (:release ed-bundle)
                                                 :envelope (:envelope ed-bundle)
                                                 :blobs (:blobs ed-bundle)})]
        (is (false? (boolean (:require-pqc-identity? st0))))
        (is (= :active (:phase st1)))
        (is (= 1 (:current-seq st1)))))

    (testing "B2b: init-release-state {:require-pqc-identity? true} rejects classical Ed25519 and accepts PQC 2-of-3"
      (let [st-pqc (app-release/init-release-state
                    {:genesis-anchor-cid genesis
                     :trusted-signers [(:pub-hex ed1) (:pub-hex ed2)
                                       (:principal-id s1) (:principal-id s2) (:principal-id s3)]
                     :threshold 2
                     :require-pqc-identity? true})
            [st-rej effs-rej] (app-release/transition st-pqc {:type :apply-release
                                                              :generation 0
                                                              :release (:release ed-bundle)
                                                              :envelope (:envelope ed-bundle)
                                                              :blobs (:blobs ed-bundle)})
            [st-ok _] (app-release/transition st-rej {:type :apply-release
                                                      :generation 0
                                                      :release (:release pqc-bundle)
                                                      :envelope (:envelope pqc-bundle)
                                                      :blobs (:blobs pqc-bundle)})]
        (is (true? (:require-pqc-identity? st-pqc)))
        (is (nil? (:active-release st-rej)))
        (is (= 1 (get-in st-rej [:diagnostics :dropped])))
        (is (= :diagnose (:type (first effs-rej))))
        (is (= :active (:phase st-ok)))
        (is (= 1 (:current-seq st-ok)))))))

(deftest test-b3-browser-pqc-policy-and-bootstrap-opts
  (let [s1 (make-mldsa65-signer "br-1")]
    (testing "B3a: resolve-browser-require-pqc? checks both top-level and :light-state"
      (is (false? (browser/resolve-browser-require-pqc? {})))
      (is (true? (browser/resolve-browser-require-pqc? {:light-state {:require-pqc? true}})))
      (is (true? (browser/resolve-browser-require-pqc? {:require-pqc? true :light-state {:require-pqc? false}})))
      (is (= sealed/default-crypto-suites (browser/resolve-browser-default-offer-suites nil)))
      (is (= ["suite-v1-aes256gcm"] (browser/resolve-browser-default-offer-suites {:crypto-suites ["suite-v1-aes256gcm"]}))))

    (testing "B3b: resolve-browser-bootstrap-verify-opts honors opts/node overrides and dormant defaults"
      (let [fallback-pub (:pub-hex (make-ed25519-signer "br-ed"))
            def-opts (browser/resolve-browser-bootstrap-verify-opts {} {} fallback-pub)
            ov-opts (browser/resolve-browser-bootstrap-verify-opts
                     {:light-state {:require-pqc-identity? true
                                    :trusted-authority-pubkeys [(:principal-id s1)]}}
                     nil
                     fallback-pub)]
        (is (= fallback-pub (:authority def-opts)))
        (is (false? (:require-pqc-identity? def-opts)))
        (is (= #{(:principal-id s1)} (:authority ov-opts)))
        (is (true? (:require-pqc-identity? ov-opts)))))

    #?(:cljs
       (testing "B3c: browser-main init-node, send, and create-offer wire :light-state :require-pqc? and hybrid suites"
         (let [na (browser-main/init-node {:peer-id "b3-test"
                                           :require-pqc? true
                                           :require-pqc-identity? true
                                           :principal-id (:principal-id s1)
                                           :sig-alg "mldsa65"})
               peer-kp (crypto/generate-keypair)
               peer-hex (fressian/bytes->hex (:public-key peer-kp))]
           (is (true? (get-in @na [:light-state :require-pqc?])))
           (is (true? (get-in @na [:light-state :require-pqc-identity?])))
           (is (= (:principal-id s1) (get-in @na [:light-state :principal-id])))
           (is (= "mldsa65" (get-in @na [:light-state :sig-alg])))
           ;; Downgrade session inside :sessions on node that has :require-pqc? only in :light-state -> must fail closed on send!
           (swap! na (fn [st]
                       (-> st
                           (dissoc :require-pqc?)
                           (assoc-in [:sessions peer-hex] {:suite "suite-v1-aes256gcm"
                                                           :seq 0
                                                           :session-keys {:tx-key (crypto/sha256 (fressian/utf8->bytes "k"))}}))))
           (let [send-res (js->clj (browser-main/send-sealed-message na peer-hex "hello"))]
             (is (false? (get send-res "ok")))
             (is (= "pqc-suite-required" (get send-res "error"))))
           (let [offer-res (js->clj (browser-main/create-offer na peer-hex {:burn 100 :price 100}))
                 suites (or (get offer-res "crypto-suites")
                            (get-in offer-res ["offer" "crypto_suites"]))]
             (is (true? (some #(= sealed/suite-v2-x25519-mlkem768-aes256gcm %) suites)))))))))

(defspec ^{:doc "Property: verify-bootstrap-descriptor and app-release/transition enforce PQC fail-closed across classical vs PQC inputs."}
  prop-window2-bootstrap-and-release-pqc-invariants 15
  (prop/for-all [use-pqc? gen/boolean
                 enforce-pqc? gen/boolean
                 seq-n (gen/choose 1 50)]
                (let [s1 (make-mldsa65-signer (str "prop-s1-" seq-n))
                      s2 (make-mldsa65-signer (str "prop-s2-" seq-n))
                      ed1 (make-ed25519-signer "prop-ed1")
                      ed2 (make-ed25519-signer "prop-ed2")
                      nodes (sample-nodes-map)
                      base (cond-> {:network :devnet
                                    :domain "bitecho.org"
                                    :issued-epoch 10
                                    :expires-epoch 10000
                                    :nodes nodes}
                             use-pqc? (assoc :authority-pubkey (:principal-id s1)
                                             :directory-pubkey (:principal-id s1)
                                             :custody-pubkey (:principal-id s1)
                                             :treasury-pubkey (:principal-id s2))
                             (not use-pqc?) (assoc :authority-pubkey (:pub-hex ed1)
                                                   :directory-pubkey (:pub-hex ed1)
                                                   :custody-pubkey (:pub-hex ed1)
                                                   :treasury-pubkey (:pub-hex ed2)))
                      signed-desc (if use-pqc?
                                    (hub-fed/sign-bootstrap-descriptor
                                     {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                                     base)
                                    (hub-fed/sign-bootstrap-descriptor (:priv ed1) base))
                      v-desc (hub-fed/verify-bootstrap-descriptor
                              (:authority-pubkey base) signed-desc 50 {:require-pqc-identity? enforce-pqc?})
                      genesis (crypto/sha256-hex "bitecho/genesis-policy/v1:prop-b2")
                      rel-fx (make-release-bundle-fixture
                              (cond-> {:seq seq-n :genesis genesis}
                                use-pqc? (assoc :pqc-signers [s1 s2])
                                (not use-pqc?) (assoc :ed-signers [ed1 ed2])))
                      st0 (app-release/init-release-state
                           {:genesis-anchor-cid genesis
                            :trusted-signers [(:pub-hex ed1) (:pub-hex ed2)
                                              (:principal-id s1) (:principal-id s2)]
                            :threshold 2
                            :require-pqc-identity? enforce-pqc?})
                      [st1 _] (app-release/transition st0 {:type :apply-release
                                                           :generation 0
                                                           :release (:release rel-fx)
                                                           :envelope (:envelope rel-fx)
                                                           :blobs (:blobs rel-fx)})
                      expected-ok? (or (not enforce-pqc?) use-pqc?)]
                  (and (= expected-ok? (true? (:ok? v-desc)))
                       (= expected-ok? (= :active (:phase st1)))))))

(deftest test-r2-bootstrap-pqc-strictness-crlf-and-bounds
  (let [ed-kp (crypto/generate-keypair)
        ed-pub (:public ed-kp)
        ed-priv (:private ed-kp)
        ed-pub-hex (basalt/bytes->hex ed-pub)
        ed-pid (:principal-id (principal/derive-principal-id :ed25519 ed-pub))
        _ (is (clojure.string/starts-with? ed-pid "echp1"))
        pqc-seed (crypto/sha256 #?(:clj (.getBytes "w2-r2-mldsa65-bootstrap" "UTF-8")
                                   :cljs (.encode (js/TextEncoder.) "w2-r2-mldsa65-bootstrap")))
        pqc-kp (pqc/mldsa65-keygen-deterministic
                #?(:clj pqc-seed
                   :cljs (let [arr (js/Uint8Array. 32)]
                           (dotimes [i 32] (aset arr i (aget pqc-seed i)))
                           arr)))
        pqc-pub (:public-key pqc-kp)
        pqc-priv (:private-key pqc-kp)
        pqc-pid (:principal-id (principal/derive-principal-id :mldsa65 pqc-pub))
        fp (clojure.string/join ":" (repeat 32 "AA"))
        base-desc {:network :devnet
                   :domain "devnet.bitecho.org"
                   :authority-pubkey ed-pid
                   :directory-pubkey pqc-pid
                   :custody-pubkey pqc-pid
                   :treasury-pubkey pqc-pid
                   :issued-epoch 10
                   :expires-epoch 100
                   :nodes {:node1 {:node-id :node1
                                   :ip "127.0.0.1"
                                   :port 5000
                                   :agent-port 9001
                                   :pubkey ed-pub-hex
                                   :fingerprint fp
                                   :ice-ufrag "ufrag123"
                                   :ice-pwd "pwd123456789012345678901"}}}
        pqc-desc (assoc base-desc :authority-pubkey pqc-pid)
        pqc-signed (hub-fed/sign-bootstrap-descriptor
                    {:signer-alg :mldsa65 :signer-pk pqc-pub :signer-sk pqc-priv}
                    pqc-desc)
        ed-proof (:proof (principal/sign-principal-proof
                          {:signer-alg :ed25519 :signer-pk ed-pub :signer-sk ed-priv :context :pointer}
                          (crypto/canonical-signing-bytes (hub-fed/canonical-bootstrap-payload base-desc))))
        ed-signed-desc (assoc base-desc :principal-proof ed-proof)
        pqc-txt (hub-fed/format-bootstrap-txt-pure pqc-signed)
        crlf-txt (str (clojure.string/join "\r\n" (clojure.string/split (str pqc-txt) #"\n")) "\r\n")
        raw-pp-match (second (re-find #"Authority Principal Proof:\s*([^\r\n]+)" pqc-txt))
        oversized-hex (apply str (repeat 262146 "a"))
        oversized-txt (clojure.string/replace (str pqc-txt) raw-pp-match oversized-hex)
        malformed-txt (clojure.string/replace (str pqc-txt) raw-pp-match "not-valid-hex!!")]
    (testing "LOW-2a: 0x01 Ed25519 echp1... bootstrap descriptor rejected when :require-pqc-identity? true"
      (let [v-req (hub-fed/verify-bootstrap-descriptor ed-pid ed-signed-desc 20 {:require-pqc-identity? true})]
        (is (false? (:ok? v-req)))
        (is (= "invalid-authority-signature" (:error v-req)))))
    (testing "MED-1a: CRLF bootstrap.txt preserves :principal-proof and verifies cleanly"
      (let [parsed (hub-fed/parse-bootstrap-descriptor-pure crlf-txt)]
        (is (map? (:principal-proof parsed)))
        (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor pqc-pid parsed 20 {:require-pqc-identity? true}))))))
    (testing "MED-1b: oversized (>262144 hex chars) or malformed Authority Principal Proof flags explicit error"
      (let [ov-parsed (hub-fed/parse-bootstrap-descriptor-pure oversized-txt)
            mf-parsed (hub-fed/parse-bootstrap-descriptor-pure malformed-txt)]
        (is (nil? (:principal-proof ov-parsed)))
        (is (= :invalid-principal-proof (:principal-proof-error ov-parsed)))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor pqc-pid ov-parsed 20))))
        (is (nil? (:principal-proof mf-parsed)))
        (is (= :invalid-principal-proof (:principal-proof-error mf-parsed)))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor pqc-pid mf-parsed 20))))))
    #?(:clj
       (let [unsigned-file (java.io.File/createTempFile "w2-unsigned-" ".txt")
             crlf-file (java.io.File/createTempFile "w2-crlf-" ".txt")
             ed-file (java.io.File/createTempFile "w2-ed01-" ".txt")
             oversized-file (java.io.File/createTempFile "w2-oversized-" ".txt")]
         (try
           (spit unsigned-file (str (clojure.string/join "\r\n" (remove #(clojure.string/starts-with? % "Authority Principal Proof:")
                                                                        (clojure.string/split (str pqc-txt) #"\n")))
                                    "\r\n"))
           (spit crlf-file (clojure.string/replace crlf-txt (str raw-pp-match "\r\n") (str raw-pp-match "  \r\n")))
           (spit ed-file (hub-fed/format-bootstrap-txt-pure ed-signed-desc))
           (spit oversized-file oversized-txt)
           (testing "MED-1 JVM discovery parser preserves CRLF/trailing-space :principal-proof and rejects oversized proof with explicit error"
             (let [parsed-crlf (discovery/load-bootstrap-descriptor!
                                (.getAbsolutePath crlf-file)
                                {:expected-authority-pubkey pqc-pid :verify-signature? true :current-epoch 20 :require-pqc-identity? true})]
               (is (map? (:principal-proof parsed-crlf))))
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid descriptor: Authority Principal Proof hex is invalid or oversized"
                                   (discovery/load-bootstrap-descriptor!
                                    (.getAbsolutePath oversized-file)
                                    {:expected-authority-pubkey pqc-pid :verify-signature? true :current-epoch 20 :require-pqc-identity? true}))))
           (testing "HIGH-1 must-verify? includes :require-pqc-identity? on local unsigned/oversized descriptors"
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Bootstrap descriptor verification failed"
                                   (discovery/load-bootstrap-descriptor!
                                    (.getAbsolutePath unsigned-file)
                                    {:require-pqc-identity? true :current-epoch 20})))
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid descriptor: Authority Principal Proof hex is invalid or oversized"
                                   (discovery/load-bootstrap-descriptor!
                                    (.getAbsolutePath oversized-file)
                                    {:require-pqc-identity? true :current-epoch 20}))))
           (testing "LOW-1 4-arity load-verified-bootstrap-descriptor! forwards opts (:require-pqc-identity? true)"
             (is (map? (discovery/load-verified-bootstrap-descriptor!
                        (.getAbsolutePath crlf-file) pqc-pid 20 {:require-pqc-identity? true})))
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Bootstrap descriptor verification failed"
                                   (discovery/load-verified-bootstrap-descriptor!
                                    (.getAbsolutePath ed-file) ed-pid 20 {:require-pqc-identity? true}))))
           (testing "HIGH-1 shell/light_node runtime callers (serve, one-shot, mcp) forward :require-pqc-identity?"
             (let [run-serve! (requiring-resolve 'bitecho.shell.light-node/run-serve!)
                   run-one-shot! (requiring-resolve 'bitecho.shell.light-node/run-one-shot!)
                   run-mcp! (requiring-resolve 'bitecho.shell.light-node/run-mcp!)
                   captured-opts (atom nil)
                   tmp-dir (doto (java.io.File/createTempFile "w2-ln-state-" "") (.delete) (.mkdirs))]
               (try
                 (with-redefs [discovery/load-bootstrap-descriptor!
                               (fn [_src opts]
                                 (reset! captured-opts opts)
                                 (throw (ex-info "mock-untrusted" {:type :UntrustedBootstrapDescriptor :error :pqc-identity-required})))]
                   (is (thrown-with-msg? clojure.lang.ExceptionInfo #"mock-untrusted"
                                         (run-serve! {:state-dir (.getAbsolutePath tmp-dir)
                                                      :bootstrap (.getAbsolutePath unsigned-file)
                                                      :ephemeral-keystore? true
                                                      :require-pqc-identity? true})))
                   (is (= {:require-pqc-identity? true} @captured-opts))
                   (reset! captured-opts nil)
                   (let [res (run-one-shot! {:state-dir (.getAbsolutePath tmp-dir)
                                             :bootstrap (.getAbsolutePath unsigned-file)
                                             :ephemeral-keystore? true
                                             :require-pqc-identity? true
                                             :verb "get"})]
                     (is (= {:require-pqc-identity? true} @captured-opts))
                     (is (false? (get res "ok")))
                     (is (= :pqc-identity-required (get res "error"))))
                   (reset! captured-opts nil)
                   (is (thrown? clojure.lang.ExceptionInfo
                                (run-mcp! {:state-dir (.getAbsolutePath tmp-dir)
                                           :bootstrap (.getAbsolutePath unsigned-file)
                                           :ephemeral-keystore? true
                                           :require-pqc-identity? true})))
                   (is (= {:require-pqc-identity? true} @captured-opts)))
                 (finally
                   (doseq [f (reverse (file-seq tmp-dir))] (.delete f))))))
           (finally
             (.delete unsigned-file)
             (.delete crlf-file)
             (.delete ed-file)
             (.delete oversized-file)))))))

#?(:cljs
   (deftest test-r2-browser-connect-mesh-untrusted-bootstrap-diagnostic
     (reset! browser-main/active-node-atom nil)
     (let [na (browser-main/init-node #js {:requirePqcIdentity true :passphrase "test-pass"})
           before-count (get-in @na [:light-state :diagnostics :untrusted-bootstrap-descriptor] 0)
           res (browser-main/connect-mesh #js {:bootstrap {:network :devnet
                                                           :authority_pubkey "deadbeef"
                                                           :nodes {:node1 {:ip "127.0.0.1" :agent_port 9001}}}
                                               :expectedAuthorityPubkey "echp1deadbeef"})
           after-count (get-in @na [:light-state :diagnostics :untrusted-bootstrap-descriptor] 0)
           last-err (get-in @na [:light-state :diagnostics :last-error])]
       (is (false? (aget res "ok")))
       (is (= "untrusted-bootstrap-descriptor" (aget res "error")))
       (is (string? (aget res "cause")))
       (is (= (inc before-count) after-count))
       (is (string? last-err))
       (is (clojure.string/includes? last-err "untrusted-bootstrap-descriptor:"))
       (testing "LOW-3 browser connect-mesh enforces expiry when currentEpoch > expires-epoch"
         (let [pqc-seed (.encode (js/TextEncoder.) "w2-r2-low3-expiry")
               pqc-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 pqc-seed))
               pqc-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key pqc-kp)))
               exp-desc (hub-fed/sign-bootstrap-descriptor
                         {:signer-alg :mldsa65 :signer-pk (:public-key pqc-kp) :signer-sk (:private-key pqc-kp)}
                         {:network :devnet
                          :domain "devnet.bitecho.org"
                          :authority-pubkey pqc-pid
                          :issued-epoch 10
                          :expires-epoch 100
                          :nodes {:node1 {:ip "127.0.0.1" :agent-port 9001}}})
               res-exp (browser-main/connect-mesh #js {:bootstrap exp-desc
                                                       :expectedAuthorityPubkey pqc-pid
                                                       :currentEpoch 200})]
           (is (false? (aget res-exp "ok")))
           (is (= "untrusted-bootstrap-descriptor" (aget res-exp "error")))
           (is (string? (aget res-exp "cause"))))))))

(deftest test-resolve-connect-mesh-bootstrap-stale-persisted-fallback
  (let [gen1 (make-mldsa65-signer "stale-gen1")
        gen2 (make-mldsa65-signer "fresh-gen2")
        mk-desc (fn [s]
                  (hub-fed/sign-bootstrap-descriptor
                   {:signer-alg :mldsa65 :signer-pk (:pk s) :signer-sk (:sk s)}
                   {:network :devnet
                    :domain "devnet.bitecho.org"
                    :authority-pubkey (:principal-id s)
                    :issued-epoch 1
                    :expires-epoch 500000
                    :nodes {:node1 {:ip "127.0.0.1" :agent-port 9001}}}))
        gen1-desc (mk-desc gen1)
        gen2-desc (mk-desc gen2)
        stale-node {:light-state {:bootstrap gen1-desc}}]
    (testing "stale Gen-1 persisted bootstrap falls back to verified bundled Gen-2 descriptor when no explicit opts given"
      (let [res (browser/resolve-connect-mesh-bootstrap
                 stale-node {} gen2-desc #{(:principal-id gen2)} 10 hub-fed/verify-bootstrap-descriptor)]
        (is (true? (get-in res [:v-res :ok?])))
        (is (= gen2-desc (:descriptor res)))
        (is (true? (:stale-replaced? res)))
        (is (= :authority-pubkey-mismatch (:stale-error res)))))
    (testing "explicit untrusted :bootstrap in opts still fails closed"
      (let [res (browser/resolve-connect-mesh-bootstrap
                 stale-node {:bootstrap gen1-desc} gen2-desc #{(:principal-id gen2)} 10 hub-fed/verify-bootstrap-descriptor)]
        (is (false? (get-in res [:v-res :ok?])))
        (is (false? (:stale-replaced? res)))))
    (testing "explicit :authority-pubkey override in opts still fails closed"
      (let [res (browser/resolve-connect-mesh-bootstrap
                 stale-node {:authority-pubkey "echp1deadbeef"} gen2-desc #{(:principal-id gen2)} 10 hub-fed/verify-bootstrap-descriptor)]
        (is (false? (get-in res [:v-res :ok?])))
        (is (false? (:stale-replaced? res)))))))

(deftest test-s1-browser-synced-epoch-session-gate-and-persistence
  (let [stale-gen1-node {:epoch-sync-pending? true
                         :light-state {:epoch 372679
                                       :finalized-epoch 372679
                                       :account {:finalized-epoch 372679}}}]
    (testing "persisted boot with :epoch-sync-pending? true returns nil instead of stale Gen-1 epoch"
      (is (nil? (browser/resolve-browser-synced-epoch stale-gen1-node))))
    (testing "once live session sync records :session-synced-epoch (even < Gen-1 epoch), returns fresh Gen-2 epoch"
      (let [synced-node (-> stale-gen1-node
                            (assoc :epoch-sync-pending? false
                                   :session-synced-epoch 5502))]
        (is (= 5502 (browser/resolve-browser-synced-epoch synced-node)))))
    (testing "Rule 4: runtime-only :epoch-sync-pending? and :session-synced-epoch are stripped by sanitize-state-for-persistence"
      (let [sanitized (browser/sanitize-state-for-persistence
                       (assoc stale-gen1-node :session-synced-epoch 5502))]
        (is (not (contains? sanitized :epoch-sync-pending?)))
        (is (not (contains? sanitized :session-synced-epoch)))))))
