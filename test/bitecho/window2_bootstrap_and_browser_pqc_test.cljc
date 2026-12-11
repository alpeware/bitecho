(ns bitecho.window2-bootstrap-and-browser-pqc-test
  "Strict-TDD tests for Step 3 Window 2 Bootstrap PQC, `app_release` `:require-pqc-identity?`
   state-machine forwarding, and Browser PQC policy/boundary hardening (B1, B2, B3)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as light-core]
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.discovery :as discovery])
            #?(:cljs [bitecho.browser-main :as browser-main])
            [bitecho.storage.app-release :as app-release]
            [bitecho.storage.chunk-constants :as cc]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [cljs.test.check.clojure-test :refer-macros [defspec]])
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

(defn- sign-0x04
  [ms signers payload-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :multisig-mldsa65
            :descriptor (:descriptor ms)
            :signers (mapv (fn [s] {:signer-pk (:pk s) :signer-sk (:sk s)}) signers)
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
  [{:keys [seq genesis assets-content pqc-signers ed-signers]
    :or {seq 1}}]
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
                 "seq" (long seq)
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
            signed-03 (light-core/sign-bootstrap-descriptor
                       {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                       base-03)
            base-04 (assoc base-03
                           :authority-pubkey (:principal-id ms)
                           :directory-pubkey (:principal-id ms))
            signed-04 (light-core/sign-bootstrap-descriptor
                       {:signer-alg :multisig-mldsa65
                        :descriptor (:descriptor ms)
                        :signers [{:signer-pk (:pk s1) :signer-sk (:sk s1)}
                                  {:signer-pk (:pk s2) :signer-sk (:sk s2)}]}
                       base-04)]
        (is (true? (:ok? (light-core/verify-bootstrap-descriptor (:principal-id s1) signed-03 50))))
        (is (true? (:ok? (light-core/verify-bootstrap-descriptor (:principal-id s1) signed-03 50 {:require-pqc-identity? true}))))
        (is (true? (:ok? (light-core/verify-bootstrap-descriptor (:principal-id ms) signed-04 50 {:require-pqc-identity? true}))))
        (is (false? (:ok? (light-core/verify-bootstrap-descriptor (str/upper-case (:principal-id s1)) signed-03 50))))
        (is (false? (:ok? (light-core/verify-bootstrap-descriptor (:principal-id s1) (assoc signed-03 :domain "evil.org") 50 {:require-pqc-identity? true}))))
        (is (= :authority-pubkey-mismatch
               (:error (light-core/verify-bootstrap-descriptor (:principal-id s2) signed-03 50 {:require-pqc-identity? true}))))))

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
            signed-ed (light-core/sign-bootstrap-descriptor (:priv ed-auth) base-ed)
            dual-set #{(:pub-hex ed-auth) (:principal-id s1)}]
        (is (true? (:ok? (light-core/verify-bootstrap-descriptor (:pub-hex ed-auth) signed-ed 50))))
        (is (true? (:ok? (light-core/verify-bootstrap-descriptor dual-set signed-ed 50 {:require-pqc-identity? false}))))
        (is (false? (:ok? (light-core/verify-bootstrap-descriptor (:pub-hex ed-auth) signed-ed 50 {:require-pqc-identity? true}))))
        (is (false? (:ok? (light-core/verify-bootstrap-descriptor dual-set signed-ed 50 {:require-pqc-identity? true}))))))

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
            signed (light-core/sign-bootstrap-descriptor
                    {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                    base)
            txt (light-core/format-bootstrap-txt-pure signed)
            parsed (light-core/parse-bootstrap-descriptor-pure txt)]
        (is (= (:principal-id s1) (:authority-pubkey parsed)))
        (is (= (:principal-id cust-s) (:custody-pubkey parsed)))
        (is (map? (:principal-proof parsed)))
        (is (true? (:ok? (light-core/verify-federated-domain-bootstrap
                          "bitecho.org" txt 50 (:principal-id s1) {:require-pqc-identity? true}))))
        (is (false? (:ok? (light-core/verify-bootstrap-descriptor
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
               signed (light-core/sign-bootstrap-descriptor
                       {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                       base)
               txt (light-core/format-bootstrap-txt-pure signed)
               diag-res (discovery/parse-bootstrap-descriptor-with-diagnostics txt)
               parsed-edn (discovery/parse-bootstrap-edn (pr-str signed))
               parsed-txt (discovery/parse-bootstrap-txt txt)]
           (is (= 0 (:dropped diag-res)))
           (is (= parsed-edn parsed-txt))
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
           (let [signed-ed (light-core/sign-bootstrap-descriptor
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
           (let [send-res (js->clj (browser-main/send na peer-hex "hello"))]
             (is (false? (get send-res "ok")))
             (is (= "pqc-suite-required" (get send-res "error"))))
           (let [offer-res (js->clj (browser-main/create-offer na peer-hex {:burn 100 :price 100}))
                 suites (get-in offer-res ["offer" "crypto_suites"])]
             (is (true? (some #(= sealed/suite-v2-x25519-mlkem768-aes256gcm %) suites)))))))))

(defspec prop-window2-bootstrap-and-release-pqc-invariants 15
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
                                    (light-core/sign-bootstrap-descriptor
                                     {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                                     base)
                                    (light-core/sign-bootstrap-descriptor (:priv ed1) base))
                      v-desc (light-core/verify-bootstrap-descriptor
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
