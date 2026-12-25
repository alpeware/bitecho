(ns bitecho.wave19b-browser-env2-wire-test
  "Wave 19B (`FEAT-WAVE19B-BROWSER-ENV2-WIRE`, final pre-Stage-C browser outbound zero-backref
   Envelope v2 wire serialization): RED-first generative, CLJS `send-webrtc-envelope!`, and
   static-ratchet tests across `src/bitecho/shell/browser.cljc` and `src/bitecho/browser_main.cljs`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            #?(:cljs [bitecho.shell.browser :as browser])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-ed-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave19b-ed25519-seed"))))

(def ^:private test-ed-pub-hex
  (basalt/bytes->hex (:public test-ed-kp)))

(def ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(def ^:private test-mldsa-kp
  (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "wave19b-mldsa65-seed"))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-mldsa-kp)
   :signer-sk (:private-key test-mldsa-kp)})

(def ^:private gen-safe-token
  (gen/fmap (fn [s] (str "w19b-" s))
            (gen/not-empty gen/string-alphanumeric)))

(defn- make-signed-envelopes
  [req-id n]
  (let [req {:bitecho/type :rpc-req
             :type :rpc-req
             :req-id req-id
             :op :pointer-get
             :payload {:seq n}
             :ts-ms 1797992800000}
        det-v2 (core-mesh/wrap-agent-event-detailed
                req test-ed-pub-hex test-ed-priv-bytes nil
                {:envelope-v2-emit? true
                 :peer-id "ns1"
                 :peer-supports-v2? true
                 :net-uri env2/default-net-uri
                 :mldsa65-signer test-mldsa-signer})
        det-v1 (core-mesh/wrap-agent-event-detailed
                req test-ed-pub-hex test-ed-priv-bytes nil
                {:envelope-v2-emit? false})]
    {:env-v2 (:envelope det-v2)
     :env-v1 (:envelope det-v1)
     :wire-v2 (:wire-version det-v2)}))

(defspec ^{:doc "Wave 19B: canonical browser outbound encoder emits zero-backref bytes for signed v2 envelopes while preserving v1 fallback and failing closed against naive JVM backref encoding."}
  prop-browser-encode-agent-envelope-wire-zero-backref 25
  (prop/for-all [req-id gen-safe-token
                 n (gen/choose 1 50000)]
                (let [{:keys [env-v2 env-v1 wire-v2]} (make-signed-envelopes req-id n)
                      canon-v2 (env2/canonical-envelope-v2-bytes env-v2)
                      good-v2 (core-mesh/encode-agent-envelope-wire env-v2)
                      good-v1 (core-mesh/encode-agent-envelope-wire env-v1)
                      dec-v2 (env2/decode-inbound-wire-v1-or-v2 good-v2 {:net-uri env2/default-net-uri})
                      dec-v1 (env2/decode-inbound-wire-v1-or-v2 good-v1 {:net-uri env2/default-net-uri})
                      jvm-backref-rejected?
                      #?(:clj (let [bad-dec (env2/decode-inbound-wire-v1-or-v2
                                             (fressian/encode-wire env-v2)
                                             {:net-uri env2/default-net-uri})]
                                (and (not (:ok? bad-dec))
                                     (= :env2-forbidden-wire-backref (:error bad-dec))))
                         :cljs true)]
                  (and (= :v2 wire-v2)
                       (= (vec canon-v2) (vec good-v2))
                       (:ok? dec-v2)
                       (= 2 (:wire-version dec-v2))
                       (= :rpc/call (:type dec-v2))
                       (:ok? dec-v1)
                       (= 1 (:wire-version dec-v1))
                       jvm-backref-rejected?))))

#?(:cljs
   (deftest send-webrtc-envelope-zero-backref-cljs-test
     (testing "Wave 19B CLJS: shell.browser/send-webrtc-envelope! emits canonical zero-backref bytes for signed v2 and preserves v1"
       (let [sent (atom [])
             mock-dc #js {:readyState "open"
                          :send (fn [payload] (swap! sent conj payload))}
             conn-atom (atom (assoc (browser/initial-conn-state)
                                    :phase :open
                                    :channel mock-dc))
             {:keys [env-v2 env-v1]} (make-signed-envelopes "w19b-cljs-1" 42)
             canon-v2 (env2/canonical-envelope-v2-bytes env-v2)
             r2 (browser/send-webrtc-envelope! conn-atom env-v2)
             r1 (browser/send-webrtc-envelope! conn-atom env-v1)
             [b2 b1] @sent
             d2 (env2/decode-inbound-wire-v1-or-v2 b2 {:net-uri env2/default-net-uri})
             d1 (env2/decode-inbound-wire-v1-or-v2 b1 {:net-uri env2/default-net-uri})]
         (is (true? (:ok? r2)))
         (is (true? (:ok? r1)))
         (is (= (vec canon-v2) (vec b2)))
         (is (true? (:ok? d2)))
         (is (= 2 (:wire-version d2)))
         (is (= :rpc/call (:type d2)))
         (is (true? (:ok? d1)))
         (is (= 1 (:wire-version d1)))))))

#?(:clj
   (deftest wave19b-browser-shells-zero-raw-encode-wire-ratchet-test
     (testing "Wave 19B ratchet: 0 raw outbound envelope fressian/encode-wire calls across shell/browser.cljc and browser_main.cljs"
       (let [browser-shell-src (slurp (io/file "src/bitecho/shell/browser.cljc"))
             browser-main-src (slurp (io/file "src/bitecho/browser_main.cljs"))
             raw-pat #"\(fressian/encode-wire\s+(?:env|bind-env|signed-env|q-env|envelope|payload|wrapped|msg)\b"
             bad-shell (re-seq raw-pat browser-shell-src)
             bad-main (re-seq raw-pat browser-main-src)
             canon-shell (re-seq #"core-mesh/encode-agent-envelope-wire" browser-shell-src)
             canon-main (re-seq #"core-mesh/encode-agent-envelope-wire" browser-main-src)
             single-auth-main (re-seq #"\(encode-browser-wire-envelope!\s" browser-main-src)]
         (is (empty? bad-shell)
             (str "Found raw outbound fressian/encode-wire in shell/browser.cljc: " (vec bad-shell)))
         (is (empty? bad-main)
             (str "Found raw outbound fressian/encode-wire in browser_main.cljs: " (vec bad-main)))
         (is (>= (count canon-shell) 1)
             (str "Expected >= 1 core-mesh/encode-agent-envelope-wire in shell/browser.cljc, got " (count canon-shell)))
         (is (and (>= (count canon-main) 1)
                  (>= (+ (count canon-main) (count single-auth-main)) 7))
             (str "Expected single-authority encode-browser-wire-envelope! + core-mesh/encode-agent-envelope-wire >= 7 in browser_main.cljs, got "
                  (count canon-main) "+" (count single-auth-main)))
         (is (str/includes? browser-shell-src "(fressian/encode-wire clean-state)")
             "Local persistence serialization (clean-state) must remain untouched")))))
