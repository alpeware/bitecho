(ns bitecho.wave18d-remaining-env2-wire-sites-test
  "Wave 18D (`FEAT-WAVE18D-REMAINING-ENV2-WIRE-SITES`, caught by Hive `soak-suite-v1.11`
   `:s-env2-all-shells-wire`): RED-first generative + static-ratchet tests ensuring the last
   3 outbound agent-envelope serialization sites (`light_node_shared.cljc` `make-validator-send-fn`
   + `make-ingress-on-connection-fn` `peer-send!`, and `http.clj` `on-bridge-msg` relay replication)
   route through zero-backref `core-mesh/encode-agent-envelope-wire`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.light-node-shared :as lns]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]])
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-ed-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave18d-ed25519-seed"))))

(def ^:private test-ed-pub-hex
  (basalt/bytes->hex (:public test-ed-kp)))

(def ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(def ^:private test-mldsa-kp
  (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "wave18d-mldsa65-seed"))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-mldsa-kp)
   :signer-sk (:private-key test-mldsa-kp)})

(def ^:private gen-safe-token
  (gen/fmap (fn [s] (str "w18d-" s))
            (gen/not-empty gen/string-alphanumeric)))

(defn- bytes-pred
  [x]
  #?(:clj (bytes? x)
     :cljs (instance? js/Uint8Array x)))

(defspec ^{:doc "Wave 18D: lns/make-validator-send-fn and lns/make-ingress-on-connection-fn peer-send! emit zero-backref canonical bytes for signed v2 envelopes while preserving v1 and raw-bytes pass-through."}
  prop-validator-and-ingress-send-fn-zero-backref-v2 25
  (prop/for-all [req-id gen-safe-token
                 n (gen/choose 1 50000)]
                (let [req {:bitecho/type :rpc-req
                           :type :rpc-req
                           :req-id req-id
                           :op :pointer-get
                           :payload {:seq n}
                           :ts-ms 1797990000000}
                      det-v2 (core-mesh/wrap-agent-event-detailed
                              req test-ed-pub-hex test-ed-priv-bytes nil
                              {:envelope-v2-emit? true
                               :peer-id "ns1"
                               :peer-supports-v2? true
                               :net-uri env2/default-net-uri
                               :mldsa65-signer test-mldsa-signer})
                      det-v1 (core-mesh/wrap-agent-event-detailed
                              req test-ed-pub-hex test-ed-priv-bytes nil
                              {:envelope-v2-emit? false})
                      env-v2 (:envelope det-v2)
                      env-v1 (:envelope det-v1)
                      canon-v2 (env2/canonical-envelope-v2-bytes env-v2)
                      ;; 1. Exercise real lns/make-validator-send-fn
                      val-sent (atom [])
                      val-send! (lns/make-validator-send-fn
                                 :fake-client
                                 (atom 0)
                                 {}
                                 {:bytes-pred bytes-pred
                                  :api-send! (fn [_ payload _] (swap! val-sent conj payload))})
                      val-v2-ok? (val-send! env-v2)
                      val-v1-ok? (val-send! env-v1)
                      val-raw-ok? (val-send! canon-v2)
                      [val-b-v2 val-b-v1 val-b-raw] @val-sent
                      ;; 2. Exercise real lns/make-ingress-on-connection-fn peer-send!
                      ing-sent (atom [])
                      ing-admitted (atom nil)
                      ing-peers (atom {})
                      on-conn! (lns/make-ingress-on-connection-fn
                                {:pubkey-hex test-ed-pub-hex
                                 :privkey-bytes test-ed-priv-bytes}
                                {}
                                ing-peers
                                {:bytes-pred bytes-pred
                                 :peer-node-key (fn [_] "peer-1")
                                 :set-max-message-size! (fn [_] nil)
                                 :api-send! (fn [_ payload _] (swap! ing-sent conj payload))
                                 :api-close! (fn [_] nil)
                                 :api-set-callbacks! (fn [_ _] nil)
                                 :admit-bounded-peer! (fn [_ _ entry _ _ _] (reset! ing-admitted entry))})
                      _ (on-conn! :fake-peer-node)
                      peer-send! (:send-fn @ing-admitted)
                      ing-v2-ok? (peer-send! env-v2)
                      ing-v1-ok? (peer-send! env-v1)
                      [ing-b-v2 ing-b-v1] @ing-sent
                      dec-val-v2 (env2/decode-inbound-wire-v1-or-v2 val-b-v2 {:net-uri env2/default-net-uri})
                      dec-val-v1 (env2/decode-inbound-wire-v1-or-v2 val-b-v1 {:net-uri env2/default-net-uri})
                      dec-ing-v2 (env2/decode-inbound-wire-v1-or-v2 ing-b-v2 {:net-uri env2/default-net-uri})
                      dec-ing-v1 (env2/decode-inbound-wire-v1-or-v2 ing-b-v1 {:net-uri env2/default-net-uri})]
                  (and val-v2-ok? val-v1-ok? val-raw-ok?
                       ing-v2-ok? ing-v1-ok?
                       (= (vec canon-v2) (vec val-b-v2))
                       (= (vec canon-v2) (vec val-b-raw))
                       (= (vec canon-v2) (vec ing-b-v2))
                       (:ok? dec-val-v2) (= 2 (:wire-version dec-val-v2)) (= :rpc/call (:type dec-val-v2))
                       (:ok? dec-val-v1) (= 1 (:wire-version dec-val-v1))
                       (:ok? dec-ing-v2) (= 2 (:wire-version dec-ing-v2)) (= :rpc/call (:type dec-ing-v2))
                       (:ok? dec-ing-v1) (= 1 (:wire-version dec-ing-v1))))))

#?(:clj
   (deftest wave18d-all-outbound-envelope-sites-zero-raw-encode-wire-test
     (testing "Wave 18D ratchet: 0 raw (fressian/encode-wire env|payload|envelope|wrapped) calls across all 4 outbound shells"
       (let [shells ["src/bitecho/node_main.cljs"
                     "src/bitecho/shell/light_node.clj"
                     "src/bitecho/shell/light_node_shared.cljc"
                     "src/bitecho/shell/http.clj"]]
         (doseq [rel shells]
           (let [src (slurp (io/file rel))
                 bad-hits (re-seq #"\(fressian/encode-wire\s+(?:env|envelope|payload|wrapped)\b" src)
                 canon-hits (re-seq #"core-mesh/encode-agent-envelope-wire" src)]
             (is (empty? bad-hits) (str "Found raw agent-envelope fressian/encode-wire in " rel ": " (vec bad-hits)))
             (is (pos? (count canon-hits)) (str "Missing core-mesh/encode-agent-envelope-wire in " rel))))))))
