(ns bitecho.wave19a-full-node-env2-wire-test
  "Wave 19A (`FEAT-WAVE19A-FINAL-ENV2-SHELL-WIRE-FULL-NODE-AND-BROWSER`, Rule 1 Strict TDD):
   1. Generative zero-backref v2 relay-replication roundtrip proof (matching `full_node_main.cljs`
      `on-bridge-msg` -> `replicate-relay-to-peers!` wire encoding path).
   2. Static ratchet ensuring `src/bitecho/full_node_main.cljs` has 0 raw outbound envelope
      `fressian/encode-wire` calls (`env|bind-env|signed-env|envelope|payload|wrapped|msg`),
      routes `payload` through `core-mesh/encode-agent-envelope-wire`, and preserves the
      S6-final `<= 5` atom ceiling."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-ed-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave19a-ed25519-seed"))))

(def ^:private test-ed-pub-hex
  (basalt/bytes->hex (:public test-ed-kp)))

(def ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(def ^:private test-mldsa-kp
  (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "wave19a-mldsa65-seed"))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-mldsa-kp)
   :signer-sk (:private-key test-mldsa-kp)})

(def ^:private gen-safe-id
  (gen/fmap #(str "w19a-" %) (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "Wave 19A: Relay-replication wire serialization via core-mesh/encode-agent-envelope-wire emits zero-backref canonical v2 bytes accepted by strict v2 decoders (where naive fressian/encode-wire fails with :env2-forbidden-wire-backref), while preserving v1 and pre-encoded byte pass-through."}
  prop-full-node-relay-replication-env2-zero-backref 30
  (prop/for-all [req-id gen-safe-id
                 seq-num (gen/choose 1 100000)]
                (let [req {:bitecho/type :rpc-req
                           :type :rpc-req
                           :req-id req-id
                           :op :pointer-get
                           :payload {:seq seq-num}
                           :ts-ms 1797993000000}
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
                      ;; Mirror full_node_main.cljs on-bridge-msg relay replication path
                      encode-payload (fn [payload]
                                       (if (fressian/bytes? payload)
                                         payload
                                         (core-mesh/encode-agent-envelope-wire payload)))
                      v2-bytes (encode-payload env-v2)
                      v2-pass-bytes (encode-payload v2-bytes)
                      v1-bytes (encode-payload env-v1)
                      wire-hex (basalt/bytes->hex v2-bytes)
                      redecoded-bytes (basalt/hex->bytes wire-hex)
                      dec-v2 (env2/decode-inbound-wire-v1-or-v2 redecoded-bytes {:net-uri env2/default-net-uri})
                      dec-v1 (env2/decode-inbound-wire-v1-or-v2 v1-bytes {:net-uri env2/default-net-uri})
                      bad-dec (env2/decode-inbound-wire-v1-or-v2 (fressian/encode-wire env-v2) {:net-uri env2/default-net-uri})]
                  (and (= :v2 (:wire-version det-v2))
                       (= (vec v2-bytes) (vec v2-pass-bytes))
                       (:ok? dec-v2)
                       (= 2 (:wire-version dec-v2))
                       (= :rpc/call (:type dec-v2))
                       (:ok? dec-v1)
                       (= 1 (:wire-version dec-v1))
                       (not (:ok? bad-dec))
                       (= :env2-forbidden-wire-backref (:error bad-dec))))))

(deftest wave19a-full-node-zero-raw-outbound-envelope-encode-wire-ratchet-test
  (testing "Wave 19A ratchet: full_node_main.cljs has 0 raw outbound envelope fressian/encode-wire calls, routes relay replication through core-mesh/encode-agent-envelope-wire, and preserves <= 5 atom ceiling"
    (let [src (slurp (io/file "src/bitecho/full_node_main.cljs"))
          shared-src (slurp (io/file "src/bitecho/shell/server_shared.cljc"))
          bad-hits (re-seq #"\(fressian/encode-wire\s+(?:env|bind-env|signed-env|envelope|payload|wrapped|msg)\b" src)
          canon-hits (re-seq #"core-mesh/encode-agent-envelope-wire" src)
          shared-canon-hits (re-seq #"core-mesh/encode-agent-envelope-wire" shared-src)
          atom-count (count (re-seq #"\(atom\b" src))]
      (is (empty? bad-hits) (str "Found raw outbound envelope fressian/encode-wire in full_node_main.cljs: " (vec bad-hits)))
      (is (or (str/includes? src "(core-mesh/encode-agent-envelope-wire payload)")
              (and (str/includes? src "server-shared/handle-colocated-bridge-msg!")
                   (str/includes? shared-src "(core-mesh/encode-agent-envelope-wire payload)")))
          "Expected on-bridge-msg relay replication to use core-mesh/encode-agent-envelope-wire")
      (is (>= (+ (count canon-hits)
                 (if (str/includes? src "server-shared/handle-colocated-bridge-msg!")
                   (count shared-canon-hits)
                   0))
              3)
          (str "Expected >= 3 core-mesh/encode-agent-envelope-wire sites across full_node_main.cljs + server_shared.cljc, got " (count canon-hits)))
      (is (<= atom-count 5) (str "S6-final atom ceiling breached: " atom-count)))))
