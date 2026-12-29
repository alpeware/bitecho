(ns bitecho.wave32a-pre-c1-and-ns1-hardening-test
  (:require
   #?(:clj [clojure.java.io :as io])
   [bitecho.basalt.core :as basalt]
   [bitecho.core.mesh :as core-mesh]
   [bitecho.core.record :as record]
   [bitecho.crypto :as crypto]
   [bitecho.crypto.principal :as principal]
   [bitecho.rpc.envelope-v2 :as env2]
   #?(:clj [clojure.string :as str])
   [clojure.test :refer [deftest is testing]]
   [clojure.test.check :as tc]
   [clojure.test.check.generators :as gen]
   [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Wave 32A: 31A L1 Static Ratchet (No :allow-self-signed-root? true in src/)
;; =============================================================================

#?(:clj
   (deftest wave32a-31a-l1-no-self-signed-root-in-src-ratchet
     (testing "No production src/ file may pass :allow-self-signed-root? true (31A L1 ratchet)"
       (let [src-files (->> (file-seq (io/file "src"))
                            (filter #(.isFile ^java.io.File %))
                            (filter #(re-find #"\.clj[cs]?$" (.getName ^java.io.File %))))
             offenders (for [^java.io.File f src-files
                             :let [txt (slurp f)]
                             :when (re-find #":allow-self-signed-root\?\s+true" txt)]
                         (.getPath f))]
         (is (seq src-files) "Expected non-empty src/ file scan")
         (is (empty? offenders)
             (str "Production src/ files must never pass :allow-self-signed-root? true: "
                  (pr-str offenders)))))))

;; =============================================================================
;; 2. Wave 32A: ns1 Pre-Unlock Ephemeral :query-chain-state Anon Hash Clear
;; =============================================================================

#?(:clj
   (deftest wave32a-full-node-ephemeral-query-clears-anon-hash-without-sender
     (testing "full_node_main.cljs clears :anon-source-hashes for unsigned :query-chain-state without granting DTLS auth credit"
       (let [txt (slurp (io/file "src/bitecho/full_node_main.cljs"))
             mesh-sh (slurp (io/file "src/bitecho/shell/server_shared.cljc"))]
         (is (or (re-find #"\(when\s+\(and\s+ephemeral-rpc\?\s+\(or\s+sender\s+query-only\?\)\s+\(core-mesh/anon-conn-key\?\s+@conn-key\)\)" txt)
                 (and (str/includes? txt "server-shared/make-shared-agent-connection-handler")
                      (str/includes? txt ":on-ephemeral-anon!")
                      (re-find #"\(when\s+\(and\s+on-ephemeral-anon!\s+ephemeral-rpc\?\s+\(or\s+sender\s+query-only\?\)\s+\(core-mesh/anon-conn-key\?\s+@conn-key\)\)" mesh-sh)))
             "full_node_main.cljs (via server_shared/make-shared-agent-connection-handler) must clear :anon-source-hashes for ephemeral-rpc? when (or sender query-only?) so pre-unlock browser :query-chain-state never triggers false dtls-unauth-idle-reap-strike bans")
         (is (or (re-find #"\(when\s+\(and\s+sender\s+\(not\s+ephemeral-rpc\?\)\s+\(core-mesh/anon-conn-key\?\s+@conn-key\)" txt)
                 (and (str/includes? txt "server-shared/make-shared-agent-connection-handler")
                      (re-find #"\(when\s+\(and\s+sender\s+\(not\s+ephemeral-rpc\?\)\s+\(core-mesh/anon-conn-key\?\s+@conn-key\)" mesh-sh)))
             "Ephemeral queries must still never earn shared-NAT DTLS auth credit or promote :anon conn-key")))))

;; =============================================================================
;; 3. Wave 32A: leader-term 0 Golden Vectors (Envelope v2 + Pointer Fencing)
;; =============================================================================

(defn- make-test-consensus-env2
  [from-pid]
  {:v 2
   :t :chain/consensus
   :id "w32a-leader-term-0-golden"
   :net env2/default-net-uri
   :from from-pid
   :to {:kind :validator :id "node1"}
   :cap {:min-v 1 :max-v 2}
   :epoch 345400
   :body {:kind :vote :view 1 :epoch 345400
          :block-cid "0000000000000000000000000000000000000000000000000000000000000001"}})

(deftest wave32a-leader-term-0-envelope-v2-golden-vectors
  (let [seed #?(:clj (byte-array (map unchecked-byte (range 21 53)))
                :cljs (js/Uint8Array. (clj->js (vec (range 21 53)))))
        kp (crypto/pure-ed25519-keypair seed)
        pub-hex (basalt/bytes->hex (:public kp))
        pid (principal/canonical-principal-id pub-hex {:allow-v0? true})
        env (make-test-consensus-env2 pid)
        wire-bytes (core-mesh/encode-agent-envelope-wire env)]
    (testing "ShellDtlsAttestation with :term 0 (genesis/bootstrap) is accepted when enforced"
      (let [att0 (env2/make-dtls-attestation
                  {:peer-fp "00:11:22:33" :peer-pubkey "aa" :dtls-version "DTLSv1.3"
                   :dtls-group "X25519MLKEM768" :generation 1 :term 0})
            res (env2/decode-inbound-wire-v1-or-v2
                 wire-bytes
                 {:envelope-v2-read? true
                  :expected-net env2/default-net-uri
                  :enforce-dtls-attestation? true
                  :dtls-attestation att0})]
        (is (= 0 (:term att0)))
        (is (true? (:ok? res)) (str "Expected term 0 accepted, got: " (pr-str res)))
        (is (= 0 (get-in res [:envelope :dtls-attestation :term])))))

    (testing "ShellDtlsAttestation with :term 1 is accepted when enforced"
      (let [att1 (env2/make-dtls-attestation
                  {:peer-fp "00:11:22:33" :peer-pubkey "aa" :dtls-version "DTLSv1.3"
                   :dtls-group "X25519MLKEM768" :generation 1 :term 1})
            res (env2/decode-inbound-wire-v1-or-v2
                 wire-bytes
                 {:envelope-v2-read? true
                  :expected-net env2/default-net-uri
                  :enforce-dtls-attestation? true
                  :dtls-attestation att1})]
        (is (= 1 (:term att1)))
        (is (true? (:ok? res)))))

    (testing "Negative :term -1 and non-integer :term fail closed with :env2-consensus-unverified"
      (doseq [bad-term [-1 -42 "0" nil :zero]]
        (let [att-bad (env2/make-dtls-attestation
                       {:peer-fp "00:11:22:33" :peer-pubkey "aa" :dtls-version "DTLSv1.3"
                        :dtls-group "X25519MLKEM768" :generation 1 :term bad-term})
              res (env2/decode-inbound-wire-v1-or-v2
                   wire-bytes
                   {:envelope-v2-read? true
                    :expected-net env2/default-net-uri
                    :enforce-dtls-attestation? true
                    :dtls-attestation att-bad})]
          (is (nil? (:term att-bad)) (str "Expected nil :term for bad-term " (pr-str bad-term)))
          (is (false? (:ok? res)))
          (is (= :env2-consensus-unverified (:error res))))))))

(deftest wave32a-leader-term-0-pointer-fencing-generative-test
  (testing "Lexicographic [leader-term seq] ordering handles term 0 cleanly across generative sequences"
    (let [res (tc/quick-check
               50
               (prop/for-all
                [t0 (gen/elements [0 0 1 2 3])
                 s0 (gen/choose 1 100)
                 t1 (gen/elements [0 1 2 3])
                 s1 (gen/choose 1 100)]
                (let [p0 {:pointer/leader-term t0 :pointer/seq s0 :pointer/target "a"}
                      p1 {:pointer/leader-term t1 :pointer/seq s1 :pointer/target "b"}
                      ord (record/compare-record-order p0 p1 {:principal-type :leader})
                      cmp (let [ct (compare (long t1) (long t0))]
                            (if (zero? ct) (compare (long s1) (long s0)) ct))
                      expected (cond (pos? cmp) :advance
                                     (neg? cmp) :stale
                                     :else :equivocation)]
                  (= ord expected))))]
      (is (true? (:pass? res)) (pr-str res)))))
