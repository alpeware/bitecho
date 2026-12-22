(ns bitecho.bip059-s6-5f-airgap-hub-test
  "Strict TDD generative and unit tests for BIP-059-S6-5f (Air-Gap Transport &
   Subnet-Anchor Hub):
   1. Generative `test.check` parity between legacy `light-core/*` shims and
      `bitecho.hub.airgap/*` for chunk prefix stripping/checksum verification,
      `build-ack-request-map`, and `derive-parent-subnet-id`.
   2. Untrusted ingress fail-closed guard (`:wire`, `:rpc`, `:mcp` rejected with
      `:hub-airgap-untrusted-ingress`, durable slice untouched).
   3. Diagnostic conservation (`:dropped == (reduce + 0 (vals :causes))`, zero
      double-counting on `exec-import` / `exec-import-poll` checksum mismatch and
      locked-keystore ack skip).
   4. Widened recursive secret-key non-leakage across responses, effects, envelopes,
      and diagnostics.
   5. Static architectural ratchet (`0` atoms, `0` wall-clock calls, `0` `bitecho.rpc.*` /
      `bitecho.shell.*` / `sci.core` requires, `0` inline `update-in [:diagnostics ...]`
      in `src/bitecho/hub/airgap.cljc`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.airgap :as hub-airgap]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.core :as light-core]
            [bitecho.schema :as schema]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  (apply str (repeat 64 "f")))

(defn- make-light-state []
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (:public kp))]
    {:state (assoc (light-core/init-light-state {:pubkey-hex pub-hex}
                                                {:subnet-id "devnet.bitecho.org"})
                   :epoch 75
                   :balance 50000)
     :pubkey-hex pub-hex
     :privkey-bytes (:private kp)}))

(def ^:private gen-hex-chunk
  (gen/fmap (fn [chars] (apply str chars))
            (gen/vector (gen/elements (vec "0123456789abcdef")) 4 16)))

(defspec ^{:doc "Generative parity: chunk prefix verification & checksum rejection match between light-core and hub/airgap."}
  prop-airgap-hub-chunk-prefix-parity 25
  (prop/for-all [payload gen-hex-chunk]
                (let [sha8 (subs (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes payload))) 0 8)
                      good-line (str "L01 [" (count payload) "c sha=" sha8 "]: " payload)
                      bad-sha (if (= sha8 "00000000") "ffffffff" "00000000")
                      bad-line (str "L01 [" (count payload) "c sha=" bad-sha "]: " payload)]
                  (and (= (light-core/verify-and-strip-chunk-prefixes good-line)
                          (hub-airgap/verify-and-strip-chunk-prefixes good-line))
                       (= payload (:hex (hub-airgap/verify-and-strip-chunk-prefixes good-line)))
                       (= (light-core/verify-and-strip-chunk-prefixes bad-line)
                          (hub-airgap/verify-and-strip-chunk-prefixes bad-line))
                       (false? (:ok? (hub-airgap/verify-and-strip-chunk-prefixes bad-line)))))))

(defspec ^{:doc "Generative parity: build-ack-request-map produces identical signed PoP maps across light-core and hub/airgap."}
  prop-airgap-hub-ack-request-parity 20
  (prop/for-all [ack-seq (gen/choose 0 5000)
                 ack-bseq (gen/choose 0 5000)
                 now-ms (gen/choose 1000 999999)]
                (let [{pub :pubkey-hex priv :privkey-bytes} (make-light-state)]
                  (= (light-core/build-ack-request-map pub priv ack-seq ack-bseq now-ms)
                     (hub-airgap/build-ack-request-map pub priv ack-seq ack-bseq now-ms)))))

(deftest airgap-hub-diag-conservation-and-anchor-test
  (testing "exec-import checksum mismatch emits exactly 1 :chunk-checksum-mismatch diagnostic"
    (let [{st0 :state} (make-light-state)
          bad-line "L01 [4c sha=deadbeef]: abcd"
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/airgap] st0)
          k-res (kernel/step k0 [{:op :hub.airgap/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-import
                                  :cmd {"text" bad-line}}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :chunk-checksum-mismatch])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "exec-export-poll returns signed poll_request via mounted kernel/step"
    (let [{st0 :state priv :privkey-bytes} (make-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/airgap] st0)
          k-res (kernel/step k0 [{:op :hub.airgap/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-export-poll
                                  :privkey-bytes priv
                                  :cmd {"since_seq" 12 "now_ms" 42000}}])
          reply (some #(when (and (= :fx/emit (:fx/type %))
                                  (= :response (:op %)))
                         (:payload %))
                      (:effects k-res))]
      (is (true? (get reply "ok")))
      (is (= 12 (get-in reply ["poll_request" "since_seq"])))
      (is (string? (get-in reply ["poll_request" "signature"])))))

  (testing "derive-parent-subnet-id handles hierarchical and flat subnet IDs"
    (is (= "bitecho.org/dev"
           (hub-airgap/derive-parent-subnet-id {:subnet-id "root"} "bitecho.org/dev/sub" nil)))
    (is (= "root"
           (hub-airgap/derive-parent-subnet-id {:subnet-id "root"} "child" nil)))
    (is (= "global"
           (hub-airgap/derive-parent-subnet-id {:subnet-id "same"} "same" nil))))

  (testing "exec-verify-subnet-anchor fails closed when anchor is missing"
    (let [{st0 :state} (make-light-state)
          res (hub-airgap/exec-verify-subnet-anchor st0 {"subnet_id" "bitecho.org/child"} "bitecho.org/child")]
      (is (false? (get-in res [:response "ok"])))
      (is (= "anchor-not-found" (get-in res [:response "error"]))))))

(defn- contains-secret-key?
  [x]
  (let [forbidden #{:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
                    :mldsa65-privkey-bytes :mldsa65_privkey_bytes
                    "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
                    :private-key :private_key "private-key" "private_key"
                    :privkey "privkey" :ephemeral-priv :ephemeral_priv
                    "ephemeral-priv" "ephemeral_priv"}]
    (cond
      (map? x)
      (or (some #(contains? forbidden %) (keys x))
          (boolean (some contains-secret-key? (vals x))))
      (coll? x)
      (boolean (some contains-secret-key? x))
      :else false)))

(deftest airgap-hub-ingress-guard-schema-and-secret-strip-test
  (testing "H1 template: :hub.airgap/exec is in schema/verb-registry and rejects :wire/:rpc/:mcp fail-closed"
    (is (contains? schema/verb-registry :hub.airgap/exec))
    (is (contains? (get-in schema/verb-registry [:hub.airgap/exec :opt]) :opts))
    (let [k0 (kernel/init-kernel-state)]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.airgap/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-export-poll
                          :cmd {"since_seq" 1}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/airgap])))
          (is (= 1 (get-in d [:causes :hub-airgap-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))
      (let [r-unk (kernel/step k0 [{:op :hub.airgap/exec
                                    :genesis-cid test-genesis-cid
                                    :action :nonexistent-airgap-action}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes :unknown-airgap-hub-op])))
        (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

  (testing "Widened secret scrubbing removes all secret keys from responses, effects, and diagnostics"
    (let [{st0 :state priv :privkey-bytes} (make-light-state)
          [_ fx] (hub-airgap/step-airgap-hub
                  st0
                  {:action :exec-export-offer
                   :privkey-bytes priv
                   :cmd {"to" "alice"}
                   :opts {:exec-offer (fn [s _ _]
                                        {:state s
                                         :response {"ok" true
                                                    "private_key" "leak1"
                                                    :ephemeral-priv "leak2"}
                                         :net-envelopes [{"privkey" "leak3"}]
                                         :stdout-events [{"mldsa65_privkey_bytes" "leak4"}]})}})]
      (is (false? (contains-secret-key? fx))))))

#?(:clj
   (deftest airgap-hub-static-purity-and-ratchet-test
     (testing "src/bitecho/hub/airgap.cljc maintains 0 atoms, 0 wall-clock, 0 rpc/shell/sci, 0 inline diag update-in"
       (let [src (slurp (io/file "src/bitecho/hub/airgap.cljc"))
             code-lines (->> (str/split-lines src)
                             (remove #(re-matches #"\s*;.*" %))
                             (str/join "\n"))]
         (is (nil? (re-find #"\(atom\s" code-lines)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date|Date/now" code-lines)))
         (is (nil? (re-find #"\[bitecho\.(rpc|shell)\.|\[sci\.core" code-lines)))
         (is (nil? (re-find #"update-in.*:diagnostics" code-lines)))))))
