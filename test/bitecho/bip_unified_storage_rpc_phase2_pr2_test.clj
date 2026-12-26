(ns bitecho.bip-unified-storage-rpc-phase2-pr2-test
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 2 — Strict TDD (Rules 1, 2, 5):
   Server handler wiring across JVM (`bitecho.shell.http/build-jvm-rpc-ctx`) and
   Node.js (`src/bitecho/full_node_main.cljs`) for:
   - Stateless `:blob-put-chunk` (up to 192 KiB binary, verified outer `:sender`)
   - Hardened `:blob-put` & `:pointer-put` (verified outer `:sender` + multisig
     `pointer-sender-authorized?` against ACL quorum signers, fail-closed)
   - Shadow/Enforce idempotent storage metering (`:storage-metering-atom`)
   - `:wire` verified sender binding in `full_node_main.cljs`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.http :as jvm-http]
            [bitecho.shell.infra :as shell-infra]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(defn- gen-kp []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- make-bytes
  [n fill-byte]
  (let [arr (byte-array n)]
    (when (pos? n)
      (java.util.Arrays/fill arr (unchecked-byte fill-byte)))
    arr))

(deftest extract-quorum-signers-for-pointer-test
  (testing "extracts ACL-verified quorum signers for matching path pattern and ignores untrusted proof signers"
    (let [policy {:subnet/path-acl
                  [{:pattern "config/devnet/*"
                    :principal {:type :quorum
                                :threshold 2
                                :signers #{"nexus-pk" "vector-pk" "axiom-pk"}}}
                   {:pattern "plans/*"
                    :principal {:type :allowlist
                                :signers #{"lumen-pk"}}}]}
          q-ptr {:pointer/path "config/devnet/active.edn"}
          a-ptr {:pointer/path "plans/foo.md"}
          unmatched-ptr {:pointer/path "other/bar.md"}]
      (is (= #{"nexus-pk" "vector-pk" "axiom-pk"}
             (rpc/extract-quorum-signers-for-pointer policy q-ptr)))
      (is (= #{"lumen-pk"}
             (rpc/extract-quorum-signers-for-pointer policy a-ptr)))
      (is (empty? (rpc/extract-quorum-signers-for-pointer policy unmatched-ptr)))
      (is (empty? (rpc/extract-quorum-signers-for-pointer nil q-ptr))))))

(deftest jvm-rpc-blob-put-chunk-and-shadow-metering-test
  (testing "JVM build-jvm-rpc-ctx wires :blob-put-chunk with verified outer sender, 192 KiB binary, and idempotent shadow metering"
    (let [agent (gen-kp)
          relay-atom (atom (relay/init-relay-state))
          meter-atom (atom (rpc/init-storage-metering-state))
          submitted (atom [])
          subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 10 :data {:blobs {:entries {}} :pointers {}}})
          fake-rt {:subnet-atom subnet-atom}
          chunk-192k (make-bytes rpc/max-blob-chunk-bytes 0x42)
          cid (crypto/sha256-hex chunk-192k)
          req (rpc/make-rpc-req "put-192k" :blob-put-chunk
                                {:cid cid
                                 :bytes chunk-192k
                                 :sender "spoofed-payload-sender"
                                 :media-type "application/octet-stream"})
          env (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent))
          wire-bytes (fressian/encode-wire env)
          cfg {:storage-metering-atom meter-atom
               :storage-metering-policy {:metering-mode :shadow
                                         :write-ech-per-kib 2
                                         :read-ech-per-kib 1}}]
      (with-redefs [shell-infra/submit-event!
                    (fn [_rt ev]
                      (swap! submitted conj ev)
                      {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx relay-atom fake-rt cfg)
              out1 (rpc/try-dispatch-relay-rpc-envelope wire-bytes rpc-ctx {})
              out2 (rpc/try-dispatch-relay-rpc-envelope wire-bytes rpc-ctx {})]
          (is (true? (:handled? out1)))
          (is (= 200 (:status out1)))
          (is (true? (get-in out1 [:rpc-res :ok?])))
          (is (= cid (get-in out1 [:rpc-res :data :cid])))
          (is (true? (get-in out1 [:rpc-res :data :stored?])))
          (is (= rpc/max-blob-chunk-bytes (get-in out1 [:rpc-res :data :bytes_received])))
          ;; Verified outer sender used, NEVER spoofed payload :sender
          (is (= (:principal-id (env2-h/signer-for-key (:privkey-bytes agent))) (:sender (first @submitted))))
          ;; Shadow metering logged once, retry was idempotent hit
          (is (true? (get-in out2 [:rpc-res :ok?])))
          (is (= 1 (get-in @meter-atom [:diagnostics :shadow-logged])))
          (is (= 1 (get-in @meter-atom [:diagnostics :idempotent-hits]))))))))

(deftest jvm-rpc-blob-put-chunk-enforce-metering-fail-closed-test
  (testing "JVM :blob-put-chunk fails closed in :metering-mode :enforce when voucher balance < cost"
    (let [agent (gen-kp)
          relay-atom (atom (relay/init-relay-state))
          meter-atom (atom (rpc/init-storage-metering-state))
          submitted (atom [])
          subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 10 :data {:blobs {:entries {}} :pointers {}}})
          chunk (make-bytes 4096 0x11)
          cid (crypto/sha256-hex chunk)
          req (rpc/make-rpc-req "enf-1" :blob-put-chunk {:cid cid :bytes chunk})
          env (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent))
          wire-bytes (fressian/encode-wire env)
          cfg {:storage-metering-atom meter-atom
               :storage-metering-policy {:metering-mode :enforce
                                         :write-ech-per-kib 5}}]
      (with-redefs [shell-infra/submit-event! (fn [_rt ev] (swap! submitted conj ev) {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx relay-atom {:subnet-atom subnet-atom} cfg)
              out (rpc/try-dispatch-relay-rpc-envelope wire-bytes rpc-ctx {})]
          (is (true? (:handled? out)))
          (is (false? (get-in out [:rpc-res :ok?])))
          (is (= :storage-voucher-insufficient (get-in out [:rpc-res :error])))
          (is (empty? @submitted))
          (is (= 1 (get-in @meter-atom [:diagnostics :rejected-insufficient]))))))))

(deftest jvm-rpc-pointer-put-multisig-and-spoof-fail-closed-test
  (testing "JVM :pointer-put enforces verified outer sender + ACL multisig quorum signers fail-closed"
    (let [nexus (gen-kp)
          attacker (gen-kp)
          relay-atom (atom (relay/init-relay-state))
          meter-atom (atom (rpc/init-storage-metering-state))
          submitted (atom [])
          subnet-atom (atom {:subnet-id "bitecho.org/infra"
                             :epoch 10
                             :policy {:subnet/path-acl
                                      [{:pattern "config/devnet/*"
                                        :principal {:type :quorum
                                                    :threshold 2
                                                    :signers #{(:pubkey-hex nexus)
                                                               (:principal-id (env2-h/signer-for-key (:privkey-bytes nexus)))}}}]}
                             :data {:blobs {:entries {}} :pointers {}}})
          ms-ptr {:pointer/subnet "bitecho.org/infra"
                  :pointer/path "config/devnet/active.edn"
                  :pointer/authority "w4-multisig-root"
                  :pointer/seq 73
                  :pointer/target (crypto/sha256-hex (make-bytes 8 1))
                  :pointer/proof {:proof/type :quorum
                                  :signatures {(:pubkey-hex nexus) "sig1"
                                               (:pubkey-hex attacker) "forged-sig"}}}
          req-nexus (rpc/make-rpc-req "ptr-ok" :pointer-put {:pointer ms-ptr :sender "spoof"})
          req-att (rpc/make-rpc-req "ptr-bad" :pointer-put {:pointer ms-ptr :sender (:pubkey-hex nexus)})
          env-nexus (fressian/encode-wire (env2-h/wrap-v2 req-nexus (:pubkey-hex nexus) (:privkey-bytes nexus)))
          env-att (fressian/encode-wire (env2-h/wrap-v2 req-att (:pubkey-hex attacker) (:privkey-bytes attacker)))
          cfg {:storage-metering-atom meter-atom
               :storage-metering-policy {:metering-mode :shadow :pointer-write-ech 1}}]
      (with-redefs [shell-infra/submit-event! (fn [_rt ev] (swap! submitted conj ev) {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx relay-atom {:subnet-atom subnet-atom} cfg)
              out-att (rpc/try-dispatch-relay-rpc-envelope env-att rpc-ctx {})
              out-nexus (rpc/try-dispatch-relay-rpc-envelope env-nexus rpc-ctx {})]
          ;; Attacker rejected fail-closed before submit-event!
          (is (false? (get-in out-att [:rpc-res :ok?])))
          (is (= :unauthorized-pointer-sender (get-in out-att [:rpc-res :error])))
          ;; Authorized ACL quorum member succeeds with verified outer sender
          (is (true? (get-in out-nexus [:rpc-res :ok?])))
          (is (= 1 (count @submitted)))
          (is (= (:principal-id (env2-h/signer-for-key (:privkey-bytes nexus))) (:sender (first @submitted)))))))))

(deftest nodejs-full-node-rpc-phase2-wiring-audit-test
  (testing "full_node_main.cljs delegates to server_ctx.cljc which wires :blob-put-chunk, pointer-sender-authorized?, reduce-storage-rpc-metering, and :wire :verified-sender"
    (let [node-src (slurp "src/bitecho/full_node_main.cljs")
          ctx-src (slurp "src/bitecho/rpc/server_ctx.cljc")]
      (is (str/includes? node-src "rpc-server-ctx/build-server-rpc-ctx"))
      (is (str/includes? node-src ":verified-sender"))
      (is (str/includes? ctx-src ":blob-put-chunk"))
      (is (str/includes? ctx-src "pointer-sender-authorized?"))
      (is (str/includes? ctx-src "reduce-storage-rpc-metering")))))
