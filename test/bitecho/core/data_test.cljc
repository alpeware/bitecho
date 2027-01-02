(ns bitecho.core.data-test
  "Cross-runtime (JVM + Node/CLJS) generative and unit tests for `bitecho.core.data`
   (Blob content-addressed store, pinning/LRU/hot-RAM cache-miss effects, and
   Pointer canonical signing, path-prefix ACLs, typed proofs, leader-term fencing, and tombstones)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.primitive.blob :as chunk-const]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.pointer :as record]
            [bitecho.schema :as schema]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.storage.app-release :as app-rel]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-bytes
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector (gen/choose 0 255) 1 64)))

(def ^:private gen-media-type
  (gen/elements ["text/html" "application/fressian" "message/rfc822" "application/octet-stream"]))

;; -----------------------------------------------------------------------------
;; 1. Blob Store Generative Properties
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property: Blob CID integrity, idempotent put-blob, and fail-closed tamper rejection"}
  prop-blob-store-idempotence-and-cid-integrity 50
  (prop/for-all [payload gen-bytes
                 media-type gen-media-type]
                (let [blob (chunk-const/make-blob payload media-type)
                      expected-cid (basalt/bytes->hex (crypto/sha256 payload))
                      st0 (chunk-const/init-blob-store {:max-unpinned-bytes 65536 :max-hot-bytes 65536})
                      res1 (chunk-const/put-blob st0 blob 1000)
                      res2 (chunk-const/put-blob (:store res1) blob 1001)
                      bad-blob (assoc blob :blob/cid "0000000000000000000000000000000000000000000000000000000000000000")
                      res-bad (chunk-const/put-blob (:store res2) bad-blob 1002)
                      got (chunk-const/get-blob (:store res2) expected-cid {:subnet "s1" :now-ms 1003})]
                  (and (= expected-cid (:blob/cid blob))
                       (:ok? res1)
                       (empty? (:effects res1))
                       (:ok? res2)
                       (= (get-in res1 [:store :unpinned-bytes])
                          (get-in res2 [:store :unpinned-bytes]))
                       (false? (:ok? res-bad))
                       (= :blob-cid-mismatch (get-in (first (:effects res-bad)) [:reason]))
                       (= 1 (get-in res-bad [:store :diagnostics :cid-mismatch]))
                       (:hit? got)
                       (= (fressian/bytes->hex payload)
                          (fressian/bytes->hex (get-in got [:blob :blob/bytes])))))))

(defspec ^{:doc "Property: Pinned Blobs survive unpinned LRU eviction; cold-evicted Blobs emit pure counted :fetch-blob effect"}
  prop-blob-pinning-lru-and-hot-eviction-cache-miss 50
  (prop/for-all [b1 gen-bytes
                 b2 gen-bytes
                 b3 gen-bytes]
                (let [blob1 (chunk-const/make-blob b1 "application/octet-stream")
                      blob2 (chunk-const/make-blob b2 "application/octet-stream")
                      blob3 (chunk-const/make-blob b3 "application/octet-stream")
                      distinct-cids? (= 3 (count (distinct [(:blob/cid blob1) (:blob/cid blob2) (:blob/cid blob3)])))]
                  (if-not distinct-cids?
                    true
                    (let [cap-b3 (fressian/count-bytes b3)
                          st0 (chunk-const/init-blob-store {:max-unpinned-bytes cap-b3
                                                            :max-hot-bytes cap-b3})
                          s1 (:store (chunk-const/put-blob st0 blob1 100))
              ;; Pin blob1 so it can never be logically evicted, even if pushed out of hot RAM
                          s1-pinned (chunk-const/pin-blob s1 (:blob/cid blob1))
              ;; Insert blob2 (unpinned) and blob3 (unpinned) -> blob2 should be LRU-evicted, blob1 stays pinned (cold)
                          s2 (:store (chunk-const/put-blob s1-pinned blob2 200))
                          s3 (:store (chunk-const/put-blob s2 blob3 300))
              ;; Reading pinned-but-cold blob1 emits pure counted :fetch-blob effect
                          read-pinned (chunk-const/get-blob s3 (:blob/cid blob1) {:subnet "bitecho.org/infra" :now-ms 400})
                          eff (first (:effects read-pinned))
              ;; Fulfill cache miss via put-blob re-entry -> restores hot bytes while keeping pin count = 1
                          s4 (:store (chunk-const/put-blob (:store read-pinned) blob1 500))
                          read-restored (chunk-const/get-blob s4 (:blob/cid blob1) {:subnet "bitecho.org/infra" :now-ms 600})]
                      (and (true? (chunk-const/blob-pinned? s3 (:blob/cid blob1)))
                           (false? (chunk-const/has-blob? s3 (:blob/cid blob2)))
                           (true? (chunk-const/has-blob? s3 (:blob/cid blob3)))
                           (false? (:hit? read-pinned))
                           (= :get (:op eff))
                           (= (:blob/cid blob1) (:cid eff))
                           (true? (:pinned? eff))
                           (= 1 (get-in read-pinned [:store :diagnostics :cache-misses]))
                           (:hit? read-restored)
                           (true? (chunk-const/blob-pinned? s4 (:blob/cid blob1)))))))))

;; -----------------------------------------------------------------------------
;; 2. Pointer Signing, Path-Prefix ACL, Fencing, and Tombstone Properties
;; -----------------------------------------------------------------------------

(deftest test-pointer-path-acl-and-self-gating
  (testing "G4a & G4b: :self proof is strictly gated by :subnet/path-acl; unauthorized authority is rejected fail-closed"
    (let [domain-kp (crypto/generate-keypair)
          cluster-kp (crypto/generate-keypair)
          alice-kp (crypto/generate-keypair)
          mallory-kp (crypto/generate-keypair)
          domain-pub (basalt/bytes->hex (:public domain-kp))
          cluster-pub (basalt/bytes->hex (:public cluster-kp))
          alice-pub (basalt/bytes->hex (:public alice-kp))
          mallory-pub (basalt/bytes->hex (:public mallory-kp))
          path-acl [{:pattern "bootstrap" :principal {:type :pubkey :pubkey cluster-pub}}
                    {:pattern "dns/*" :principal {:type :pubkey :pubkey domain-pub}}
                    {:pattern "homeset/<pubkey>" :principal {:type :self-path-owner}}
                    {:pattern "head/<pubkey>/*" :principal {:type :self-path-owner}}]
          ctx {:subnet "bitecho.org/infra"
               :path-acl path-acl
               :admitted-members #{domain-pub cluster-pub alice-pub mallory-pub}
               :now-ms 1000000}
          target-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "zone-record")))
          ;; 1. Domain key signs dns/A/ns1 with :self -> valid
          valid-dns (record/sign-pointer (:private domain-kp)
                                         {:pointer/authority domain-pub
                                          :pointer/subnet "bitecho.org/infra"
                                          :pointer/path "dns/A/ns1"
                                          :pointer/seq 1
                                          :pointer/target target-cid
                                          :pointer/proof {:proof/type :self}})
          ;; 2. Mallory attempts :self on dns/A/ns1 -> rejected by path-acl!
          bad-dns (record/sign-pointer (:private mallory-kp)
                                       {:pointer/authority mallory-pub
                                        :pointer/subnet "bitecho.org/infra"
                                        :pointer/path "dns/A/ns1"
                                        :pointer/seq 2
                                        :pointer/target target-cid
                                        :pointer/proof {:proof/type :self}})
          ;; 3. Alice signs her own head/<alice>/chat -> valid; Mallory signing head/<alice>/chat -> rejected!
          valid-head (record/sign-pointer (:private alice-kp)
                                          {:pointer/authority alice-pub
                                           :pointer/subnet "bitecho.org/infra"
                                           :pointer/path (str "head/" alice-pub "/chat")
                                           :pointer/seq 1
                                           :pointer/target target-cid
                                           :pointer/proof {:proof/type :self}})
          spoof-head (record/sign-pointer (:private mallory-kp)
                                          {:pointer/authority mallory-pub
                                           :pointer/subnet "bitecho.org/infra"
                                           :pointer/path (str "head/" alice-pub "/chat")
                                           :pointer/seq 2
                                           :pointer/target target-cid
                                           :pointer/proof {:proof/type :self}})
          ;; 4. Cluster key signs bootstrap -> valid
          valid-boot (record/sign-pointer (:private cluster-kp)
                                          {:pointer/authority cluster-pub
                                           :pointer/subnet "bitecho.org/infra"
                                           :pointer/path "bootstrap"
                                           :pointer/seq 1
                                           :pointer/target target-cid
                                           :pointer/proof {:proof/type :self}})]
      (is (:ok? (record/verify-pointer valid-dns ctx)))
      (let [r-bad (record/verify-pointer bad-dns ctx)]
        (is (false? (:ok? r-bad)))
        (is (= :unauthorized-pointer-authority (:error r-bad))))
      (is (and (:ok? (record/verify-pointer valid-head ctx))
               (false? (:ok? (record/verify-pointer spoof-head ctx)))
               (:ok? (record/verify-pointer valid-boot ctx)))))))

(defspec ^{:doc "Property: Leader-term lexicographic fencing blocks stale split-brain leaders and tombstones unpin & allow higher-seq recreation"}
  prop-pointer-leader-term-fencing-and-tombstones 40
  (prop/for-all [b1 gen-bytes
                 b2 gen-bytes
                 seq1 (gen/choose 1 100)
                 stale-high-seq (gen/choose 500 5000)]
                (let [leader1-kp (crypto/generate-keypair)
                      leader2-kp (crypto/generate-keypair)
                      l1-pub (basalt/bytes->hex (:public leader1-kp))
                      l2-pub (basalt/bytes->hex (:public leader2-kp))
                      blob1 (chunk-const/make-blob b1 "application/octet-stream")
                      blob2 (chunk-const/make-blob b2 "application/octet-stream")
                      path-acl [{:pattern "tls/*" :principal {:type :leader}}]
                      st0 (-> (chunk-const/init-data-state {:max-unpinned-bytes 65536 :max-hot-bytes 65536})
                              (chunk-const/put-data-blob blob1 100)
                              :state
                              (chunk-const/put-data-blob blob2 101)
                              :state)
                      ctx-t2 {:subnet "bitecho.org/infra"
                              :path-acl path-acl
                              :leader-pubkeys #{l1-pub l2-pub}
                              :current-leader l2-pub
                              :min-leader-term 2
                              :now-ms 10000}
          ;; Leader 2 publishes at term 2, seq = seq1 -> pins blob1
                      p-live (record/sign-pointer (:private leader2-kp)
                                                  {:pointer/authority l2-pub
                                                   :pointer/subnet "bitecho.org/infra"
                                                   :pointer/path "tls/current-cert"
                                                   :pointer/leader-term 2
                                                   :pointer/seq seq1
                                                   :pointer/target (:blob/cid blob1)
                                                   :pointer/proof {:proof/type :cert
                                                                   :fingerprint (:blob/cid blob1)}})
                      r1 (chunk-const/apply-pointer st0 p-live ctx-t2)
          ;; Stale split-brain Leader 1 publishes at term 1, seq = 5000 -> MUST be fenced out!
                      p-stale-leader (record/sign-pointer (:private leader1-kp)
                                                          {:pointer/authority l1-pub
                                                           :pointer/subnet "bitecho.org/infra"
                                                           :pointer/path "tls/current-cert"
                                                           :pointer/leader-term 1
                                                           :pointer/seq stale-high-seq
                                                           :pointer/target (:blob/cid blob2)
                                                           :pointer/proof {:proof/type :cert
                                                                           :fingerprint (:blob/cid blob2)}})
                      r-fenced (chunk-const/apply-pointer (:state r1) p-stale-leader (dissoc ctx-t2 :current-leader :min-leader-term))
          ;; Tombstone (:pointer/target nil) at term 2, seq = seq1 + 1 -> unpins blob1!
                      p-tomb (record/sign-pointer (:private leader2-kp)
                                                  {:pointer/authority l2-pub
                                                   :pointer/subnet "bitecho.org/infra"
                                                   :pointer/path "tls/current-cert"
                                                   :pointer/leader-term 2
                                                   :pointer/seq (inc seq1)
                                                   :pointer/target nil
                                                   :pointer/proof {:proof/type :self}})
                      r-tomb (chunk-const/apply-pointer (:state r-fenced) p-tomb ctx-t2)
          ;; Re-create after tombstone at term 2, seq = seq1 + 2 -> pins blob2!
                      p-recreate (record/sign-pointer (:private leader2-kp)
                                                      {:pointer/authority l2-pub
                                                       :pointer/subnet "bitecho.org/infra"
                                                       :pointer/path "tls/current-cert"
                                                       :pointer/leader-term 2
                                                       :pointer/seq (+ seq1 2)
                                                       :pointer/target (:blob/cid blob2)
                                                       :pointer/proof {:proof/type :cert
                                                                       :fingerprint (:blob/cid blob2)}})
                      r-recreated (chunk-const/apply-pointer (:state r-tomb) p-recreate ctx-t2)]
                  (and (:applied? r1)
                       (chunk-const/blob-pinned? (get-in r1 [:state :blobs]) (:blob/cid blob1))
                       (false? (:applied? r-fenced))
                       (= (:blob/cid blob1) (:pointer/target (record/resolve-pointer (:state r-fenced) "bitecho.org/infra" "tls/current-cert")))
                       (:applied? r-tomb)
                       (nil? (record/resolve-pointer (:state r-tomb) "bitecho.org/infra" "tls/current-cert"))
                       (or (= (:blob/cid blob1) (:blob/cid blob2))
                           (false? (chunk-const/blob-pinned? (get-in r-tomb [:state :blobs]) (:blob/cid blob1))))
                       (:applied? r-recreated)
                       (= (:blob/cid blob2) (:pointer/target (record/resolve-pointer (:state r-recreated) "bitecho.org/infra" "tls/current-cert")))
                       (chunk-const/blob-pinned? (get-in r-recreated [:state :blobs]) (:blob/cid blob2))))))

(deftest test-pointer-pop-rotation-quorum-and-acme-expiry-skew
  (testing "G4 & G7: :pop with rotation signature, :quorum 2-of-3 threshold, and ACME 60s vs default 5m expiry skew"
    (let [dir-kp (crypto/generate-keypair)
          old-agent-kp (crypto/generate-keypair)
          new-agent-kp (crypto/generate-keypair)
          v1-kp (crypto/generate-keypair)
          v2-kp (crypto/generate-keypair)
          v3-kp (crypto/generate-keypair)
          leader-kp (crypto/generate-keypair)
          dir-pub (basalt/bytes->hex (:public dir-kp))
          old-pub (basalt/bytes->hex (:public old-agent-kp))
          new-pub (basalt/bytes->hex (:public new-agent-kp))
          v1-pub (basalt/bytes->hex (:public v1-kp))
          v2-pub (basalt/bytes->hex (:public v2-kp))
          v3-pub (basalt/bytes->hex (:public v3-kp))
          leader-pub (basalt/bytes->hex (:public leader-kp))
          desc-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "agent-desc")))
          boot-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "boot-blob")))
          acme-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "tok.thumb")))
          ;; 1. :pop proof with key-rotation continuity
          pop-proof (record/create-pop-proof (:private new-agent-kp) new-pub
                                             dir-pub "global" "dir/axiom" desc-cid
                                             {:prev-privkey (:private old-agent-kp)
                                              :prev-pubkey old-pub})
          p-dir (record/sign-pointer (:private dir-kp)
                                     {:pointer/authority dir-pub
                                      :pointer/subnet "global"
                                      :pointer/path "dir/axiom"
                                      :pointer/seq 1
                                      :pointer/target desc-cid
                                      :pointer/proof pop-proof})
          ;; 2. :quorum 2-of-3 proof on bootstrap
          quorum-proof (record/create-quorum-proof [{:pubkey v1-pub :privkey (:private v1-kp)}
                                                    {:pubkey v2-pub :privkey (:private v2-kp)}]
                                                   "global" "bootstrap" 1 boot-cid)
          p-boot (record/sign-pointer (:private v1-kp)
                                      {:pointer/authority v1-pub
                                       :pointer/subnet "global"
                                       :pointer/path "bootstrap"
                                       :pointer/seq 1
                                       :pointer/target boot-cid
                                       :pointer/proof quorum-proof})
          ;; 3. BIP-082 W1 R3 pure epoch expiry skew: expired by epoch (>= expires-epoch + skew-epochs) is rejected, while valid epoch with +-10_000_000 ms wall-clock drift is accepted!
          now-ms 10000000
          drifted-past (- now-ms 10000000)
          p-acme (record/sign-pointer (:private leader-kp)
                                      {:pointer/authority leader-pub
                                       :pointer/subnet "bitecho.org/infra"
                                       :pointer/path "acme/challenge/tok1"
                                       :pointer/leader-term 1
                                       :pointer/seq 1
                                       :pointer/expires (+ now-ms 10000000)
                                       :pointer/expires-epoch 90
                                       :pointer/target acme-cid
                                       :pointer/proof {:proof/type :acme-key-auth
                                                       :token "tok1"
                                                       :key-auth "tok1.thumb"}})
          p-dir-skew (record/sign-pointer (:private dir-kp)
                                          {:pointer/authority dir-pub
                                           :pointer/subnet "global"
                                           :pointer/path "dir/axiom"
                                           :pointer/seq 2
                                           :pointer/expires drifted-past
                                           :pointer/expires-epoch 110
                                           :pointer/target desc-cid
                                           :pointer/proof pop-proof})
          global-ctx {:subnet "global"
                      :path-acl [{:pattern "dir/*" :principal {:type :pubkey :pubkey dir-pub}}
                                 {:pattern "bootstrap" :principal {:type :quorum :threshold 2 :signers #{v1-pub v2-pub v3-pub}}}]
                      :trust-anchors #{v1-pub v2-pub v3-pub}
                      :current-epoch 100
                      :now-ms now-ms}
          infra-ctx {:subnet "bitecho.org/infra"
                     :path-acl [{:pattern "acme/challenge/*" :principal {:type :leader}}]
                     :leader-pubkeys #{leader-pub}
                     :current-epoch 100
                     :now-ms now-ms}]
      (is (:ok? (record/verify-pointer p-dir global-ctx)))
      (is (:ok? (record/verify-pointer p-boot global-ctx)))
      (is (false? (:ok? (record/verify-pointer p-acme infra-ctx))) "ACME challenge past :pointer/expires-epoch fails closed regardless of future :pointer/expires")
      (is (:ok? (record/verify-pointer p-dir-skew global-ctx)) "Directory pointer before :pointer/expires-epoch passes despite -10_000_000 ms wall-clock drift"))))

(deftest test-f2-semantic-proof-verifiers
  (testing "F2: :cert, :acme-key-auth, and :dac proof verifiers enforce semantic checks against context and target Blobs"
    (let [leader-kp (crypto/generate-keypair)
          anchor-kp (crypto/generate-keypair)
          agent-kp (crypto/generate-keypair)
          leader-pub (basalt/bytes->hex (:public leader-kp))
          anchor-pub (basalt/bytes->hex (:public anchor-kp))
          agent-pub (basalt/bytes->hex (:public agent-kp))
          ;; 1. Semantic :cert fingerprint verification against PEM leaf certificate DER in target Blob
          fake-cert-der (fressian/utf8->bytes "mock-x509-leaf-der-bytes-for-semantic-fingerprint-test")
          cert-fp (basalt/bytes->hex (crypto/sha256 fake-cert-der))
          wrong-fp "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          cert-pem (str "-----BEGIN CERTIFICATE-----\n"
                        "bW9jay14NTA5LWxlYWYtZGVyLWJ5dGVzLWZvci1zZW1hbnRpYy1maW5nZXJwcmludC10ZXN0\n"
                        "-----END CERTIFICATE-----\n")
          cert-blob (chunk-const/make-blob (fressian/encode-canonical {:cert-pem cert-pem}) "application/fressian")
          blobs-with-cert (:store (chunk-const/put-blob (chunk-const/init-blob-store) cert-blob 1000))
          valid-cert-ptr (record/sign-pointer (:private leader-kp)
                                              {:pointer/authority leader-pub
                                               :pointer/subnet "bitecho.org/infra"
                                               :pointer/path "tls/current-cert"
                                               :pointer/leader-term 1
                                               :pointer/seq 1
                                               :pointer/target (:blob/cid cert-blob)
                                               :pointer/proof {:proof/type :cert :fingerprint cert-fp}})
          bad-cert-ptr (record/sign-pointer (:private leader-kp)
                                            {:pointer/authority leader-pub
                                             :pointer/subnet "bitecho.org/infra"
                                             :pointer/path "tls/current-cert"
                                             :pointer/leader-term 1
                                             :pointer/seq 2
                                             :pointer/target (:blob/cid cert-blob)
                                             :pointer/proof {:proof/type :cert :fingerprint wrong-fp}})
          ;; 2. Semantic :acme-key-auth verification against path token, :acme-thumbprint, and target Blob
          acme-blob (chunk-const/make-blob (fressian/utf8->bytes "tok42.expected-thumb") "application/octet-stream")
          blobs-all (:store (chunk-const/put-blob blobs-with-cert acme-blob 1001))
          valid-acme-ptr (record/sign-pointer (:private leader-kp)
                                              {:pointer/authority leader-pub
                                               :pointer/subnet "bitecho.org/infra"
                                               :pointer/path "acme/challenge/tok42"
                                               :pointer/leader-term 1
                                               :pointer/seq 1
                                               :pointer/target (:blob/cid acme-blob)
                                               :pointer/proof {:proof/type :acme-key-auth
                                                               :token "tok42"
                                                               :key-auth "tok42.expected-thumb"}})
          wrong-thumb-acme-ptr (record/sign-pointer (:private leader-kp)
                                                    {:pointer/authority leader-pub
                                                     :pointer/subnet "bitecho.org/infra"
                                                     :pointer/path "acme/challenge/tok42"
                                                     :pointer/leader-term 1
                                                     :pointer/seq 2
                                                     :pointer/target (:blob/cid acme-blob)
                                                     :pointer/proof {:proof/type :acme-key-auth
                                                                     :token "tok42"
                                                                     :key-auth "tok42.wrong-thumb"}})
          wrong-path-acme-ptr (record/sign-pointer (:private leader-kp)
                                                   {:pointer/authority leader-pub
                                                    :pointer/subnet "bitecho.org/infra"
                                                    :pointer/path "acme/challenge/other-tok"
                                                    :pointer/leader-term 1
                                                    :pointer/seq 3
                                                    :pointer/target (:blob/cid acme-blob)
                                                    :pointer/proof {:proof/type :acme-key-auth
                                                                    :token "tok42"
                                                                    :key-auth "tok42.expected-thumb"}})
          ;; 3. Semantic :dac capability subset & path-agent binding verification
          dac-blob (chunk-const/make-blob (fressian/encode-canonical {:agent-pubkey agent-pub
                                                                      :scopes ["send" "offer"]})
                                          "application/fressian")
          blobs-with-dac (:store (chunk-const/put-blob blobs-all dac-blob 1002))
          valid-dac-ptr (record/sign-pointer (:private anchor-kp)
                                             {:pointer/authority anchor-pub
                                              :pointer/subnet "global"
                                              :pointer/path (str "dac/" agent-pub)
                                              :pointer/seq 1
                                              :pointer/target (:blob/cid dac-blob)
                                              :pointer/proof {:proof/type :dac
                                                              :agent-pubkey agent-pub
                                                              :capabilities ["send"]}})
          escalated-dac-ptr (record/sign-pointer (:private anchor-kp)
                                                 {:pointer/authority anchor-pub
                                                  :pointer/subnet "global"
                                                  :pointer/path (str "dac/" agent-pub)
                                                  :pointer/seq 2
                                                  :pointer/target (:blob/cid dac-blob)
                                                  :pointer/proof {:proof/type :dac
                                                                  :agent-pubkey agent-pub
                                                                  :capabilities ["send" "admin-root"]}})
          infra-ctx {:subnet "bitecho.org/infra"
                     :path-acl [{:pattern "tls/*" :principal {:type :leader}}
                                {:pattern "acme/challenge/*" :principal {:type :leader}}]
                     :leader-pubkeys #{leader-pub}
                     :acme-thumbprint "expected-thumb"
                     :blobs blobs-with-dac
                     :now-ms 5000}
          dac-ctx {:subnet "global"
                   :path-acl [{:pattern "dac/*" :principal {:type :pubkey :pubkey anchor-pub}}]
                   :allowed-dac-capabilities #{"send" "offer" "relay"}
                   :blobs blobs-with-dac
                   :now-ms 5000}]
      (is (:ok? (record/verify-pointer valid-cert-ptr infra-ctx)))
      (is (= :cert-fingerprint-mismatch (:error (record/verify-pointer bad-cert-ptr infra-ctx))))
      ;; F-Relay-3: verify-pointer :cert fails closed when blob is missing or malformed
      (is (= :missing-cert-blob (:error (record/verify-pointer valid-cert-ptr (assoc infra-ctx :blobs (chunk-const/init-blob-store))))))
      (let [malformed-blob (chunk-const/make-blob (fressian/encode-canonical {:other "data"}) "application/fressian")
            blobs-with-malformed (:store (chunk-const/put-blob (chunk-const/init-blob-store) malformed-blob 1000))
            ptr-to-malformed (record/sign-pointer (:private leader-kp)
                                                  {:pointer/authority leader-pub
                                                   :pointer/subnet "bitecho.org/infra"
                                                   :pointer/path "tls/current-cert"
                                                   :pointer/leader-term 1
                                                   :pointer/seq 1
                                                   :pointer/epoch 100
                                                   :pointer/target (:blob/cid malformed-blob)
                                                   :pointer/proof {:proof/type :cert :fingerprint cert-fp}})]
        (is (= :cert-fingerprint-mismatch (:error (record/verify-pointer ptr-to-malformed (assoc infra-ctx :blobs blobs-with-malformed))))))
      (is (and (:ok? (record/verify-pointer valid-acme-ptr infra-ctx))
               (= :invalid-acme-proof (:error (record/verify-pointer wrong-thumb-acme-ptr infra-ctx)))
               (= :invalid-acme-proof (:error (record/verify-pointer wrong-path-acme-ptr infra-ctx)))
               (:ok? (record/verify-pointer valid-dac-ptr dac-ctx))))
      (is (= :dac-capability-escalation (:error (record/verify-pointer escalated-dac-ptr dac-ctx)))))))

;; =============================================================================
;; Graduated from BIP-040 Waves A, B & C (DAC Verification, ACLs, Policy-as-Pointer,
;; Quorum Cutover & Legacy Global Retirement) (Wave 9B)
;; =============================================================================

(defn- spki->raw-32-hex
  [spki-hex]
  (let [s (str/lower-case (str spki-hex))]
    (if (and (= 88 (count s)) (str/starts-with? s "302a300506032b6570032100"))
      (subs s 24)
      s)))

(defspec ^{:doc "BIP-040 Wave A1: data/verify-dac, hub-econ/verify-dac, and data/verify-anchor-dac agree across all DAC validity modes."}
  prop-unified-verify-dac-equivalence 40
  (prop/for-all [iss (gen/choose 100 200)
                 mode (gen/elements [:valid :never-expires :expired :future-skew-ok :future-skew-bad
                                     :self-signed :wrong-agent :revoked :bad-dac-id :bad-sig])]
                (let [anchor (env2-h/make-kp-pub-priv (str "a1-anchor-" iss "-" (name mode)))
                      agent (env2-h/make-kp-pub-priv (str "a1-agent-" iss "-" (name mode)))
                      other (env2-h/make-kp-pub-priv (str "a1-other-" iss "-" (name mode)))
                      exp (case mode :never-expires 0 :expired (+ iss 5) (+ iss 50))
                      cur-ep (case mode :expired (+ exp 1) :future-skew-ok (- iss 2) :future-skew-bad (- iss 3) (+ iss 10))
                      raw-dac (if (= mode :self-signed)
                                (let [cstr (str "bitecho-dac-v1|" (:pub anchor) "|" (:pub anchor) "|" iss "|" exp "|0|anchor")
                                      cid (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes cstr)))
                                      sig (fressian/bytes->hex (crypto/sign (:priv anchor) (fressian/utf8->bytes cstr)))]
                                  {:bitecho/type :dac :dac-id cid :anchor-pubkey (:pub anchor) :agent-pubkey (:pub anchor)
                                   :issued-epoch iss :expires-epoch exp :max-spend-per-epoch 0 :scopes ["anchor"] :signature sig})
                                (grant/create-dac (:priv anchor)
                                                  {:anchor-pubkey (:pub anchor) :agent-pubkey (:pub agent)
                                                   :issued-epoch iss :expires-epoch exp :max-spend-per-epoch 0 :scopes ["anchor"]}))
                      dac (case mode
                            :bad-dac-id (assoc raw-dac :dac-id "dac-custom-non-canonical")
                            :bad-sig (assoc raw-dac :signature "0000deadbeef")
                            raw-dac)
                      expected-agent (if (= mode :wrong-agent) (:pub other) (:pub agent))
                      revoked (if (= mode :revoked) #{(:dac-id dac)} #{})
                      opts {:expected-agent-pubkey expected-agent :trust-anchors #{(:pub anchor)}
                            :current-epoch cur-ep :revocation-ids revoked :required-scope "anchor"}
                      r-data (record/verify-dac dac opts)
                      r-ln (hub-econ/verify-dac dac opts)
                      r-anchor (record/verify-anchor-dac dac expected-agent #{(:pub anchor)} cur-ep revoked)
                      expected-ok? (contains? #{:valid :never-expires :future-skew-ok} mode)]
                  (and (= expected-ok? (boolean (:ok? r-data)))
                       (= expected-ok? (boolean (:ok? r-ln)))
                       (= expected-ok? r-anchor)
                       (if (= mode :bad-dac-id) (= "invalid-dac-id" (:error r-data) (:error r-ln)) true)
                       (if (= mode :bad-sig) (= "invalid-dac-signature" (:error r-data) (:error r-ln)) true)))))

(defspec ^{:doc "BIP-040 Wave A2: signer-less :allowlist, :quorum, :governance, and :leader rules fail closed without silent widening."}
  prop-acl-fail-closed-no-silent-widening 40
  (prop/for-all [ptype (gen/elements [:allowlist :quorum :governance :leader])
                 idx (gen/choose 1 100)]
                (let [auth (env2-h/make-kp-pub-priv (str "acl-auth-" idx))
                      ptr (record/sign-pointer
                           (:priv auth)
                           (cond-> {:pointer/subnet "bitecho.org/test" :pointer/path "docs/test.md" :pointer/seq 1
                                    :pointer/target (chunk-const/compute-cid (fressian/utf8->bytes "hi"))
                                    :pointer/authority (:pub auth) :pointer/timestamp 1796600000000
                                    :pointer/proof (if (#{:quorum :governance} ptype) {:proof/type :quorum :signatures {}} {:proof/type :self})}
                             (= ptype :leader) (assoc :pointer/leader-term 1)))
                      ctx (cond-> {:subnet "bitecho.org/test" :trust-anchors #{(:pub auth)} :admitted-members #{(:pub auth)}
                                   :path-acl [{:pattern "docs/*" :principal {:type ptype}}]}
                            (= ptype :governance) (assoc :governance {:governance/type :quorum :threshold 1}))
                      res (record/verify-pointer ptr ctx)]
                  (and (false? (:ok? res)) (some? (:error res))))))

(defspec ^{:doc "BIP-040 Wave B1: global compat shim is removed; init-light-state never persists \"global\" and counts :legacy-global-subnet-rejected."}
  prop-b1-global-compat-shim-removed-and-fail-closed 40
  (prop/for-all [net-uri (gen/elements ["devnet.bitecho.org" "testnet.bitecho.org" "mainnet.bitecho.org"])
                 input-mode (gen/elements [:legacy-global :nil :blank :explicit-child :explicit-root])]
                (let [raw-sub (case input-mode :legacy-global "global" :nil nil :blank "   " :explicit-child "bitecho.org/dev" :explicit-root net-uri)
                      norm (config/normalize-subnet-id raw-sub net-uri)
                      kp (env2-h/make-kp-pub-priv (str "b1-shim-" net-uri "-" (name input-mode)))
                      st (hub-pers/init-light-state {:pubkey-hex (:pub kp)} {:subnet-id raw-sub :network-uri net-uri})]
                  (case input-mode
                    :legacy-global
                    (and (= "global" norm) (= net-uri (:subnet-id st))
                         (pos? (long (get-in st [:diagnostics :legacy-global-subnet-rejected] 0)))
                         (zero? (long (get-in st [:diagnostics :legacy-global-subnet-compat] 0))))
                    (:nil :blank)
                    (and (= net-uri norm) (= net-uri (:subnet-id st))
                         (zero? (long (get-in st [:diagnostics :legacy-global-subnet-rejected] 0))))
                    (:explicit-child :explicit-root)
                    (and (= raw-sub norm) (= raw-sub (:subnet-id st))
                         (zero? (long (get-in st [:diagnostics :legacy-global-subnet-rejected] 0))))))))

(defspec ^{:doc "BIP-040 Wave B2: compute-offer-hash produces distinct digests across networks and resolve-offer-network-uri never returns nil or global."}
  prop-b2-offer-hash-network-uri-binding 40
  (prop/for-all [epoch (gen/choose 100 99999)
                 price (gen/choose 0 50000)
                 subnet (gen/elements [nil "global" "devnet.bitecho.org" "bitecho.org/dev"])]
                (let [base {:session-id "sess-b2-01" :caller "aaaa" :callee "bbbb" :caller-ephemeral-pub "cccc"
                            :epoch epoch :price price :home-node "node1" :subnet-id (or subnet "devnet.bitecho.org")}
                      h-dev (hub-session/compute-offer-hash (assoc base :network-uri "devnet.bitecho.org"))
                      h-test (hub-session/compute-offer-hash (assoc base :network-uri "testnet.bitecho.org"))
                      h-main (hub-session/compute-offer-hash (assoc base :network-uri "mainnet.bitecho.org"))
                      resolved (hub-session/resolve-offer-network-uri {:subnet-id subnet})]
                  (and (= 3 (count #{h-dev h-test h-main}))
                       (string? resolved) (not (str/blank? resolved)) (not= "global" resolved)))))

(defspec ^{:doc "BIP-040 Wave A M1: data/verify-dac verifies raw 32-byte and SPKI-wrapped anchor/agent keys identically."}
  prop-wave-a-m1-verify-dac-spki-raw-equivalence 40
  (prop/for-all [iss (gen/choose 100 500)
                 raw-anchor? gen/boolean
                 raw-agent? gen/boolean
                 raw-expected? gen/boolean]
                (let [anchor (env2-h/make-kp-pub-priv (str "m1-a-" iss "-" raw-anchor?))
                      agent (env2-h/make-kp-pub-priv (str "m1-g-" iss "-" raw-agent?))
                      anchor-key (if raw-anchor? (spki->raw-32-hex (:pub anchor)) (:pub anchor))
                      agent-key (if raw-agent? (spki->raw-32-hex (:pub agent)) (:pub agent))
                      expected-agent (if raw-expected? (spki->raw-32-hex (:pub agent)) (:pub agent))
                      dac (grant/create-dac (:priv anchor)
                                            {:anchor-pubkey (:pub anchor) :agent-pubkey (:pub agent)
                                             :issued-epoch iss :expires-epoch (+ iss 10) :max-spend-per-epoch 1000 :scopes ["anchor" "offer"]})
                      r-spki (record/verify-dac dac {:expected-agent-pubkey (:pub agent) :trust-anchors #{(:pub anchor)} :current-epoch (+ iss 2) :required-scope "anchor"})
                      r-mixed (record/verify-dac dac {:expected-agent-pubkey expected-agent :trust-anchors #{anchor-key} :current-epoch (+ iss 2) :required-scope "anchor"})
                      dac-raw-fields (grant/create-dac (:priv anchor)
                                                       {:anchor-pubkey anchor-key :agent-pubkey agent-key
                                                        :issued-epoch iss :expires-epoch (+ iss 10) :max-spend-per-epoch 1000 :scopes ["anchor" "offer"]})
                      r-raw-dac (record/verify-dac dac-raw-fields {:expected-agent-pubkey expected-agent :trust-anchors #{(:pub anchor)} :current-epoch (+ iss 2) :required-scope "anchor"})]
                  (and (:ok? r-spki) (:ok? r-mixed) (:ok? r-raw-dac)))))

(defspec ^{:doc "BIP-040 C1a: apply-policy-update enforces strict monotonic :pointer/seq, rejecting rollback and equivocation with counted :diagnose."}
  prop-c1a-policy-seq-anti-rollback-and-equivocation 40
  (prop/for-all [base-seq (gen/choose 1 50)
                 delta (gen/choose -5 5)
                 same-cid? gen/boolean]
                (let [cid-a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      cid-b (if same-cid? cid-a "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                      floor0 {:policy-seq-floor base-seq :policy-cid cid-a :generation 1 :dropped 0}
                      [floor1 effs] (wave-c/apply-policy-update floor0 {:pointer/seq (+ base-seq delta) :pointer/target cid-b})]
                  (cond
                    (pos? delta) (and (= (+ base-seq delta) (:policy-seq-floor floor1)) (= cid-b (:policy-cid floor1)) (empty? (filter #(= :fx/diagnose (:fx/type %)) effs)))
                    (neg? delta) (and (= base-seq (:policy-seq-floor floor1)) (= 1 (:dropped floor1)) (some #(= :policy-seq-rollback-rejected (:reason %)) effs))
                    (and (zero? delta) (not same-cid?)) (and (= base-seq (:policy-seq-floor floor1)) (= 1 (:dropped floor1)) (some #(= :policy-equivocation (:reason %)) effs))
                    :else (and (= base-seq (:policy-seq-floor floor1)) (= cid-a (:policy-cid floor1)))))))

(defspec ^{:doc "BIP-040 C1a: Fail-closed cold boot on infra-enabled nodes; non-infra bypasses cleanly; explicit --seed-genesis-policy succeeds."}
  prop-c1a-fail-closed-cold-boot-and-validator-scope 40
  (prop/for-all [infra-enabled? gen/boolean
                 mode (gen/elements [:persisted-valid :persisted-rollback :missing :seeded])]
                (let [valid-pol {:pointer/seq 2 :pointer/target "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" :policy {:subnet/id "bitecho.org/infra"}}
                      opts (case mode
                             :persisted-valid {:infra-enabled? infra-enabled? :persisted-policy valid-pol :persisted-floor 1}
                             :persisted-rollback {:infra-enabled? infra-enabled? :persisted-policy (assoc valid-pol :pointer/seq 1) :persisted-floor 3}
                             :missing {:infra-enabled? infra-enabled? :persisted-policy nil :persisted-floor 0}
                             :seeded {:infra-enabled? infra-enabled? :persisted-policy nil :seed-genesis-policy valid-pol})
                      res (wave-c/evaluate-policy-boot opts)]
                  (if-not infra-enabled?
                    (and (true? (:ok? res)) (= :non-infra-bypass (:mode res)))
                    (case mode
                      :persisted-valid (and (true? (:ok? res)) (= 2 (:policy-seq-floor res)))
                      :persisted-rollback (and (false? (:ok? res)) (= :policy-seq-rollback-rejected (:error res)))
                      :missing (and (false? (:ok? res)) (= :missing-or-invalid-policy-pointer (:error res)) (= 1 (get-in res [:diagnose :dropped])))
                      :seeded (and (true? (:ok? res)) (= :genesis-policy-seeded (get-in res [:diagnose :reason]))))))))

(defspec ^{:doc "BIP-040 C1b: validate-operational-params accepts valid positive params and fails closed on invalid/missing fields."}
  prop-c1b-operational-params-validation 40
  (prop/for-all [ttl (gen/choose -5 500)
                 cap (gen/choose -10 20000)
                 burn (gen/choose -5 1000)
                 faucet (gen/choose -5 5000)]
                (let [res (wave-c/validate-operational-params {:sci-escrow-ttl-epochs ttl :settled-escrow-ids-cap cap
                                                               :burn-floor burn :faucet-max-grant-ech faucet :schema-version 1})
                      valid? (and (pos? ttl) (pos? cap) (>= burn 0) (pos? faucet))]
                  (if valid?
                    (true? (:ok? res))
                    (and (false? (:ok? res)) (= :invalid-operational-params (:error res)))))))

(defspec ^{:doc "BIP-040 C2: Pure :quorum (2-of-3) rejects single-key writes and accepts any valid 2-of-3 subset."}
  prop-c2-pure-quorum-rejects-single-key-accepts-2-of-3 40
  (prop/for-all [subset (gen/elements [[0] [1] [2] [0 1] [0 2] [1 2] [0 1 2]])
                 seq-num (gen/choose 2 50)]
                (let [kps [(env2-h/make-kp-pub-priv (str "c2-s1-" seq-num))
                           (env2-h/make-kp-pub-priv (str "c2-s2-" seq-num))
                           (env2-h/make-kp-pub-priv (str "c2-s3-" seq-num))]
                      chosen (mapv #(nth kps %) subset)
                      target-cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                      proof (record/create-quorum-proof (mapv (fn [k] {:pubkey (:pub k) :privkey (:priv k)}) chosen)
                                                        "bitecho.org/infra" "subnet/policy" seq-num target-cid)
                      auth-kp (first chosen)
                      ptr (record/sign-pointer (:priv auth-kp)
                                               {:pointer/subnet "bitecho.org/infra" :pointer/path "subnet/policy"
                                                :pointer/target target-cid :pointer/authority (:pub auth-kp)
                                                :pointer/seq seq-num :pointer/timestamp 1796695000000 :pointer/proof proof})
                      res (record/verify-pointer ptr {:path-acl [{:pattern "subnet/policy"
                                                                  :principal {:type :governance
                                                                              :governance {:governance/type :quorum
                                                                                           :signers (set (map :pub kps))
                                                                                           :threshold 2}}}]})]
                  (if (>= (count subset) 2) (true? (:ok? res)) (false? (:ok? res))))))

(defspec ^{:doc "BIP-040 C2: Cutover reducer enforces :pending-provenance -> :staged -> :cut-over | :rolled-back, ignores stale generations, and requires verified revert."}
  prop-c2-cutover-state-machine-and-revert-gate 40
  (prop/for-all [has-revert? gen/boolean
                 stale-gen? gen/boolean]
                (let [s0 (wave-c/init-cutover-state {:generation 2})
                      [s-stale eff-stale] (wave-c/transition-cutover s0 {:type :record-provenance :generation 1 :step6-record-cid "a8eeefeb"})
                      [s1 _] (wave-c/transition-cutover s0 {:type :record-provenance :generation 2
                                                            :step6-record-cid "a8eeefeb6d6fb58dffa1646f6ccd4b24ef2804c12bc76ae91e8afdadff668bef"
                                                            :verified-quorum-sigs 3})
                      [s2 _] (if has-revert?
                               (wave-c/transition-cutover s1 {:type :stage-revert-pointer :generation 2 :revert-seq 3 :revert-verified? true})
                               [s1 []])
                      [s3 eff3] (wave-c/transition-cutover s2 {:type :execute-cutover :generation (if stale-gen? 1 2) :cutover-seq 2})
                      [s4 eff4] (wave-c/transition-cutover s3 {:type :execute-rollback :generation 2 :revert-seq 3})]
                  (and (= :pending-provenance (:phase s-stale))
                       (some #(= :stale-cutover-generation (:reason %)) eff-stale)
                       (= :staged (:phase s1))
                       (cond
                         stale-gen? (and (= :staged (:phase s3)) (some #(= :stale-cutover-generation (:reason %)) eff3))
                         has-revert? (and (= :cut-over (:phase s3)) (= :rolled-back (:phase s4)) (some #(= :cutover-rolled-back (:reason %)) eff4))
                         :else (and (= :staged (:phase s3)) (some #(= :missing-presigned-revert-pointer (:reason %)) eff3)))))))

(deftest bip040-waves-a-b-c-contracts-test
  (testing "both DAC minters produce canonical dac_id and :allowlist :pubkeys rejects trust-anchor strangers"
    (let [anchor (env2-h/make-kp-pub-priv "minter-anchor")
          agent (env2-h/make-kp-pub-priv "minter-agent")
          d1 (grant/create-dac (:priv anchor)
                               {:anchor-pubkey (:pub anchor) :agent-pubkey (:pub agent)
                                :issued-epoch 10 :expires-epoch 100 :max-spend-per-epoch 500 :scopes ["anchor"]})
          {:keys [blob pointer dac]} (subnet/sign-dac-pointer (:priv anchor) (:pub anchor) (:pub agent) ["anchor"]
                                                              {:subnet "bitecho.org/infra" :issued-epoch 10 :expires-epoch 100 :max-spend-per-epoch 500 :seq 1})
          allowed-kp (env2-h/make-kp-pub-priv "allow-pk-1")
          stranger-kp (env2-h/make-kp-pub-priv "stranger-pk-2")
          cid (chunk-const/compute-cid (fressian/utf8->bytes "anchor-blob"))
          p-ok (record/sign-pointer (:priv allowed-kp) {:pointer/subnet "bitecho.org/test" :pointer/path "anchor/child" :pointer/seq 1 :pointer/target cid :pointer/authority (:pub allowed-kp) :pointer/timestamp 1796600000000 :pointer/proof {:proof/type :self}})
          p-bad (record/sign-pointer (:priv stranger-kp) {:pointer/subnet "bitecho.org/test" :pointer/path "anchor/child" :pointer/seq 1 :pointer/target cid :pointer/authority (:pub stranger-kp) :pointer/timestamp 1796600000000 :pointer/proof {:proof/type :self}})
          ctx {:subnet "bitecho.org/test" :trust-anchors #{(:pub allowed-kp) (:pub stranger-kp)}
               :path-acl [{:pattern "anchor/*" :principal {:type :allowlist :pubkeys #{(:pub allowed-kp)}}}]}
          pol (core-infra/default-infra-policy {:trust-anchors #{(:pub anchor)}})]
      (is (and (= (:dac-id d1) (record/canonical-dac-id d1))
               (= (:dac-id dac) (record/canonical-dac-id dac))
               (true? (:ok? (subnet/verify-dac-pointer pointer blob (:pub anchor) 50)))
               (true? (:ok? (record/verify-pointer p-ok ctx)))
               (false? (:ok? (record/verify-pointer p-bad ctx)))))
      (is (empty? (filter #(and (= :allowlist (get-in % [:principal :type]))
                                (empty? (or (get-in % [:principal :signers]) (get-in % [:principal :pubkeys]))))
                          (:subnet/path-acl pol))))))

  (testing "reconcile-startup-subnet-id fails closed on retired \"global\""
    (let [kp (env2-h/make-kp-pub-priv "b1-reconcile-global")
          legacy-state (assoc (hub-pers/init-light-state {:pubkey-hex (:pub kp)} {:network-uri "devnet.bitecho.org"}) :subnet-id "global")
          r1 (hub-dispatch/reconcile-startup-subnet-id legacy-state nil nil)
          cur-state (hub-pers/init-light-state {:pubkey-hex (:pub kp)} {:subnet-id "bitecho.org/dev" :network-uri "devnet.bitecho.org"})
          r2 (hub-dispatch/reconcile-startup-subnet-id cur-state "global" nil)]
      (is (and (false? (:ok? r1))
               (= :legacy-global-subnet-retired (:error r1))
               (false? (:ok? r2))))
      (is (= "bitecho.org/dev" (get-in r2 [:state :subnet-id])))))

  (testing "wave-c quorum signing bytes parity, default-trusted-deploy-authorities, and hydrate-infra-subnet-instance"
    (let [kp (env2-h/make-kp-pub-priv "c2-bytes-parity")
          bytes (wave-c/build-quorum-signing-bytes "bitecho.org/infra" "subnet/policy" 3 "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
          sig-hex (fressian/bytes->hex (crypto/sign (:priv kp) bytes))
          proof (record/create-quorum-proof [{:pubkey (:pub kp) :privkey (:priv kp)}] "bitecho.org/infra" "subnet/policy" 3 "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
          pk (:pubkey-hex kp)
          base-cfg {:infra-enabled? true :strict-policy-boot? true :all-nodes [pk] :trust-anchors #{pk}}
          missing-res (core-infra/hydrate-infra-subnet-instance base-cfg :ns1 pk nil)
          seeded-res (core-infra/hydrate-infra-subnet-instance
                      (assoc base-cfg :seed-genesis-policy {:pointer/path "subnet/policy" :pointer/seq 1 :pointer/target "58cf974300000000000000000000000000000000000000000000000000000000"})
                      :ns1 pk nil)
          persisted-snap {:subnet-id "bitecho.org/infra" :policy-seq-floor 2
                          :pointers {["bitecho.org/infra" "subnet/policy"] {:pointer/path "subnet/policy" :pointer/seq 2 :pointer/target "a8eeefeb6d6fb58dffa1646f6ccd4b24ef2804c12bc76ae91e8afdadff668bef"}}}
          persisted-res (core-infra/hydrate-infra-subnet-instance base-cfg :ns1 pk persisted-snap)
          rollback-res (core-infra/hydrate-infra-subnet-instance base-cfg :ns1 pk (assoc persisted-snap :policy-seq-floor 5))]
      (is (and (pos? (fressian/count-bytes bytes))
               (= (get-in proof [:signatures (:pub kp)]) sig-hex)
               (= #{config/devnet-w4-pqc-deploy-authority-principal} config/default-trusted-deploy-authorities)
               (false? (get-in missing-res [:policy-boot :ok?]))
               (true? (get-in seeded-res [:policy-boot :ok?]))
               (true? (get-in persisted-res [:policy-boot :ok?]))
               (false? (get-in rollback-res [:policy-boot :ok?]))
               (some #(= "--seed-genesis-policy" (:flag %)) flags/flag-registry)))
      (is (some #{"--seed-genesis-policy"} cli/known-command-flags)))))

;; Graduated from test/bitecho/p4_b_blob_manifest_cid_unification_test.cljc (Wave 9B)

(def ^:private hex-lower-chars (vec "0123456789abcdef"))

(def ^:private hex-mixed-chars (vec "0123456789abcdefABCDEF"))

(def ^:private gen-cid64-lower
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-lower-chars) 64)))

(def ^:private gen-cid64-mixed
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-mixed-chars) 64)))

(def ^:private gen-ws
  (gen/fmap #(apply str %) (gen/vector (gen/elements [\space \tab \newline]) 0 3)))

(def ^:private gen-valid-chunk-manifest-v1
  (gen/let [chunk-size (gen/choose chunk-const/min-chunk-bytes chunk-const/max-chunk-bytes)
            n-chunks (gen/choose 1 5)
            chunk-cids (gen/vector gen-cid64-lower n-chunks)
            chunk-sizes (gen/vector (gen/choose 1 chunk-size) n-chunks)
            total-sha256 gen-cid64-lower
            state-owner gen-cid64-lower
            grace-epochs (gen/choose chunk-const/min-grace-epochs 64)
            include-name? gen/boolean
            include-ct? gen/boolean
            art-name (gen/elements ["bundle.cjs" "app.wasm" "release.tar.gz"])
            ct (gen/elements ["application/octet-stream" "application/wasm" "text/plain; charset=utf-8"])]
    (let [chunks (mapv (fn [idx cid sz]
                         {"index" idx "cid" cid "size" sz})
                       (range n-chunks) chunk-cids chunk-sizes)
          total-bytes (reduce + 0 chunk-sizes)]
      (cond-> {"version" 1
               "chunk_size" chunk-size
               "total_bytes" total-bytes
               "total_sha256" total-sha256
               "state_owner" state-owner
               "retention_policy" {"grace_epochs" grace-epochs}
               "chunks" chunks}
        include-name? (assoc "artifact_name" art-name)
        include-ct? (assoc "content_type" ct)))))

(defspec ^{:doc "Property: cid64? and normalize-cid64 accept any 64-char hex string (upper/lower/trimmed) and return idempotent lowercase 64-hex."}
  prop-cid64-valid-accept-and-normalize
  50
  (prop/for-all [raw gen-cid64-mixed
                 pre gen-ws
                 post gen-ws]
                (let [padded (str pre raw post)
                      norm (schema/normalize-cid64 padded)
                      expected (str/lower-case raw)]
                  (and (true? (chunk-const/cid64? padded))
                       (= expected norm)
                       (= expected (schema/normalize-cid64 norm))
                       (true? (schema/valid-cid64? norm))))))

(defspec ^{:doc "Property: resolve-role-manifest-cid matches app-rel/resolve-bundle-manifest-cid across all roles, artifacts nesting, fallbacks, and invalid inputs."}
  prop-resolve-role-manifest-cid-parity
  50
  (prop/for-all [role (gen/elements [:light-node :full-node :jvm-jar :browser :unknown nil])
                 role-cid gen-cid64-mixed chunk-cid gen-cid64-mixed generic-cid gen-cid64-mixed
                 in-artifacts? gen/boolean]
                (let [rk (get chunk-const/role-manifest-cid-keys (or role :light-node) :chunk-manifest-cid)
                      base (assoc {:chunk-manifest-cid chunk-cid :manifest-cid generic-cid} rk role-cid)
                      ptr (if in-artifacts? {:artifacts base} base)
                      expected (str/lower-case role-cid)
                      fallback-ptr {:chunk-manifest-cid chunk-cid :manifest-cid generic-cid}
                      bad-ptr (assoc {:manifest-cid generic-cid} rk "bad-cid")]
                  (and (= expected (chunk-const/resolve-role-manifest-cid ptr role) (app-rel/resolve-bundle-manifest-cid ptr role))
                       (= (str/lower-case chunk-cid) (chunk-const/resolve-role-manifest-cid fallback-ptr role) (app-rel/resolve-bundle-manifest-cid fallback-ptr role))
                       (= (str/lower-case generic-cid) (chunk-const/resolve-role-manifest-cid {:manifest-cid generic-cid} role))
                       (nil? (chunk-const/resolve-role-manifest-cid bad-ptr role))
                       (nil? (app-rel/resolve-bundle-manifest-cid bad-ptr role))
                       (nil? (chunk-const/resolve-role-manifest-cid nil role))))))

(defspec ^{:doc "Property: chunk-manifest-v1 <-> tree-v1 roundtrip is lossless and preserves exact BIP-017a manifest-cid."}
  prop-chunk-manifest-v1-tree-v1-roundtrip-and-cid-preservation
  50
  (prop/for-all [manifest gen-valid-chunk-manifest-v1]
                (let [tree (chunk-const/chunk-manifest-v1->tree-v1 manifest)
                      orig-cid (chunk-const/manifest-cid manifest)
                      val-res (chunk-const/validate-tree-v1 tree)]
                  (and (= chunk-const/tree-v1-schema (:schema tree))
                       (= manifest (chunk-const/tree-v1->chunk-manifest-v1 tree))
                       (= orig-cid (chunk-const/tree-v1-cid tree) (:manifest-cid val-res))
                       (true? (:ok? val-res))
                       (= tree (:tree val-res))))))

(deftest cid64-manifest-keys-and-tree-v1-fail-closed-test
  (let [c0 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        c1 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        c2 "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        c3 "1111111111111111111111111111111111111111111111111111111111111111"
        cu (str/upper-case c0)
        valid-m {"version" 1 "artifact_name" "test.bin" "content_type" "application/octet-stream"
                 "chunk_size" chunk-const/min-chunk-bytes "total_bytes" 1024 "total_sha256" c0
                 "state_owner" c2 "retention_policy" {"grace_epochs" chunk-const/min-grace-epochs}
                 "chunks" [{"index" 0 "cid" c1 "size" 1024}]}
        vt (chunk-const/chunk-manifest-v1->tree-v1 valid-m)]
    (is (and (true? (chunk-const/cid64? c0))
             (= c0 (schema/normalize-cid64 (str "  " cu "\n")))
             (every? #(and (false? (chunk-const/cid64? %)) (nil? (schema/normalize-cid64 %)))
                     [nil "" "   " 123 :kw [] {} (subs c0 1) (str c0 "a") (str (subs c0 1) "g") (str "0x" (subs c0 2))])
             (= [:light-node-manifest-cid :full-node-manifest-cid :jvm-jar-manifest-cid :browser-manifest-cid :chunk-manifest-cid :manifest-cid]
                chunk-const/manifest-cid-keys)
             (= {:light-node :light-node-manifest-cid :full-node :full-node-manifest-cid :jvm-jar :jvm-jar-manifest-cid :browser :browser-manifest-cid}
                chunk-const/role-manifest-cid-keys)
             (= {} (chunk-const/extract-manifest-cids nil) (chunk-const/extract-manifest-cids "bad"))
             (= {:light-node-manifest-cid c0 :manifest-cid c1}
                (chunk-const/extract-manifest-cids {:light-node-manifest-cid (str " " cu " ") :manifest-cid c1 :x 1}))
             (= #{c3 c0 c1} (core-infra/extract-config-pointer-public-cids {:code-target-cid c3 :light-node-manifest-cid (str " " cu) :browser-manifest-cid c1 :full-node-manifest-cid "bad" :manifest-cid nil}))
             (true? (:ok? (chunk-const/validate-tree-v1 vt)))
             (every? #(let [r (chunk-const/validate-tree-v1 %)] (and (false? (:ok? r)) (= :invalid-manifest (:error r)) (nil? (chunk-const/tree-v1-cid %))))
                     [nil "bad" [] (dissoc vt :schema) (assoc vt :schema :bitecho/tree-v2)])
             (= :invalid-manifest (:error (chunk-const/validate-tree-v1 (assoc-in vt [:leaves 0 :cid] "bad"))))
             (= :storage-accounting-mismatch
                (:error (chunk-const/validate-tree-v1 (assoc vt :total-bytes 2048)))
                (:error (chunk-const/validate-tree-v1 (assoc-in vt [:leaves 0 :index] -1)))
                (:error (chunk-const/validate-tree-v1 (assoc vt :total-bytes 2048 :leaves [{:index 0 :cid c1 :size 1024} {:index 2 :cid c1 :size 1024}]))))))))

(defspec ^{:doc "BIP-081 W5 (CC-5.1): normalize-durable-records-on-boot is strictly idempotent, strips runtime keys, supports per-prefix retention views, and round-trips cleanly through denormalize-durable-records-for-rollback."}
  prop-w5-boot-normalizer-idempotence-and-rollback-roundtrip 40
  (prop/for-all [s1 (gen/choose 1 50) s2 (gen/choose 1 50)
                 sub (gen/elements ["bitecho.org/dev" "global" "bitecho.org/lab"])
                 dom (gen/elements [:circle :data :faucet :governance :physics])]
                (let [c1 (crypto/sha256-hex (str "w5-c1-" s1)) c2 (crypto/sha256-hex (str "w5-c2-" s2))
                      r1 {:subnet sub :path (str (name dom) "/item-" s1) :target c1 :seq s1 :leader-term 0 :mode :full}
                      r2 {:subnet sub :path (str "data/extra-" s2) :target c2 :seq s2 :leader-term 1 :mode :full}
                      mk #(:table (record/apply-record (record/init-record-table) %))
                      raw {:record-table (mk r2) dom {:record-table (mk r1)} :connected? true :connection-error "t" :kernel {:s 1} :rt-slots {:t 1}}
                      n1 (record/normalize-durable-records-on-boot raw)
                      dr (get-in n1 [:durable :records])
                      np (record/normalize-durable-records-on-boot raw {:prune-legacy? true})
                      rb (record/denormalize-durable-records-for-rollback np)]
                  (and (= [n1 dr c1 c2 c1 c1 c2 #{[sub (:path r1)]} false false]
                          [(record/normalize-durable-records-on-boot n1)
                           (get-in (record/normalize-durable-records-on-boot rb) [:durable :records])
                           (:target (record/resolve-record dr sub (:path r1)))
                           (:target (record/resolve-record dr sub (:path r2)))
                           (:target (record/resolve-record (:record-table rb) sub (:path r1)))
                           (:pointer/target (record/state-resolve-pointer np sub (:path r1)))
                           (:pointer/target (record/state-resolve-pointer np sub (:path r2)))
                           (record/matching-pointer-keys-for-target np c1)
                           (contains? np :record-table)
                           (contains? (get np dom) :record-table)])
                       (not-any? #(or (contains? n1 %) (contains? rb %)) [:connected? :connection-error :kernel :rt-slots])
                       (contains? (:records (record/mount-prefix-view np (str (name dom) "/"))) [sub (:path r1)])))))

;; =============================================================================
;; Consolidated BIP-017a Chunk Manifest, Quota, & Sans-IO Fetch State Machine
;; =============================================================================

(defn- make-valid-manifest
  [{:keys [total-bytes chunk-size owner-pubkey grace-epochs seed artifact-name]
    :or {total-bytes 523264 chunk-size 65536 grace-epochs 4 seed 1 artifact-name "af_heart.bin"}}]
  (let [n-chunks (quot (+ total-bytes (dec chunk-size)) chunk-size)
        chunks (mapv (fn [idx]
                       (let [sz (min chunk-size (- total-bytes (* idx chunk-size)))]
                         {"index" idx "cid" (crypto/sha256-hex (str "chunk-" seed "-" idx "-" sz)) "size" sz}))
                     (range n-chunks))]
    {"version" 1 "artifact_name" artifact-name "content_type" "application/octet-stream"
     "chunk_size" chunk-size "total_bytes" total-bytes
     "total_sha256" (crypto/sha256-hex (str "total-" seed "-" total-bytes))
     "chunks" chunks
     "state_owner" (or owner-pubkey (fressian/bytes->hex (:public (crypto/generate-keypair 42))))
     "retention_policy" {"grace_epochs" grace-epochs}}))

(defn- causes-sum [state] (reduce + 0 (vals (get-in state [:diagnostics :causes] {}))))

(deftest chunk-manifest-jcs-owner-quota-and-fetch-lifecycle-test
  (let [a64 (apply str (repeat 64 "a")) b64 (apply str (repeat 64 "b"))
        c1 (apply str (repeat 64 "1")) c2 (apply str (repeat 64 "2")) z128 (apply str (repeat 128 "0"))
        m1 {"version" 1 "total_bytes" 131072 "chunk_size" 65536 "total_sha256" a64 "state_owner" b64
            "retention_policy" {"grace_epochs" 4} "chunks" [{"size" 65536 "index" 0 "cid" c1} {"cid" c2 "size" 65536 "index" 1}]}
        m2 (array-map "chunks" [(array-map "cid" c1 "index" 0 "size" 65536) (array-map "index" 1 "size" 65536 "cid" c2)]
                      "retention_policy" {"grace_epochs" 4} "state_owner" b64 "total_sha256" a64 "chunk_size" 65536 "total_bytes" 131072 "version" 1)
        jcs1 (chunk-const/jcs-canonicalize m1)
        cid1 (chunk-const/manifest-cid m1)
        kp1 (crypto/generate-keypair 101) kp2 (crypto/generate-keypair 202)
        pub1 (fressian/bytes->hex (:public kp1)) pub2 (fressian/bytes->hex (:public kp2))
        mo (make-valid-manifest {:owner-pubkey pub1}) mcid (chunk-const/manifest-cid mo)
        env1 (chunk-const/sign-detached-owner-envelope mcid pub1 (:private kp1))
        r-over (chunk-const/clamp-cap :concurrency chunk-const/max-fetch-concurrency-940mb 16)
        r-ok (chunk-const/clamp-cap :concurrency chunk-const/max-fetch-concurrency-940mb 2)
        q-ok (chunk-const/evaluate-chunk-quota {:committed-bytes 1000 :staged-unhashed-bytes 500 :incoming-bytes 400 :max-quota-bytes 2000})
        q-507 (chunk-const/evaluate-chunk-quota {:committed-bytes 1000 :staged-unhashed-bytes 800 :incoming-bytes 300 :max-quota-bytes 2000})]
    (is (thrown? #?(:clj Exception :cljs js/Error) (chunk-const/jcs-canonicalize {"version" 1.5})))
    (is (and (= jcs1 (chunk-const/jcs-canonicalize m2))
             (= cid1 (chunk-const/manifest-cid m2) (crypto/sha256-hex (str chunk-const/manifest-domain-tag jcs1)))
             (= ["bitecho/chunk-manifest/v1" 65536 1048576 4194304 8192 2 3 4 2147483648]
                [chunk-const/manifest-domain-tag chunk-const/min-chunk-bytes chunk-const/default-chunk-bytes
                 chunk-const/max-chunk-bytes chunk-const/max-chunks-per-manifest chunk-const/default-fetch-concurrency
                 chunk-const/max-fetch-concurrency-940mb chunk-const/min-grace-epochs chunk-const/default-infra-chunk-quota-bytes])
             (= [3 true :cap-ceiling-clamped 2 false true]
                [(:value r-over) (:clamped? r-over) (get-in r-over [:effects 0 :kind]) (:value r-ok) (:clamped? r-ok) (empty? (:effects r-ok))])
             (:ok? (chunk-const/validate-manifest mo))
             (= [:missing-state-owner :missing-retention-policy :missing-retention-policy :storage-accounting-mismatch :max-bytes-exceeded]
                (mapv #(:error (apply chunk-const/validate-manifest %))
                      [[(dissoc mo "state_owner")] [(dissoc mo "retention_policy")] [(assoc-in mo ["retention_policy" "grace_epochs"] 3)]
                       [(assoc mo "total_bytes" 999999)] [mo {:max-bytes 100000}]]))
             (:ok? (chunk-const/verify-detached-owner-envelope mo env1))
             (= [:missing-state-owner :owner-signature-invalid :owner-signature-invalid :owner-signature-ambiguous]
                [(:error (chunk-const/verify-detached-owner-envelope (dissoc mo "state_owner") env1))
                 (:error (chunk-const/verify-detached-owner-envelope mo (assoc env1 :sig z128)))
                 (:error (chunk-const/verify-detached-owner-envelope mo (chunk-const/sign-detached-owner-envelope mcid pub2 (:private kp2))))
                 (:error (chunk-const/verify-detached-owner-envelope mo [env1 env1]))])
             (= [true 1500 200 false 507 1800 :chunk-store-quota-exceeded]
                [(:ok? q-ok) (:bytes-at-rest q-ok) (:http-status q-ok) (:ok? q-507) (:http-status q-507) (:bytes-at-rest q-507) (:error q-507)])
             (= [false false true false]
                (mapv #(:eligible? (chunk-const/refcounted-gc-eligible? %))
                      [{:refcount 1 :unreferenced-since-epoch 10 :current-epoch 20 :grace-epochs 4}
                       {:refcount 0 :unreferenced-since-epoch 10 :current-epoch 13 :grace-epochs 4}
                       {:refcount 0 :unreferenced-since-epoch 10 :current-epoch 14 :grace-epochs 4}
                       {:refcount 0 :unreferenced-since-epoch 10 :current-epoch 12 :grace-epochs 2}]))
             (= "sandbox" (get (chunk-const/safe-blob-response-headers {:cid a64 :content-type "text/html; charset=utf-8" :content-length 128}) "Content-Security-Policy"))
             (= "application/octet-stream" (get (chunk-const/safe-blob-response-headers {:cid a64 :content-type "image/svg+xml" :content-length 128}) "Content-Type"))
             (every? #(= % (get (chunk-const/safe-blob-response-headers {:cid a64 :content-type % :content-length 10}) "Content-Type"))
                     ["application/octet-stream" "application/wasm" "application/json" "text/plain; charset=utf-8" "text/markdown; charset=utf-8"]))))

  (testing "af_heart 8-chunk interrupt/resume with zero redundant fetches and fault injection invariants"
    (let [mf (make-valid-manifest {:total-bytes 523264 :chunk-size 65536})
          chunks (get mf "chunks")
          st0 (:state (chunk-const/init-fetch-state {:manifest mf :mirrors ["https://m1" "https://m2"] :concurrency 2}))
          [st1 effs1] (chunk-const/transition st0 {:type :start :generation 1 :cached-indices #{}})
          st-4 (loop [st st1 effs effs1 n 0]
                 (if (>= n 4) st
                     (let [fe (first (filter #(= :fetch-chunk (:type %)) effs))
                           ch (nth chunks (:index fe))
                           [sf ef] (chunk-const/transition st {:type :chunk-fetched :generation 1 :index (:index fe) :mirror (:mirror fe) :cid (get ch "cid") :size (get ch "size")})
                           [sd ed] (reduce (fn [[s a] e] (if (= :digest-chunk (:type e)) (let [[s2 e2] (chunk-const/transition s {:type :digest-result :generation 1 :index (:index e) :ok? true})] [s2 (into a e2)]) [s (conj a e)])) [sf []] ef)]
                       (recur sd (concat (rest (filter #(= :fetch-chunk (:type %)) effs)) ed) (inc n)))))
          [st-p _] (chunk-const/transition st-4 {:type :pause :generation 1})
          [st-r effs-r] (chunk-const/transition st-p {:type :resume :generation 2 :cached-indices #{0 1 2 3}})
          [st-done idxs] (loop [st st-r pe (vec effs-r) idxs [] k 0]
                           (if (or (#{:complete :failed} (:phase st)) (> k 50) (empty? pe)) [st idxs]
                               (let [e (first pe) re (subvec pe 1)]
                                 (case (:type e)
                                   :fetch-chunk (let [ch (nth chunks (:index e)) [s2 e2] (chunk-const/transition st {:type :chunk-fetched :generation 2 :index (:index e) :mirror (:mirror e) :cid (get ch "cid") :size (get ch "size")})] (recur s2 (into re e2) (conj idxs (:index e)) (inc k)))
                                   :digest-chunk (let [[s2 e2] (chunk-const/transition st {:type :digest-result :generation 2 :index (:index e) :ok? true})] (recur s2 (into re e2) idxs (inc k)))
                                   :digest-final (let [[s2 e2] (chunk-const/transition st {:type :digest-final :generation 2 :sha256 (get mf "total_sha256")})] (recur s2 (into re e2) idxs (inc k)))
                                   (recur st re idxs (inc k))))))
          mf2 (make-valid-manifest {:total-bytes 131072 :chunk-size 65536})
          fs0 (:state (chunk-const/init-fetch-state {:manifest mf2 :mirrors ["https://m1" "https://m2"] :concurrency 2 :max-retries 2}))
          [fa1 fe1] (chunk-const/transition fs0 {:type :start :generation 1})
          f0 (first (filter #(= :fetch-chunk (:type %)) fe1))
          [fa2 fe2] (chunk-const/transition fa1 {:type :chunk-fetched :generation 1 :index (:index f0) :mirror (:mirror f0) :cid (apply str (repeat 64 "0")) :size 65536})
          rf (first (filter #(= :fetch-chunk (:type %)) fe2))
          [fa3 _] (chunk-const/transition fa2 {:type :chunk-fetched :generation 1 :index (:index rf) :mirror (:mirror rf) :cid (get-in mf2 ["chunks" (:index rf) "cid"]) :size 1234})
          [g410 _] (chunk-const/transition fa1 {:type :chunk-http-error :generation 1 :index (:index f0) :mirror (:mirror f0) :status 410 :reason "gone"})
          [ce1 _] (chunk-const/transition fs0 {:type :start :generation 1 :cached-indices #{0 1}})
          [ce2 cee] (chunk-const/transition ce1 {:type :cache-evicted :generation 1 :index 0})
          [st-g2 _] (chunk-const/transition fs0 {:type :start :generation 2})
          [st-st _] (chunk-const/transition st-g2 {:type :chunk-fetched :generation 1 :index 0 :mirror "https://m1" :cid (get-in mf2 ["chunks" 0 "cid"]) :size 65536})
          [cor _] (chunk-const/transition ce1 {:type :digest-result :generation 1 :index 0 :ok? false :reason "corrupt"})
          [da _] (chunk-const/transition ce1 {:type :digest-result :generation 1 :index 0 :ok? true})
          [db _] (chunk-const/transition da {:type :digest-result :generation 1 :index 1 :ok? true})
          [dc _] (chunk-const/transition db {:type :digest-final :generation 1 :sha256 (apply str (repeat 64 "f"))})]
      (is (and (= [:paused 2 :complete 8 [4 5 6 7] 4] [(:phase st-p) (:generation st-r) (:phase st-done) (:hash-cursor st-done) (vec (sort idxs)) (- (:network-fetches st-done) (:network-fetches st-p))])
               (contains? (:blacklisted-mirrors fa2) (:mirror f0)) (= :failed (:phase fa3))
               (= :failed (:phase g410)) (empty? (:blacklisted-mirrors g410))
               (= 1 (get-in g410 [:diagnostics :causes :chunk-gone]) (get-in g410 [:diagnostics :causes :grace-expired]))
               (some #(and (= :fetch-chunk (:type %)) (= 0 (:index %))) cee)
               (= (dissoc st-g2 :diagnostics) (dissoc st-st :diagnostics))
               (= 1 (get-in st-st [:diagnostics :causes :ignored-stale-chunk]) (get-in cor [:diagnostics :causes :staged-chunk-corrupt]) (get-in dc [:diagnostics :causes :total-sha256-mismatch]))
               (every? #(= (get-in % [:diagnostics :dropped]) (causes-sum %)) [st-done fa3 g410 ce2 st-st dc]))))))

(defspec ^{:doc "Property: RFC 8785 JCS canonicalization and manifest-cid are deterministic and order-independent."}
  prop-jcs-manifest-cid-deterministic 50
  (prop/for-all [total-chunks (gen/choose 1 12) chunk-size (gen/elements [65536 131072 262144 1048576]) seed (gen/choose 1 100000)]
                (let [m (make-valid-manifest {:total-bytes (* total-chunks chunk-size) :chunk-size chunk-size :seed seed})
                      m-rev (into {} (reverse (seq m)))]
                  (and (= (chunk-const/jcs-canonicalize m) (chunk-const/jcs-canonicalize m-rev))
                       (= (chunk-const/manifest-cid m) (chunk-const/manifest-cid m-rev))
                       (true? (:ok? (chunk-const/validate-manifest m)))))))

(defspec ^{:doc "Property: Pure (min constant config) cap clamp never exceeds ceiling and always emits :cap-ceiling-clamped when clamped."}
  prop-cap-ceiling-clamp-invariant 100
  (prop/for-all [ceiling (gen/choose 1 1000000) requested (gen/choose 1 2000000)]
                (let [res (chunk-const/clamp-cap :test-cap ceiling requested)]
                  (and (= (:value res) (min ceiling requested))
                       (if (> requested ceiling)
                         (and (true? (:clamped? res)) (= :cap-ceiling-clamped (get-in res [:effects 0 :kind])))
                         (and (false? (:clamped? res)) (empty? (:effects res))))))))

(defspec ^{:doc "Model-based command-sequence test for chunk-fetch/transition: preserves generation monotonicity, RAM backpressure, hash-cursor strict order, staged-bytes accounting, and :dropped == sum(causes)."}
  prop-chunk-fetch-command-sequence-invariants 40
  (prop/for-all [n-chunks (gen/choose 2 8) concurrency (gen/choose 1 5)
                 cmds (gen/vector (gen/tuple (gen/elements [:fetch-ok :fetch-corrupt :http-410 :cache-evict :stale-callback :digest-ok :pause-resume]) (gen/choose 0 7)) 5 25)]
                (let [manifest (make-valid-manifest {:total-bytes (* n-chunks 65536) :chunk-size 65536 :seed 7})
                      chunks (get manifest "chunks")
                      [st0 _] (chunk-const/transition (:state (chunk-const/init-fetch-state {:manifest manifest :mirrors ["https://m1" "https://m2" "https://m3"] :concurrency concurrency})) {:type :start :generation 1})
                      final-state
                      (reduce (fn [st [op raw-idx]]
                                (let [idx (mod raw-idx n-chunks) g (:generation st) ch (nth chunks idx)
                                      ife (get (:in-flight st) idx) m (or (:mirror ife) "https://m1")]
                                  (first (case op
                                           :fetch-ok (if ife (chunk-const/transition st {:type :chunk-fetched :generation g :index idx :mirror m :cid (get ch "cid") :size (get ch "size")}) [st []])
                                           :fetch-corrupt (if ife (chunk-const/transition st {:type :chunk-fetched :generation g :index idx :mirror m :cid (apply str (repeat 64 "0")) :size (get ch "size")}) [st []])
                                           :http-410 (if ife (chunk-const/transition st {:type :chunk-http-error :generation g :index idx :mirror m :status 410 :reason "gone"}) [st []])
                                           :cache-evict (if (contains? (:staged-chunks st) idx) (chunk-const/transition st {:type :cache-evicted :generation g :index idx}) [st []])
                                           :stale-callback (chunk-const/transition st {:type :chunk-fetched :generation (dec g) :index idx :mirror m :cid (get ch "cid") :size (get ch "size")})
                                           :digest-ok (if (and (:hash-in-flight? st) (< (:hash-cursor st) n-chunks)) (chunk-const/transition st {:type :digest-result :generation g :index (:hash-cursor st) :ok? true}) [st []])
                                           :pause-resume (if (= :fetching (:phase st)) (let [[sp _] (chunk-const/transition st {:type :pause :generation g})] (chunk-const/transition sp {:type :resume :generation (inc g) :cached-indices (set (keys (:staged-chunks sp)))})) [st []])))))
                              st0 cmds)]
                  (and (<= (:concurrency final-state) chunk-const/max-fetch-concurrency-940mb)
                       (<= (count (:in-flight final-state)) (:concurrency final-state))
                       (<= (:hash-cursor final-state) n-chunks)
                       (= (:bytes-at-rest final-state) (+ (:hashed-bytes final-state) (:staged-unhashed-bytes final-state)))
                       (= (get-in final-state [:diagnostics :dropped]) (causes-sum final-state))))))

;; =============================================================================
;; Consolidated Pointer Cache Readthrough, `--sync`, & Anti-Downgrade Invariants
;; =============================================================================

(defn- make-sync-node [seed & [{:keys [subnet-id] :or {subnet-id "bitecho.org/dev"}}]]
  (let [kp (crypto/generate-keypair seed) pub (fressian/bytes->hex (:public kp))]
    {:pubkey pub :privkey (:private kp)
     :state (hub-pers/init-light-state {:pubkey pub} {:subnet-id subnet-id :subscribed-subnets #{subnet-id "bitecho.org/welcome-01"} :epoch 10})}))

(defn- make-sync-artifact [node sub path seq-n content & [{:keys [leader-term] :or {leader-term 0}}]]
  (let [bs (fressian/utf8->bytes content) blob (chunk-const/make-blob bs "text/plain")]
    {:bytes bs :blob blob :cid (:blob/cid blob)
     :pointer (record/sign-pointer (:privkey node) {:pointer/subnet sub :pointer/path path :pointer/seq (long seq-n) :pointer/leader-term (long leader-term)
                                                    :pointer/target (:blob/cid blob) :pointer/authority (:pubkey node) :pointer/timestamp (+ 1797600000000 (* 1000 (long seq-n)))
                                                    :pointer/proof {:proof/type :self}})}))

(defspec ^{:doc "Generative: --sync propagates 'sync' true and passes validate-ctl-flags across canonical & standalone read verbs."}
  prop-cli-sync-flag-extraction-and-validation 35
  (prop/for-all [sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra"]) idx (gen/choose 1 50) sync? gen/boolean]
                (let [ws #(if sync? (conj % "--sync") %)
                      path (str "plans/item-" idx ".edn") slot (str "slot-" idx) cap (str "cap-" idx) bip (str "BIP-0" (+ 10 idx))]
                  (every? (fn [[verb toks exp-cmd]]
                            (let [m (cli/build-cmd-map verb toks)]
                              (and (:ok? (cli/validate-ctl-flags verb [] toks)) (= exp-cmd (get m "cmd")) (= sync? (true? (get m "sync"))))))
                          [["get" (ws ["--subnet-id" sub "--path" path]) "artifact-get"]
                           ["get" (ws ["--subnet-id" sub "--slot-id" slot]) "storage-get"]
                           ["get" (ws ["--subnet-id" sub "--capability-id" cap]) "capability-resolve"]
                           ["get" (ws ["--subnet-id" sub "--bip-id" bip]) "bip-status"]
                           ["list" (ws ["--subnet-id" sub "--prefix" "plans/"]) "artifact-list"]
                           ["list" (ws ["--slots" "--subnet-id" sub]) "storage-list"]
                           ["list" (ws ["--capabilities" "--subnet-id" sub]) "capability-list"]
                           ["query" (ws ["--verify-anchor" "--subnet-id" sub "--parent-subnet" "bitecho.org"]) "verify-subnet-anchor"]]))))

(defspec ^{:doc "Generative: plan-pointer-readthrough plans remote refresh on warm cache when --sync is requested, while keeping cached --cid local."}
  prop-plan-pointer-readthrough-honors-sync-flag 30
  (prop/for-all [sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra"]) seq-n (gen/choose 1 50)]
                (let [pub (make-sync-node "plan-pub" {:subnet-id sub}) warm (make-sync-node "plan-warm" {:subnet-id sub})
                      path (str "plans/t-" seq-n ".edn") art (make-sync-artifact pub sub path seq-n "{:ok true}")
                      spath (str "storage/" (:pubkey warm) "/cfg") stor (make-sync-artifact warm sub spath seq-n "slot")
                      st1 (-> (:state warm)
                              (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer art) (:bytes art)) :state
                              (hub-storage/hydrate-fetched-pointer-and-blob :storage-path sub spath (:pointer stor) (:bytes stor)) :state)]
                  (and (false? (:needed? (hub-storage/plan-pointer-readthrough st1 "artifact-get" {"subnet_id" sub "path" path})))
                       (false? (:needed? (hub-storage/plan-pointer-readthrough st1 "artifact-get" {"subnet_id" sub "cid" (:cid art) "sync" true})))
                       (true? (:needed? (hub-storage/plan-pointer-readthrough st1 "artifact-list" {"subnet_id" sub "prefix" "plans/"})))
                       (false? (:needed? (hub-storage/plan-pointer-readthrough st1 "artifact-list" {"subnet_id" sub "prefix" "plans/" "local_only" true})))
                       (true? (:needed? (hub-storage/plan-pointer-readthrough st1 "artifact-get" {"subnet_id" sub "path" path "sync" true})))
                       (true? (:needed? (hub-storage/plan-pointer-readthrough st1 "storage-get" {"subnet_id" sub "slot" "cfg" "sync" true})))))))

(defspec ^{:doc "Generative: pointer hydration strictly advances when remote seq > local seq, rejects lagging seq < local seq, and keeps read-index synced."}
  prop-hydrate-pointer-monotonic-seq-no-downgrade 30
  (prop/for-all [low (gen/choose 1 20) d1 (gen/choose 1 10) d2 (gen/choose 1 10)]
                (let [mid (+ low d1) high (+ mid d2) sub "bitecho.org/dev" path "plans/tracker/lumen.edn"
                      pub (make-sync-node "mp") rdr (make-sync-node "mr")
                      a-low (make-sync-artifact pub sub path low "{:low 1}")
                      a-mid (make-sync-artifact pub sub path mid "{:mid 1}")
                      a-high (make-sync-artifact pub sub path high (str "{:seq " high "}"))
                      hm (hub-storage/hydrate-fetched-pointer-and-blob (:state rdr) :artifact-path sub path (:pointer a-mid) (:bytes a-mid))
                      st-m (assoc (:state hm) :read-index (read-index/ensure-read-index (:state hm)))
                      hs-ptr (hub-storage/hydrate-fetched-artifact-pointer st-m sub path (:pointer a-low))
                      hs-list (hub-storage/hydrate-fetched-artifact-list st-m sub [(:pointer a-low)])
                      ha (hub-storage/hydrate-fetched-pointer-and-blob (:state hs-list) :artifact-path sub path (:pointer a-high) (:bytes a-high))
                      ga (hub-dispatch/handle-command (:state ha) {"cmd" "artifact-get" "subnet_id" sub "path" path} (:privkey rdr))]
                  (and (= :stale-remote-pointer (:error hs-ptr)) (= 1 (:stale-ignored-count hs-list))
                       (= high (:pointer/seq (record/state-resolve-pointer (:state ha) sub path)) (record/state-min-seq (:state ha) sub path) (hub-common/fx-reply ga "seq"))))))

(deftest sync-stale-cache-refresh-bool-flags-and-equivocation-test
  (let [pub (make-sync-node "sp") daemon (make-sync-node "sd") sub "bitecho.org/dev" path "plans/l1.edn"
        a42 (make-sync-artifact pub sub path 42 "{:seq 42}") a43 (make-sync-artifact pub sub path 43 "{:seq 43}")
        a55 (make-sync-artifact pub sub path 55 "{:v 1}" {:leader-term 2}) a55e (make-sync-artifact pub sub path 55 "{:v 2}" {:leader-term 2})
        remote-a (atom a42) disk-a (atom {(:cid a42) (:blob a42)})
        st0 (-> (:state daemon) (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer a42) (:bytes a42)) :state)
        sa (atom (-> st0 (assoc :read-index (read-index/ensure-read-index st0)) (chunk-const/prune-inline-hot-blobs 0)))
        io {:emit! (constantly nil) :parse-json (constantly nil) :resolve-relay-url (constantly "https://ns1.bitecho.org")
            :enrich-artifact-cmd-map (fn [_ m _] m) :maybe-write-artifact-out-file! (constantly {:applied? false})
            :connection-live? (constantly true) :sync-conn-diagnostics! (constantly nil) :save-state-async! (constantly nil)
            :apply-conn-event! (constantly nil) :mirror-to-relay! (fn [_ _ _ _ cb] (cb false))
            :hydrate-state-for-read!
            (fn [_ s verb cm _ cb]
              (let [r @remote-a p (get cm "path")]
                (if (and (= verb "artifact-get") p (or (true? (get cm "sync")) (nil? (record/state-resolve-pointer @s sub p))))
                  (let [h (hub-storage/hydrate-fetched-pointer-and-blob @s :artifact-path sub p (:pointer r) (:bytes r))]
                    (when (:ok? h) (swap! disk-a assoc (:cid r) (:blob r)) (reset! s (:state h))) (cb @s))
                  (let [c (chunk-const/resolve-read-target-cid @s verb cm)] (cb (if-let [b (get @disk-a c)] (chunk-const/inject-hydrated-blob @s c b) @s))))))
            :hydrate-pointer-readthrough! (fn [s _ _ _ cb] (cb @s))}
        ctx {:state-atom sa :state-file "/tmp/s/state.fressian" :conn-atom (atom {:phase :connected :generation 1}) :identity {:pubkey (:pubkey daemon) :privkey-bytes (:privkey daemon)} :bootstrap {} :conn-opts {}}
        r0 (ln-shared/handle-serve-line! (cli/build-cmd-map "get" ["--subnet-id" sub "--path" path]) ctx io)
        _ (reset! remote-a a43)
        r-nosync (ln-shared/handle-serve-line! (cli/build-cmd-map "get" ["--subnet-id" sub "--path" path]) ctx io)
        r-sync (ln-shared/handle-serve-line! (cli/build-cmd-map "get" ["--sync" "--subnet-id" sub "--path" path]) ctx io)
        st55 (:state (hub-storage/hydrate-fetched-pointer-and-blob (:state daemon) :artifact-path sub path (:pointer a55) (:bytes a55)))
        eqv (hub-storage/hydrate-fetched-pointer-and-blob st55 :artifact-path sub path (:pointer a55e) (:bytes a55e))]
    (is (and (= [42 42 43] [(get r0 "seq") (get r-nosync "seq") (get r-sync "seq")])
             (false? (get (cli/build-cmd-map "get" ["--sync=false" "--subnet-id" sub "--path" path]) "sync"))
             (false? (get (cli/build-cmd-map "list" ["--local-only=false" "--subnet-id" sub "--prefix" "plans/"]) "local_only"))
             (= :invalid-cli-flags (:mode (args/parse-light-node-args ["ctl" "get" "--sync=maybe" "--subnet-id" sub "--path" path] {:default-state-dir "/tmp/s"})))
             (true? (:equivocation? eqv)) (= :remote-pointer-equivocation (:error eqv))))))
