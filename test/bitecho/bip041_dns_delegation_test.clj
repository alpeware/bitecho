(ns bitecho.bip041-dns-delegation-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for BIP-041:
   1. Circle isolation & fail-closed :quorum (no wildcard dns/* over dns/NS/*, pinned circle :signers-path).
   2. Revocation-safe merge-upgraded-policy & first-boot stale signer purge (:stale-snapshot-signer-purged).
   3. SPKI parity across create-quorum-proof, authorize-path-acl, and verify-pointer-proof.
   4. Pointer-over-config multi-NS resolution, signed glue only, SERVFAIL on unverifiable/missing glue,
      and :legacy-config-dns-fallback when no pointer exists.
   5. Root apex (:root-ns) vs child apex (dns/NS/<zone>) NS derivation.
   6. Zone/SNI split (:dns/:zone, :http/:sni-domain, :sni-routes) & JVM/CLJS parity.
   7. Shell lifecycle command-sequence reducer (Rules 4 & 5: stale generation, failed dials, drops).
   8. Pre-cutover parity diff & ops script (Rule 6).
   9. Revert-pointer renewal gate (:missing-or-stale-revert-pointer)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.bip041 :as bip041]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.dns :as dns]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private spki-prefix "302a300506032b6570032100")

(defn- make-kp
  [seed]
  (let [kp (crypto/generate-keypair (str "bip041-" seed))
        spki (str/lower-case (basalt/bytes->hex (:public kp)))
        raw (if (and (= 88 (count spki)) (str/starts-with? spki spki-prefix))
              (subs spki 24)
              spki)]
    {:pubkey-spki spki
     :pubkey-raw raw
     :privkey (:private kp)}))

;; =============================================================================
;; 1 & 3. Circle Isolation, Pinned Circle Path, Fail-Closed Quorum & SPKI Parity
;; =============================================================================

(defspec ^{:doc "Verifies BIP-041 circle isolation, pinned :signers-path, fail-closed :quorum, and SPKI parity."}
  prop-bip041-circle-isolation-and-spki-parity 25
  (prop/for-all [seq-num (gen/choose 1 50)
                 use-raw-in-acl? gen/boolean
                 use-raw-in-proof? gen/boolean]
                (let [p1 (make-kp (str "proto1-" seq-num))
                      p2 (make-kp (str "proto2-" seq-num))
                      i1 (make-kp (str "inc1-" seq-num))
                      i2 (make-kp (str "inc2-" seq-num))
                      fmt-acl (fn [kp] (if use-raw-in-acl? (:pubkey-raw kp) (:pubkey-spki kp)))
                      fmt-prf (fn [kp] (if use-raw-in-proof? (:pubkey-raw kp) (:pubkey-spki kp)))
                      target (apply str (repeat 64 "a"))
                      path-acl [{:pattern "dns/NS/devnet"
                                 :principal {:type :quorum
                                             :signers #{(fmt-acl p1) (fmt-acl p2)}
                                             :threshold 2}}
                                {:pattern "dns/NS/inc.ingress"
                                 :principal {:type :quorum
                                             :signers-path "circles/inc/signers"
                                             :threshold 2}}
                                {:pattern "dns/NS/*"
                                 :principal {:type :quorum :signers #{} :threshold 2}}]
                      ctx {:path-acl path-acl
                           :circle-signers {"circles/inc/signers" {:signers #{(fmt-acl i1) (fmt-acl i2)}
                                                                   :threshold 2}}}
          ;; Valid protocol quorum on dns/NS/devnet (mixed raw/SPKI!)
                      devnet-proof (data/create-quorum-proof
                                    [{:pubkey (fmt-prf p1) :privkey (:privkey p1)}
                                     {:pubkey (fmt-prf p2) :privkey (:privkey p2)}]
                                    "bitecho.org/infra" "dns/NS/devnet" seq-num target)
                      devnet-ptr (data/sign-pointer
                                  (:privkey p1)
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "dns/NS/devnet"
                                   :pointer/authority (fmt-prf p1)
                                   :pointer/seq seq-num
                                   :pointer/target target
                                   :pointer/proof devnet-proof})
          ;; Valid inc circle quorum via pinned :signers-path on dns/NS/inc.ingress
                      inc-proof (data/create-quorum-proof
                                 [{:pubkey (fmt-prf i1) :privkey (:privkey i1)}
                                  {:pubkey (fmt-prf i2) :privkey (:privkey i2)}]
                                 "bitecho.org/infra" "dns/NS/inc.ingress" seq-num target)
                      inc-ptr (data/sign-pointer
                               (:privkey i1)
                               {:pointer/subnet "bitecho.org/infra"
                                :pointer/path "dns/NS/inc.ingress"
                                :pointer/authority (fmt-prf i1)
                                :pointer/seq seq-num
                                :pointer/target target
                                :pointer/proof inc-proof})
          ;; Wrong-circle (inc signing dns/NS/devnet) MUST reject
                      wrong-circle-ptr (data/sign-pointer
                                        (:privkey i1)
                                        {:pointer/subnet "bitecho.org/infra"
                                         :pointer/path "dns/NS/devnet"
                                         :pointer/authority (fmt-prf i1)
                                         :pointer/seq seq-num
                                         :pointer/target target
                                         :pointer/proof (data/create-quorum-proof
                                                         [{:pubkey (fmt-prf i1) :privkey (:privkey i1)}
                                                          {:pubkey (fmt-prf i2) :privkey (:privkey i2)}]
                                                         "bitecho.org/infra" "dns/NS/devnet" seq-num target)})
          ;; Unmatched dns/NS/rogue MUST fail closed with :missing-quorum-signers
                      unmatched-ptr (data/sign-pointer
                                     (:privkey p1)
                                     {:pointer/subnet "bitecho.org/infra"
                                      :pointer/path "dns/NS/rogue"
                                      :pointer/authority (fmt-prf p1)
                                      :pointer/seq seq-num
                                      :pointer/target target
                                      :pointer/proof devnet-proof})
                      r-devnet (data/verify-pointer devnet-ptr ctx)
                      r-inc (data/verify-pointer inc-ptr ctx)
                      r-wrong (data/verify-pointer wrong-circle-ptr ctx)
                      r-unmatched (data/verify-pointer unmatched-ptr ctx)]
                  (and (true? (:ok? r-devnet))
                       (true? (:ok? r-inc))
                       (false? (:ok? r-wrong))
                       (= :quorum-proof-required (:error r-wrong))
                       (false? (:ok? r-unmatched))
                       (= :missing-quorum-signers (:error r-unmatched))))))

;; =============================================================================
;; 2. Revocation-Safe Policy Merge & First-Boot Purge
;; =============================================================================

(defspec ^{:doc "Verifies revocation-safe merge-upgraded-policy and first-boot stale snapshot signer purge."}
  prop-bip041-revocation-safe-merge-and-purge 30
  (prop/for-all [revoked-cnt (gen/choose 1 4)]
                (let [active-signers #{"302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                       "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
                      revoked-signers (set (for [i (range revoked-cnt)]
                                             (str spki-prefix (format "%064x" (+ 1000 i)))))
                      default-pol {:subnet/id "bitecho.org/infra"
                                   :subnet/path-acl [{:pattern "dns/NS/devnet"
                                                      :principal {:type :quorum :signers active-signers :threshold 2}}]}
                      snap-pol {:subnet/id "bitecho.org/infra"
                                :subnet/path-acl [{:pattern "dns/NS/devnet"
                                                   :principal {:type :allowlist
                                                               :signers (into active-signers revoked-signers)
                                                               :threshold 1}}]}
                      merged (core-infra/merge-upgraded-policy default-pol snap-pol)
                      merged-rule (first (filter #(= "dns/NS/devnet" (:pattern %)) (:subnet/path-acl merged)))
                      purged (bip041/purge-stale-snapshot-signers snap-pol {"dns/NS/devnet" active-signers})
                      purged-rule (first (filter #(= "dns/NS/devnet" (:pattern %)) (get-in purged [:policy :subnet/path-acl])))]
                  (and (= :quorum (get-in merged-rule [:principal :type]))
                       (= 2 (get-in merged-rule [:principal :threshold]))
                       (= active-signers (get-in merged-rule [:principal :signers]))
                       (= revoked-cnt (:purged-count purged))
                       (= active-signers (get-in purged-rule [:principal :signers]))
                       (some #(= :stale-snapshot-signer-purged (:reason %)) (:effects purged))))))

;; =============================================================================
;; 4 & 5. Pointer-Over-Config Multi-NS, Signed Glue Only, SERVFAIL & Apex NS
;; =============================================================================

(defn- make-dns-state-with-ns-pointer
  [subzone blob-map verified?]
  (let [cid (apply str (repeat 64 "b"))
        blob-bytes (fressian/encode-canonical blob-map)
        ptr (cond-> {:pointer/subnet "bitecho.org/infra"
                     :pointer/path (str "dns/NS/" subzone)
                     :pointer/seq 1
                     :pointer/target cid}
              (false? verified?) (assoc :pointer/verified? false))]
    {:bitecho.subnet/unified? true
     :subnet-id "bitecho.org/infra"
     :data {:pointers {["bitecho.org/infra" (str "dns/NS/" subzone)] ptr}
            :blobs {:entries {cid {:blob/cid cid
                                   :media-type "application/fressian"
                                   :bytes blob-bytes
                                   :blob/bytes blob-bytes}}}}}))

(deftest test-bip041-pointer-first-multi-ns-glue-and-apex
  (let [cfg {:domain "bitecho.org"
             :dns {:zone "bitecho.org"
                   :root-ns ["ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org"]
                   :delegated-ingress {"devnet" {:ns "ns-static.devnet.bitecho.org" :ip4 "192.0.2.99" :ttl 60}}}}]
    (testing "Verified dns/NS/<zone> pointer beats static config and serves ALL multi-NS records + signed glue"
      (let [st (make-dns-state-with-ns-pointer
                "devnet"
                {:records ["ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"]
                 :glue {"ns1.devnet.bitecho.org" "198.51.100.1"
                        "ns2.devnet.bitecho.org" "198.51.100.2"}
                 :ttl 120}
                true)
            resp (dns/resolve-query cfg st {:id 1 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :noerror (:rcode resp)))
        (is (= #{"ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"}
               (set (map :rdata (:authority resp)))))
        (is (= #{"198.51.100.1" "198.51.100.2"}
               (set (map :rdata (:additional resp)))))))
    (testing "Unverifiable dns/NS/<zone> pointer fails closed with SERVFAIL + :unverifiable-dns-ns-pointer (NO static fallback)"
      (let [st (make-dns-state-with-ns-pointer
                "devnet"
                {:records ["ns1.devnet.bitecho.org"]
                 :glue {"ns1.devnet.bitecho.org" "198.51.100.1"}}
                false)
            resp (dns/resolve-query cfg st {:id 2 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :servfail (:rcode resp)))
        (is (= :unverifiable-dns-ns-pointer (get-in resp [:diagnose :reason])))))
    (testing "Missing signed glue in verified dns/NS/<zone> pointer returns SERVFAIL + :missing-signed-dns-glue"
      (let [st (make-dns-state-with-ns-pointer
                "devnet"
                {:records ["ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"]
                 :glue {"ns1.devnet.bitecho.org" "198.51.100.1"}}
                true)
            resp (dns/resolve-query cfg st {:id 3 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :servfail (:rcode resp)))
        (is (= :missing-signed-dns-glue (get-in resp [:diagnose :reason])))))
    (testing "Config-only fallback (when NO pointer exists) emits :legacy-config-dns-fallback"
      (let [st {:bitecho.subnet/unified? true :subnet-id "bitecho.org/infra" :data {:pointers {} :blobs {:entries {}}}}
            resp (dns/resolve-query cfg st {:id 4 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :noerror (:rcode resp)))
        (is (= :legacy-config-dns-fallback (get-in resp [:diagnose :reason])))))
    (testing "Root apex NS comes from genesis :root-ns; child apex NS comes from dns/NS/<zone>"
      (let [custom-root-cfg (assoc-in cfg [:dns :root-ns] ["a.root.bitecho.org" "b.root.bitecho.org"])
            root-resp (dns/resolve-query custom-root-cfg {} {:id 5 :questions [{:qname "bitecho.org" :qtype :NS :qclass :IN}]} 1000)
            child-cfg {:dns {:zone "devnet.bitecho.org" :child-zone-subzone "devnet"}}
            child-st (make-dns-state-with-ns-pointer
                      "devnet"
                      {:records ["ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"]
                       :glue {"ns1.devnet.bitecho.org" "198.51.100.1"
                              "ns2.devnet.bitecho.org" "198.51.100.2"}}
                      true)
            child-resp (dns/resolve-query child-cfg child-st {:id 6 :questions [{:qname "devnet.bitecho.org" :qtype :NS :qclass :IN}]} 1000)]
        (is (= #{"a.root.bitecho.org" "b.root.bitecho.org"}
               (set (map :rdata (:answers root-resp)))))
        (is (= #{"ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"}
               (set (map :rdata (:answers child-resp)))))))))

;; =============================================================================
;; 6. Zone/SNI Split & JVM/CLJS Parity
;; =============================================================================

(defspec ^{:doc "Verifies BIP-041 zone/SNI split normalization and shared JVM/CLJS :sni-routes dispatch."}
  prop-bip041-zone-sni-normalization-and-dispatch 30
  (prop/for-all [sub (gen/elements ["faucet" "nexus" "inc"])]
                (let [legacy (bip041/normalize-zone-sni-config {:domain "bitecho.org"})
                      explicit (bip041/normalize-zone-sni-config {:dns {:zone "devnet.bitecho.org"}
                                                                  :http {:sni-domain "inc.ingress.devnet.bitecho.org"
                                                                         :sni-routes {(str sub ".inc.ingress.devnet.bitecho.org")
                                                                                      {:host "10.0.0.5" :port 5010}}}})
                      default-https {:host "127.0.0.1" :port 8443}
                      ingress-target {:host "127.0.0.1" :port 5010}
                      matched (bip041/dispatch-sni-route (str sub ".inc.ingress.devnet.bitecho.org")
                                                         (:sni-routes explicit)
                                                         (:sni-domain explicit)
                                                         ingress-target
                                                         default-https)
                      fallback (bip041/dispatch-sni-route "bitecho.org"
                                                          (:sni-routes explicit)
                                                          (:sni-domain explicit)
                                                          ingress-target
                                                          default-https)]
                  (and (= "bitecho.org" (:zone legacy))
                       (= "bitecho.org" (:sni-domain legacy))
                       (= :legacy-domain-fallback (get-in legacy [:diagnose :reason]))
                       (= "devnet.bitecho.org" (:zone explicit))
                       (= "inc.ingress.devnet.bitecho.org" (:sni-domain explicit))
                       (nil? (:diagnose explicit))
                       (= {:host "10.0.0.5" :port 5010} matched)
                       (= default-https fallback)))))

;; =============================================================================
;; 7. Shell Lifecycle Command-Sequence Reducer (Rules 4 & 5)
;; =============================================================================

(defspec ^{:doc "Verifies single-authority generation-tagged DNS shell lifecycle reducer under stale gens and drops."}
  prop-bip041-shell-lifecycle-stale-gen-and-drops 40
  (prop/for-all [cmds (gen/vector (gen/one-of
                                   [(gen/return {:type :start})
                                    (gen/fmap (fn [g] {:type :opened :generation g}) (gen/choose 0 4))
                                    (gen/fmap (fn [g] {:type :dial-failed :generation g :error :econnrefused}) (gen/choose 0 4))
                                    (gen/fmap (fn [g] {:type :drop :generation g :reason :unverifiable-dns-ns-pointer}) (gen/choose 0 4))])
                                  1 25)]
                (let [{:keys [state effects]}
                      (reduce (fn [{:keys [state effects]} cmd]
                                (let [ev (if (= :start (:type cmd))
                                           cmd
                                           cmd)
                                      [ns effs] (bip041/transition-dns-shell state ev)]
                                  {:state ns :effects (into effects effs)}))
                              {:state (bip041/initial-dns-shell-state) :effects []}
                              cmds)
                      start-cnt (count (filter #(= :start (:type %)) cmds))]
                  (and (= start-cnt (:generation state))
                       (every? #(or (= :fx/diagnose (:fx/type %)) (contains? #{:close-node :emit} (:effect %))) effects)))))

;; =============================================================================
;; 8 & 9. Pre-Cutover Parity Diff, Revert-Pointer Renewal, & Ops Script (Rule 6)
;; =============================================================================

(defspec ^{:doc "Verifies BIP-041 pre-cutover DNS parity diff and seq+1 revert-pointer freshness gate."}
  prop-bip041-parity-diff-and-revert-renewal 30
  (prop/for-all [cur-seq (gen/choose 1 20)
                 now-ms (gen/choose 10000 50000)]
                (let [same-cfg {"faucet.ingress" {:records ["ns1.faucet.ingress.bitecho.org"]
                                                  :glue {"ns1.faucet.ingress.bitecho.org" "35.208.1.23"}}}
                      mismatch-ptr {"faucet.ingress" {:records ["ns1.faucet.ingress.bitecho.org"]
                                                      :glue {"ns1.faucet.ingress.bitecho.org" "192.0.2.1"}}}
                      ok-diff (bip041/diff-dns-delegation-parity same-cfg same-cfg)
                      bad-diff (bip041/diff-dns-delegation-parity same-cfg mismatch-ptr)
                      cur-ptr {:pointer/path "dns/NS/devnet" :pointer/seq cur-seq}
                      fresh-rev {:pointer/path "dns/NS/devnet" :pointer/seq (inc cur-seq) :pointer/expires-ms (+ now-ms 60000)}
                      stale-rev {:pointer/path "dns/NS/devnet" :pointer/seq cur-seq :pointer/expires-ms (+ now-ms 60000)}
                      expired-rev {:pointer/path "dns/NS/devnet" :pointer/seq (inc cur-seq) :pointer/expires-ms (- now-ms 1)}
                      r-ok (bip041/validate-revert-pointer-freshness cur-ptr fresh-rev now-ms)
                      r-missing (bip041/validate-revert-pointer-freshness cur-ptr nil now-ms)
                      r-stale (bip041/validate-revert-pointer-freshness cur-ptr stale-rev now-ms)
                      r-expired (bip041/validate-revert-pointer-freshness cur-ptr expired-rev now-ms)]
                  (and (true? (:ok? ok-diff))
                       (false? (:ok? bad-diff))
                       (seq (:mismatches bad-diff))
                       (true? (:ok? r-ok))
                       (false? (:ok? r-missing))
                       (= :missing-or-stale-revert-pointer (:error r-missing))
                       (false? (:ok? r-stale))
                       (= :missing-or-stale-revert-pointer (:error r-stale))
                       (false? (:ok? r-expired))
                       (= :missing-or-stale-revert-pointer (:error r-expired))))))

(deftest test-bip041-default-acl-no-dns-wildcard-and-ops-script
  (let [pol (core-infra/default-infra-policy {:trust-anchors #{"302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b"}})
        acls (:subnet/path-acl pol)
        pats (mapv :pattern acls)
        ops-file (io/file "scripts/ops/verify-bip041-cutover.sh")
        fn-src (slurp "src/bitecho/full_node_main.cljs")
        shell-infra-src (slurp "src/bitecho/shell/infra.clj")]
    (is (not (some #{"dns/*"} pats))
        "BIP-041 §2.1.1: default-infra-policy must NOT contain wildcard dns/* over dns/NS/*")
    (is (some #{"dns/NS/devnet"} pats)
        "BIP-041 §2.1.1: exact-pattern dns/NS/devnet rule required")
    (is (some #{"dns/NS/inc.ingress"} pats)
        "BIP-041 §2.1.1: exact-pattern dns/NS/inc.ingress rule required")
    (is (not (str/includes? shell-infra-src "(defn merge-upgraded-policy"))
        "BIP-041 §2.1.4: duplicate merge-upgraded-policy in shell/infra.clj must be removed")
    (is (str/includes? fn-src "dispatch-sni-route")
        "BIP-041 §2.3: full_node_main.cljs must wire shared bip041/dispatch-sni-route for JVM/CLJS :sni-routes parity")
    (is (.exists ops-file)
        "BIP-041 §4.1: co-committed loud pre-cutover script scripts/ops/verify-bip041-cutover.sh must exist"))
  (testing "H1: End-to-end subnet/reduce-subnet publishes circles/inc/signers then dns/NS/inc.ingress with non-anchor inc keys"
    (let [gov1 (make-kp "e2e-gov1")
          gov2 (make-kp "e2e-gov2")
          inc1 (make-kp "e2e-inc1")
          inc2 (make-kp "e2e-inc2")
          rogue (make-kp "e2e-rogue")
          pol (core-infra/default-infra-policy
               {:trust-anchors #{(:pubkey-spki gov1) (:pubkey-spki gov2)}
                :cold-pubkey (:pubkey-spki gov1)
                :threshold 2})
          inst0 (:instance (subnet/init-subnet-instance pol {:node-id (:pubkey-spki gov1)}))
          ;; Step 1: Governance publishes circles/inc/signers blob + pointer containing NON-ANCHOR inc1, inc2
          circle-blob (data/make-blob (fressian/encode-canonical {:signers #{(:pubkey-spki inc1) (:pubkey-spki inc2)}
                                                                  :threshold 2})
                                      "application/fressian")
          r-cblob (subnet/reduce-subnet inst0 {:type :put-blob :blob circle-blob :sender (:pubkey-spki gov1) :now-ms 1000})
          inst1 (:state r-cblob)
          circle-ptr (data/sign-pointer
                      (:privkey gov1)
                      {:pointer/subnet "bitecho.org/infra"
                       :pointer/path "circles/inc/signers"
                       :pointer/authority (:pubkey-spki gov1)
                       :pointer/seq 1
                       :pointer/target (:blob/cid circle-blob)
                       :pointer/proof {:proof/type :self}})
          r-cptr (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer circle-ptr :sender (:pubkey-spki gov1) :now-ms 1000})
          inst2 (:state r-cptr)
          ;; Step 2: Non-anchor inc1 + inc2 publish dns/NS/inc.ingress via real subnet/reduce-subnet
          ns-blob (data/make-blob (fressian/encode-canonical {:records ["ns1.inc.ingress.bitecho.org"]
                                                              :glue {"ns1.inc.ingress.bitecho.org" "198.51.100.42"}
                                                              :ttl 60})
                                  "application/fressian")
          r-nblob (subnet/reduce-subnet inst2 {:type :put-blob :blob ns-blob :sender (:pubkey-spki inc1) :now-ms 1001})
          inst3 (:state r-nblob)
          ns-proof (data/create-quorum-proof
                    [{:pubkey (:pubkey-spki inc1) :privkey (:privkey inc1)}
                     {:pubkey (:pubkey-spki inc2) :privkey (:privkey inc2)}]
                    "bitecho.org/infra" "dns/NS/inc.ingress" 1 (:blob/cid ns-blob))
          ns-ptr (data/sign-pointer
                  (:privkey inc1)
                  {:pointer/subnet "bitecho.org/infra"
                   :pointer/path "dns/NS/inc.ingress"
                   :pointer/authority (:pubkey-spki inc1)
                   :pointer/seq 1
                   :pointer/target (:blob/cid ns-blob)
                   :pointer/proof ns-proof})
          r-nptr (subnet/reduce-subnet inst3 {:type :publish-pointer :pointer ns-ptr :sender (:pubkey-spki inc1) :now-ms 1001})
          ;; Step 3: Rogue key attempting dns/NS/inc.ingress MUST fail closed
          rogue-ptr (data/sign-pointer
                     (:privkey rogue)
                     {:pointer/subnet "bitecho.org/infra"
                      :pointer/path "dns/NS/inc.ingress"
                      :pointer/authority (:pubkey-spki rogue)
                      :pointer/seq 2
                      :pointer/target (:blob/cid ns-blob)
                      :pointer/proof {:proof/type :self}})
          r-rogue (subnet/reduce-subnet (:state r-nptr) {:type :publish-pointer :pointer rogue-ptr :sender (:pubkey-spki rogue) :now-ms 1002})]
      (is (true? (:applied? r-cblob)))
      (is (true? (:applied? r-cptr)) (str "circles/inc/signers publish failed: " (:error r-cptr)))
      (is (true? (:applied? r-nblob)) (str "inc non-anchor put-blob failed: " (:error r-nblob)))
      (is (true? (:applied? r-nptr)) (str "dns/NS/inc.ingress non-anchor quorum publish failed: " (:error r-nptr)))
      (is (false? (:applied? r-rogue))))))
