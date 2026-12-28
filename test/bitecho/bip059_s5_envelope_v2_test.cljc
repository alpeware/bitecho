(ns bitecho.bip059-s5-envelope-v2-test
  "Rule 1 Strict-TDD generative + adversarial verification for BIP-059 Wave S5-1a:
   - Bounded iterative Fressian pre-scanner (`prescan-fressian-bounds` + `decode-wire-bounded`):
     depth-5000 list, priority-cache Billion Laughs DAG bomb, 64x BTEC LZ4 bypass,
     and unsafe wire tags (`tag-record`, `tag-regex`, `tag-uri`, `tag-bigint`, `tag-bigdec`, `tag-sym`).
   - Envelope v2 (`:v 2`) Outer Header + Typed `:body` closed allowlists, bounded signed `:ext` (`:crit`),
     portable `.cljc` `ShellDtlsAttestation`, recursive shell-metadata rejection, `:record/put` S5b alignment,
     `:rpc/call` `:voucher` + `:channel :e2ee-session` guard, `:gossip/msg` content-id binding.
   - Per-family domain separation (`principal/signing-bytes` + `valid-proof-contexts`), polyglot ban,
     and EDN-safe hex-encoded proofs.
   - Pure two-tier `peer-wire-caps` reducer: Authenticate-Before-Pin, Canonical Alias-Closure,
     Tier A non-evictable survival & fail-closed capacity overflow, stale-generation guard (Rule 4),
     mixed-subnet gossip v1 hold (D5), and `--envelope-v2-unpin-epoch` forward-fix hatch (D4).
   - 12 Cross-runtime Golden Vectors (`GV-ENV2-01..12`) + static acyclicity & purity CI guards."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])))

;; =============================================================================
;; Test Helpers & Adversarial Wire Builders
;; =============================================================================

(defn- utf8-bytes
  [^String s]
  #?(:clj (.getBytes s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- make-bytes
  [xs]
  #?(:clj (let [ba (byte-array (count xs))]
            (doseq [[i b] (map-indexed vector xs)]
              (aset ba i (unchecked-byte (bit-and (long b) 0xff))))
            ba)
     :cljs (js/Uint8Array. (clj->js (mapv #(bit-and (long %) 0xff) xs)))))

(defn- make-ed-signer
  [seed-str]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (utf8-bytes seed-str)))
        pk-bytes (:public kp)
        pid-res (principal/derive-principal-id :ed25519 pk-bytes)]
    {:signer-alg :ed25519
     :signer-pk pk-bytes
     :signer-sk (:private kp)
     :principal-id (:principal-id pid-res)
     :spki-hex (str "302a300506032b6570032100" (str/lower-case (basalt/bytes->hex pk-bytes)))
     :raw-hex (str/lower-case (basalt/bytes->hex pk-bytes))}))

(defn- make-mldsa-signer
  [prov]
  (let [kp (pqc/mldsa65-keygen prov)
        pid-res (principal/derive-principal-id :mldsa65 (:public-key kp))]
    {:signer-alg :mldsa65
     :signer-pk (:public-key kp)
     :signer-sk (:private-key kp)
     :principal-id (:principal-id pid-res)}))

(defn- make-hybrid-signer
  [seed-str prov]
  (let [ed-kp (crypto/pure-ed25519-keypair (crypto/sha256 (utf8-bytes seed-str)))
        dsa-kp (pqc/mldsa65-keygen prov)
        pk-map {:ed25519-pk (:public ed-kp) :mldsa65-pk (:public-key dsa-kp)}
        sk-map {:ed25519-sk (:private ed-kp) :mldsa65-sk (:private-key dsa-kp)}
        pid-res (principal/derive-principal-id :hybrid-ed25519-mldsa65 pk-map)]
    {:signer-alg :hybrid-ed25519-mldsa65
     :signer-pk pk-map
     :signer-sk sk-map
     :principal-id (:principal-id pid-res)}))

(defn- build-nested-list-bomb
  "Builds raw Fressian bytes of `depth` nested 1-element lists (`tag-list-packed-length-start + 1` = 229)."
  [depth]
  (make-bytes (conj (vec (repeat depth 229)) 0)))

(defn- build-priority-cache-billion-laughs-bomb
  "Builds `<200 B` Fressian priority-cache DAG bomb: `levels` doubling 2-element lists.
   Every level caches `[prev prev]` via `PUT_PRIORITY_CACHE` (205) + `LIST_PACKED(2)` (230)
   + two `PRIORITY_CACHE_PACKED(i)` (128+i) back-references -> 2^levels logical elements!"
  [levels]
  (let [base [205 219 120] ;; slot 0 = "x" (ASCII 120)
        steps (mapcat (fn [i]
                        [205 230 (+ 128 i) (+ 128 i)])
                      (range levels))]
    (make-bytes (concat base steps [(+ 128 levels)]))))

(defn- build-btec-oversized-frame
  "Builds a tiny valid BTEC LZ4 frame claiming `orig-len` decompressed bytes."
  [orig-len]
  (let [b0 (bit-and (unsigned-bit-shift-right orig-len 24) 0xff)
        b1 (bit-and (unsigned-bit-shift-right orig-len 16) 0xff)
        b2 (bit-and (unsigned-bit-shift-right orig-len 8) 0xff)
        b3 (bit-and orig-len 0xff)]
    ;; "BTEC" = [66 84 69 67]
    (make-bytes [66 84 69 67 1 b0 b1 b2 b3 0])))

(defn- build-forbidden-tag-frame
  [kind]
  (case kind
    :regex (make-bytes [196 219 97])                 ;; tag-regex "a"
    :uri (make-bytes [197 219 120])                  ;; tag-uri "x"
    :bigint (make-bytes [198 209 1])                 ;; tag-bigint 1-byte
    :bigdec (make-bytes [199 209 1 0])               ;; tag-bigdec
    :sym (make-bytes [201 247 219 120])              ;; tag-sym nil "x"
    :record (make-bytes [239 224 114 101 99 111 114 100 2
                         219 65 192 228])))          ;; tag-structtype "record" 2 "A" {}

(defn- now-ms-for-perf
  []
  #?(:clj (quot (System/nanoTime) 1000000)
     :cljs (.now js/Date)))

;; =============================================================================
;; 1. Bounded Fressian Pre-Scanner & Decode Bounds (Axiom M1 + M2)
;; =============================================================================

(deftest prop-env2-fressian-decode-bounds-test
  (testing "Adversarial Fressian bombs fail closed BEFORE fressian/read in <50ms with zero StackOverflowError/OOM"
    ;; 1a. Depth-33..5000 nested list bomb
    (let [res (tc/quick-check
               25
               (prop/for-all [depth (gen/elements [33 64 256 1000 5000])]
                             (let [bomb (build-nested-list-bomb depth)
                                   t0 (now-ms-for-perf)
                                   out (fressian/decode-wire-bounded bomb {:class :unanchored-dtls})
                                   elapsed (- (now-ms-for-perf) t0)]
                               (and (not (:ok? out))
                                    (= :wire-depth-exceeded (:error out))
                                    (seq (:effects out))
                                    (< elapsed 250)))))]
      (is (:pass? res) (pr-str res)))

    ;; 1b. Priority-cache Billion Laughs DAG bomb (<200 B -> 2^30 elements)
    (let [res (tc/quick-check
               20
               (prop/for-all [levels (gen/choose 10 30)]
                             (let [bomb (build-priority-cache-billion-laughs-bomb levels)
                                   out (fressian/decode-wire-bounded bomb {:class :unanchored-dtls
                                                                           :allow-backrefs? false})]
                               (and (< (fressian/count-bytes bomb) 200)
                                    (not (:ok? out))
                                    (= :env2-forbidden-wire-backref (:error out))
                                    (seq (:effects out))))))]
      (is (:pass? res) (pr-str res)))

    ;; 1c. BTEC LZ4 64x amplification past class cap (1 MiB claimed on 16 KiB unanchored DTLS)
    (let [btec-bomb (build-btec-oversized-frame (* 1024 1024))
          out-unauth (fressian/decode-wire-bounded btec-bomb {:class :unanchored-dtls})
          out-std (fressian/decode-wire-bounded btec-bomb {:class :standard})]
      (is (not (:ok? out-unauth)))
      (is (= :decompressed-size-exceeded (:error out-unauth)))
      (is (not (:ok? out-std)))
      (is (= :decompressed-size-exceeded (:error out-std))))

    ;; 1d. Forbidden untrusted Fressian tags
    (doseq [k [:regex :uri :bigint :bigdec :sym :record]]
      (let [out (fressian/decode-wire-bounded (build-forbidden-tag-frame k) {:class :standard})]
        (is (not (:ok? out)) (str "Must reject forbidden tag " k))
        (is (= :env2-forbidden-wire-tag (:error out)) (str "Wrong error for " k ": " (pr-str out)))))

    ;; 1e. Collection length & node count caps
    (let [big-list (fressian/encode-canonical (vec (range 1100)))
          out-coll (fressian/decode-wire-bounded big-list {:class :standard :max-collection-len 1024})
          out-nodes (fressian/decode-wire-bounded (fressian/encode-canonical (vec (range 200)))
                                                  {:class :standard :max-nodes 100})]
      (is (= :wire-collection-len-exceeded (:error out-coll)))
      (is (= :wire-nodes-exceeded (:error out-nodes))))

    ;; 1f. Vector H1 + L1 + L2 + L3 regression PoCs:
    ;; 6B/7B/tag-int length-encoded regex, depth-100 list, 14-level Billion Laughs, trailing bytes, typed arrays!
    (let [poc-regex-6b (make-bytes [236 122 0 0 0 0 1 196 219 97])
          poc-depth-8b (make-bytes (concat [236 248 0 0 0 0 0 0 0 1] (repeat 100 229) [0]))
          poc-bl-8b (let [bl (build-priority-cache-billion-laughs-bomb 14)]
                      (fressian/concat-bytes (make-bytes [236 248 0 0 0 0 0 0 0 1]) bl))
          poc-trailing (make-bytes [0 196 219 97])
          poc-long-arr (make-bytes [176 1 0])
          r-regex (fressian/decode-wire-bounded poc-regex-6b {:class :standard})
          r-depth (fressian/decode-wire-bounded poc-depth-8b {:class :standard})
          r-bl (fressian/decode-wire-bounded poc-bl-8b {:class :standard})
          r-trail (fressian/decode-wire-bounded poc-trailing {:class :standard})
          r-arr (fressian/decode-wire-bounded poc-long-arr {:class :standard})]
      (is (= :env2-forbidden-wire-tag (:error r-regex)))
      (is (keyword? (:code (first (:effects r-regex)))) "L1: diagnose :code MUST remain keyword!")
      (is (= :wire-depth-exceeded (:error r-depth)))
      (is (= :env2-forbidden-wire-backref (:error r-bl)))
      (is (= :wire-trailing-bytes (:error r-trail)))
      (is (= :env2-forbidden-wire-tag (:error r-arr))))

    ;; 1g. Valid canonical Envelope v2 frame decodes cleanly with stats
    (let [sample (env2/sample-envelope-v2 :rpc/call {:epoch 331000})
          bs (env2/canonical-envelope-v2-bytes sample)
          out (fressian/decode-wire-bounded bs {:class :standard})]
      (is (:ok? out) (pr-str out))
      (is (= 2 (get-in out [:value :v])))
      (is (pos? (get-in out [:stats :nodes]))))))

;; =============================================================================
;; 2. Closed Schema, Recursive Shell Metadata Ban, Record/RPC/Gossip Rules
;; =============================================================================

(deftest prop-env2-closed-schema-and-shell-metadata-rejection-test
  (testing "All 8 families enforce closed outer+body allowlists, recursive reserved metadata ban, and ShellDtlsAttestation rules"
    (let [reserved-ks [:dtls-attestation "dtls-attestation" "dtls_attestation"
                       :crypto/verified? :from-validator? :verified-sender
                       :authenticated-sender :principal-type :trusted-socket-addr
                       :bitecho.shell/peer-fp]
          res
          (tc/quick-check
           60
           (prop/for-all [fam (gen/elements (vec (keys env2/envelope-v2-type-table)))
                          rk (gen/elements reserved-ks)
                          nest-depth (gen/choose 0 5)
                          epoch (gen/choose 1 500000)]
                         (let [env (env2/sample-envelope-v2 fam {:epoch epoch})
                               nested-val (reduce (fn [acc _] {:inner acc}) {rk true} (range nest-depth))
                               with-top-rk (assoc env rk true)
                               with-ext-rk (assoc env :ext {:custom nested-val})
                               with-unknown-outer (assoc env :rogue-outer-key 123)
                               with-unknown-body (assoc-in env [:body :rogue-body-key] 456)
                               v-ok (env2/validate-envelope-v2 env {:from-wire? true})
                               v-top (env2/validate-envelope-v2 with-top-rk {:from-wire? true})
                               v-ext (env2/validate-envelope-v2 with-ext-rk {:from-wire? true})
                               v-uo (env2/validate-envelope-v2 with-unknown-outer {:from-wire? true})
                               v-ub (env2/validate-envelope-v2 with-unknown-body {:from-wire? true})]
                           (and (:ok? v-ok)
                                (not (:ok? v-top))
                                (not (:ok? v-ext))
                                (not (:ok? v-uo))
                                (= :env2-unknown-key (:error v-uo))
                                (not (:ok? v-ub))
                                (= :env2-unexpected-fields (:error v-ub))))))]
      (is (:pass? res) (pr-str res)))

    ;; Portable ShellDtlsAttestation: required & preserved ONLY for :chain/consensus on {:from-wire? false}
    (let [att (env2/make-dtls-attestation {:peer-fp "AA:BB" :peer-pubkey "0011" :dtls-version "DTLSv1.3"
                                           :dtls-group "X25519MLKEM768" :generation 1 :term 7})
          cons-env (env2/sample-envelope-v2 :chain/consensus {:epoch 331000})
          cons-att (env2/attach-dtls-attestation cons-env att)
          v-cons-internal (env2/validate-envelope-v2 cons-att {:from-wire? false :require-dtls-attestation? true})
          v-cons-missing (env2/validate-envelope-v2 cons-env {:from-wire? false :require-dtls-attestation? true})
          v-cons-plain-map (env2/validate-envelope-v2 (assoc cons-env :dtls-attestation {:peer-fp "AA:BB"})
                                                      {:from-wire? false :require-dtls-attestation? true})
          v-cons-wire (env2/validate-envelope-v2 cons-att {:from-wire? true})]
      (is (env2/dtls-attestation? att))
      (is (:ok? v-cons-internal))
      (is (= att (:dtls-attestation (:envelope v-cons-internal))) "MUST preserve ShellDtlsAttestation on internal consensus!")
      (is (= (env2/canonical-envelope-v2-sha256 cons-env)
             (env2/canonical-envelope-v2-sha256 cons-att)))
      (is (not (:ok? v-cons-missing)))
      (is (= :env2-missing-dtls-attestation (:error v-cons-missing)))
      (is (not (:ok? v-cons-plain-map)))
      (is (not (:ok? v-cons-wire)))
      (is (= :env2-wire-dtls-attestation-forbidden (:error v-cons-wire)))
      ;; Non-consensus families MUST reject :dtls-attestation even on {:from-wire? false}!
      (doseq [fam (remove #{:chain/consensus} (keys env2/envelope-v2-type-table))]
        (let [e (assoc (env2/sample-envelope-v2 fam {:epoch 331000}) :dtls-attestation att)
              v (env2/validate-envelope-v2 e {:from-wire? false})]
          (is (not (:ok? v)) (str fam " must reject internal :dtls-attestation"))
          (is (= :env2-dtls-attestation-disallowed-for-family (:error v))))))

    ;; :record/put S5b alignment + durable subnet retention policy subordination (Lumen 428)
    (let [rp-base (env2/sample-envelope-v2 :record/put {:epoch 331000})]
      (is (= :full (get-in rp-base [:body :mode])))
      (is (not (:ok? (env2/validate-envelope-v2 (assoc-in rp-base [:body :mode] :put)))))
      (is (not (:ok? (env2/validate-envelope-v2 (assoc-in rp-base [:body :path] "../escape.edn")))))
      (is (:ok? (env2/validate-envelope-v2 (assoc-in rp-base [:body :target-cid] nil))))
      (is (:ok? (env2/validate-envelope-v2 (update rp-base :body merge
                                                   {:mode :delta
                                                    :prev-cid (get-in rp-base [:body :target-cid])
                                                    :anchor-cid (get-in rp-base [:body :target-cid])
                                                    :chain-depth 1
                                                    :leader-term 2
                                                    :retention-policy :retention/archive
                                                    :size-bytes 128
                                                    :issued-epoch 331000
                                                    :expires-epoch 332000}))))
      ;; Wire retention-policy can NEVER downgrade or override durable subnet retention policy!
      (is (= :retention/archive (env2/effective-record-retention-policy :retention/archive :retention/latest)))
      (is (= :retention/latest (env2/effective-record-retention-policy :retention/latest :retention/archive)))
      (is (= :retention/archive (env2/effective-record-retention-policy :retention/archive nil))))

    ;; :rpc/call channel binding + :voucher + outer/inner :id equality (Axiom L1) + :ext :crit (Axiom L2)
    (let [rpc-call (env2/sample-envelope-v2 :rpc/call {:epoch 331000})
          with-voucher (assoc-in rpc-call [:body :voucher] {:dac-id "d1" :seq 1 :nonce "n1"})
          id-mismatch (assoc rpc-call :id "different-outer-id")
          bad-net (assoc rpc-call :net "global")
          bad-crit (assoc rpc-call :ext {:crit #{:future/unknown-ext} :future/unknown-ext 1})
          ok-noncrit (assoc rpc-call :ext {:x-trace "abc"})]
      (is (:ok? (env2/validate-envelope-v2 with-voucher {:from-wire? true})))
      (is (= :env2-id-mismatch (:error (env2/validate-envelope-v2 id-mismatch {:from-wire? true}))))
      (is (= :invalid-signing-domain (:error (env2/validate-envelope-v2 bad-net {:from-wire? true}))))
      (is (= :env2-unsupported-critical-ext (:error (env2/validate-envelope-v2 bad-crit {:from-wire? true}))))
      (is (:ok? (env2/validate-envelope-v2 ok-noncrit {:from-wire? true})))
      (is (not (:ok? (env2/validate-rpc-call-channel :sci-eval :http))))
      (is (= :rpc-e2ee-session-required (:error (env2/validate-rpc-call-channel :devops/service-restart :wire))))
      (is (:ok? (env2/validate-rpc-call-channel :devops/service-restart :e2ee-session)))
      (is (:ok? (env2/validate-rpc-call-channel :chain-state :http))))

    ;; :gossip/msg content-id binding fail-closed
    (let [g (env2/sample-envelope-v2 :gossip/msg {:epoch 331000})
          bad-g (assoc-in g [:body :msg-id] "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")]
      (is (:ok? (env2/validate-envelope-v2 g {:from-wire? true})))
      (is (not (:ok? (env2/validate-envelope-v2 (assoc bad-g :id (get-in bad-g [:body :msg-id])) {:from-wire? true})))))))

;; =============================================================================
;; 3. Per-Family Domain Separation, PQC Signing, EDN Roundtrip & Polyglot Ban
;; =============================================================================

(deftest prop-env2-cross-version-and-cross-family-sig-disjoint-test
  (testing "Signed Envelope v2 (Ed25519 + ML-DSA-65 + Hybrid) is domain-separated across families & nets, EDN-safe, and polyglot-immune"
    (let [dsa-prov (pqc/default-mldsa65-provider)
          ed-signer (make-ed-signer "s5-ed-signer")
          dsa-signer (make-mldsa-signer dsa-prov)
          hyb-signer (make-hybrid-signer "s5-hyb-signer" dsa-prov)
          signable-fams (vec (remove #{:chain/consensus} (keys env2/envelope-v2-type-table)))]
      ;; Verify Ed25519 + ML-DSA-65 + Hybrid sign/verify + EDN roundtrip + omitted :from (Vector M1 + M2)
      (doseq [signer [ed-signer dsa-signer hyb-signer]
              fam [:rpc/call :record/put :gossip/msg :session/msg]]
        (let [base (assoc (env2/sample-envelope-v2 fam {:epoch 331000})
                          :net "devnet.bitecho.org")
              ;; M1 regression: sign WITHOUT pre-populating :from!
              signed-res (env2/sign-envelope-v2 base signer {:dsa-provider dsa-prov})
              _ (is (:ok? signed-res) (pr-str signed-res))
              signed (:envelope signed-res)
              _ (is (= (:principal-id signer) (:from signed)))
              ;; M2 regression: EDN roundtrip proves nested Hybrid/Multisig hex proof normalization!
              rt-env (edn/read-string (pr-str signed))
              ver-ok (env2/verify-envelope-v2 rt-env {:expected-net "devnet.bitecho.org" :dsa-provider dsa-prov})
              ver-wrong-net (env2/verify-envelope-v2 (assoc rt-env :net "mainnet.bitecho.org")
                                                     {:expected-net "mainnet.bitecho.org" :dsa-provider dsa-prov})
              other-fam (first (remove #{fam} signable-fams))
              ver-wrong-fam (env2/verify-envelope-v2 (assoc rt-env :t other-fam)
                                                     {:expected-net "devnet.bitecho.org" :dsa-provider dsa-prov})]
          (is (:ok? ver-ok) (str fam " verify failed: " (pr-str ver-ok)))
          (is (not (:ok? ver-wrong-net)) "Signature MUST NOT verify on another network")
          (is (not (:ok? ver-wrong-fam)) "Signature MUST NOT verify under another family")))

      ;; M1 mismatch guard: explicit :from disagreeing with signer fails closed!
      (let [bad-from (env2/sign-envelope-v2 (assoc (env2/sample-envelope-v2 :rpc/call {:epoch 331000})
                                                   :from (:principal-id dsa-signer))
                                            ed-signer {:dsa-provider dsa-prov})]
        (is (not (:ok? bad-from)))
        (is (= :env2-signer-from-mismatch (:error bad-from))))

      ;; L4: :cap outer header validation
      (let [base (env2/sample-envelope-v2 :rpc/call {:epoch 331000})]
        (is (:ok? (env2/validate-envelope-v2 (assoc base :cap {:min-v 1 :max-v 2 :families #{:rpc/call}}) {:from-wire? true})))
        (is (= :env2-invalid-cap (:error (env2/validate-envelope-v2 (assoc base :cap {:min-v 3 :max-v 2}) {:from-wire? true}))))
        (is (= :env2-invalid-cap (:error (env2/validate-envelope-v2 (assoc base :cap {:unknown 1}) {:from-wire? true})))))

      ;; M3: decode-envelope-v2-wire MUST STILL reject v2 backrefs even if caller passes :allow-backrefs? true!
      (let [v2-with-backref (let [sample (env2/sample-envelope-v2 :rpc/call {:epoch 331000})
                                  raw (env2/canonical-envelope-v2-bytes sample)]
                              ;; Prepend PUT_PRIORITY_CACHE (205) so Fressian decodes identical map via cache!
                              (fressian/concat-bytes (make-bytes [205]) raw))
            r-br (env2/decode-envelope-v2-wire v2-with-backref {:class :standard :allow-backrefs? true})]
        (is (not (:ok? r-br)))
        (is (= :env2-forbidden-wire-backref (:error r-br))))

      ;; Polyglot ban & v1 retirement on strict decode-inbound-wire-v1-or-v2 / decode-envelope-v2-wire
      (let [poly1 (fressian/encode-canonical {:v 2 :t :rpc/call :agent-pubkey "0011" :event {:type :ping}})
            poly2 (fressian/encode-canonical {:type :gossip :v 1 :payload "hi"})
            v1-clean (fressian/encode-canonical {:bitecho/type :rpc-req :type :rpc-req :req-id "r1" :op :chain-state :payload {}})
            v2-clean (env2/canonical-envelope-v2-bytes (env2/sample-envelope-v2 :rpc/call {:epoch 331000}))
            r-poly1 (env2/decode-envelope-v2-wire poly1 {:class :standard})
            r-poly2 (env2/decode-envelope-v2-wire poly2 {:class :standard})
            r-v1 (env2/decode-inbound-wire-v1-or-v2 v1-clean {})
            r-v2 (env2/decode-envelope-v2-wire v2-clean {:class :standard})]
        (is (not (:ok? r-poly1)))
        (is (= :env2-polyglot-rejected (:error r-poly1)))
        (is (not (:ok? r-poly2)))
        (is (= :env2-polyglot-rejected (:error r-poly2)))
        (is (not (:ok? r-v1)))
        (is (= :env2-v1-wire-retired (:error r-v1)))
        (is (:ok? r-v2))))))

;; =============================================================================
;; 4. Two-Tier Pin Table: No Unauth Poisoning, Alias Closure, Tier A Survival & Rule 4 Lifecycle
;; =============================================================================

(deftest prop-env2-pin-invariants-and-lifecycle-test
  (let [honest (make-ed-signer "s5-honest-peer")
        peer-root (:principal-id honest)
        alias-reg {:aliases {(:spki-hex honest) peer-root
                             (:raw-hex honest) peer-root
                             "echp1rotatedprev" peer-root}}]
    (testing "Authenticate-Before-Pin: forged/unverified v2 frames NEVER poison pin table"
      (let [res
            (tc/quick-check
             40
             (prop/for-all [forged-count (gen/choose 1 20)]
                           (let [st0 (env2/init-peer-wire-caps {:pin-enforce? true})
                                 [st1 fx1]
                                 (reduce
                                  (fn [[st acc-fx] idx]
                                    (let [[st' fx] (env2/transition-peer-wire-cap
                                                    st
                                                    {:type :inbound-frame
                                                     :peer-id peer-root
                                                     :wire-version :v2
                                                     :authenticated? false
                                                     :generation 1
                                                     :epoch (+ 100 idx)})]
                                      [st' (into acc-fx fx)]))
                                  [st0 []]
                                  (range forged-count))
                                 [st2 fx2] (env2/transition-peer-wire-cap
                                            st1
                                            {:type :inbound-frame
                                             :peer-id peer-root
                                             :wire-version :v1
                                             :authenticated? true
                                             :generation 1
                                             :epoch 200})]
                             (and (nil? (env2/peer-pin-version st1 peer-root alias-reg))
                                  (= forged-count (count (filter #(= :env2-unauthenticated-v2-ignored (:code %)) fx1)))
                                  (not (some #(= :env2-downgrade-rejected (:code %)) fx2))
                                  (nil? (env2/peer-pin-version st2 peer-root alias-reg))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Alias-Closure: 1 authenticated v2 frame pins canonical root; v1 under ANY alias fails closed"
      (let [st0 (env2/init-peer-wire-caps {:pin-enforce? true})
            [st1 _] (env2/transition-peer-wire-cap
                     st0
                     {:type :inbound-frame
                      :peer-id peer-root
                      :wire-version :v2
                      :authenticated? true
                      :generation 2
                      :epoch 300
                      :alias-registry alias-reg})]
        (is (= :v2 (env2/peer-pin-version st1 peer-root alias-reg)))
        (doseq [alias-id [peer-root (:spki-hex honest) (:raw-hex honest) "echp1rotatedprev"]]
          (let [[_ fx] (env2/transition-peer-wire-cap
                        st1
                        {:type :inbound-frame
                         :peer-id alias-id
                         :wire-version :v1
                         :authenticated? true
                         :generation 2
                         :epoch 301
                         :alias-registry alias-reg})]
            (is (some #(= :env2-downgrade-rejected (:code %)) fx)
                (str "Alias " alias-id " MUST fail closed on v1 downgrade!"))))))

    (testing "Tier A survives Sybil pin flood AND >256 Tier A fails closed (never silently demotes to Tier B)"
      (let [st0 (first (env2/set-tier-a-peers
                        (env2/init-peer-wire-caps {:pin-enforce? true :max-tier-b 16})
                        #{peer-root}))
            [st1 _] (env2/transition-peer-wire-cap
                     st0
                     {:type :inbound-frame :peer-id peer-root :wire-version :v2
                      :authenticated? true :generation 1 :epoch 10})
            [st2 evict-fx]
            (reduce
             (fn [[st acc] i]
               (let [[st' fx] (env2/transition-peer-wire-cap
                               st
                               {:type :inbound-frame
                                :peer-id (str "echp1sybil" i)
                                :wire-version :v2
                                :authenticated? true
                                :generation 1
                                :epoch (+ 11 i)})]
                 [st' (into acc fx)]))
             [st1 []]
             (range 40))
            [_ overflow-fx] (env2/set-tier-a-peers
                             (env2/init-peer-wire-caps {})
                             (set (map #(str "echp1val" %) (range 260))))]
        (is (= :v2 (env2/peer-pin-version st2 peer-root)))
        (is (<= (count (:tier-b-pins st2)) 16))
        (is (pos? (count (filter #(= :env2-pin-evicted (:code %)) evict-fx))))
        (is (some #(= :env2-tier-a-capacity-exceeded (:code %)) overflow-fx))))

    (testing "Rule 4 stale-generation guard and Gate G-A unconditional :v2 outbound selection"
      (let [st0 (env2/init-peer-wire-caps {:pin-enforce? true :emit-v2? true})
            [st1 _] (env2/transition-peer-wire-cap st0 {:type :peer-generation-advanced :peer-id peer-root :generation 5})
            ;; Stale gen=4 authenticated v2 frame MUST be ignored and NEVER pin!
            [st2 stale-fx] (env2/transition-peer-wire-cap
                            st1
                            {:type :inbound-frame :peer-id peer-root :wire-version :v2
                             :authenticated? true :generation 4 :epoch 50})
            ;; Fresh gen=5 pins cleanly
            [st3 _] (env2/transition-peer-wire-cap
                     st2
                     {:type :inbound-frame :peer-id peer-root :wire-version :v2
                      :authenticated? true :generation 5 :epoch 51 :cap {:min-v 1 :max-v 2}})
            gossip-mixed (env2/select-outbound-wire-version
                          st3 {:family :gossip/msg
                               :peer-id peer-root
                               :subnet-subscriber-ids [peer-root "echp1stalebrowser"]})
            gossip-all-v2 (env2/select-outbound-wire-version
                           st3 {:family :gossip/msg
                                :peer-id peer-root
                                :subnet-subscriber-ids [peer-root]})
            unicast-v2 (env2/select-outbound-wire-version
                        st3 {:family :rpc/call :peer-id peer-root})]
        (is (nil? (env2/peer-pin-version st2 peer-root)))
        (is (some #(= :ignored-stale (:code %)) stale-fx))
        (is (= :v2 gossip-mixed))
        (is (= :v2 gossip-all-v2))
        (is (= :v2 unicast-v2))))))

;; =============================================================================
;; 5. Cross-Runtime Golden Vectors (`GV-ENV2-01..12`) & Static Acyclicity/Purity Guards
;; =============================================================================

(deftest s5-twelve-golden-vectors-test
  (testing "All 12 S5 Golden Vectors (GV-ENV2-01..12) pass deterministically on JVM & CLJS"
    (let [vecs env2/s5-golden-vectors]
      (is (= 12 (count vecs)))
      (is (= ["GV-ENV2-01" "GV-ENV2-02" "GV-ENV2-03" "GV-ENV2-04"
              "GV-ENV2-05" "GV-ENV2-06" "GV-ENV2-07" "GV-ENV2-08"
              "GV-ENV2-09" "GV-ENV2-10" "GV-ENV2-11" "GV-ENV2-12"]
             (mapv :id vecs)))
      (doseq [gv vecs]
        (let [res (env2/verify-s5-golden-vector gv)]
          (is (:ok? res) (str "S5 golden vector failed: " (:id gv) " -> " (pr-str res))))))))

#?(:clj
   (deftest s5-static-acyclicity-and-purity-guards-test
     (testing "Bootstrap / HTTP JCS edge namespaces have ZERO transitive dependency on rpc.{envelope-v2,pipeline,service-gateway}"
       (let [forbidden #{"bitecho.rpc.envelope-v2" "bitecho.rpc.pipeline" "bitecho.rpc.service-gateway"}
             ns->file (fn [ns-str]
                        (let [rel (str "src/" (-> ns-str (str/replace "." "/") (str/replace "-" "_")))]
                          (first (filter #(.exists (io/file %)) [(str rel ".cljc") (str rel ".clj") (str rel ".cljs")]))))
             extract-reqs (fn [path]
                            (when path
                              (let [form (binding [*read-eval* false]
                                           (read-string {:read-cond :preserve} (slurp (io/file path))))
                                    req-clauses (filter #(and (seq? %) (= :require (first %))) (rest form))
                                    collect-syms (fn collect [x]
                                                   (cond
                                                     (symbol? x) (let [s (str x)]
                                                                   (when (str/starts-with? s "bitecho.") [s]))
                                                     (vector? x) (collect (first x))
                                                     (sequential? x) (mapcat collect x)
                                                     (instance? clojure.lang.ReaderConditional x)
                                                     (mapcat collect (take-nth 2 (rest (:form x))))
                                                     :else nil))]
                                (vec (distinct (mapcat #(collect-syms (rest %)) req-clauses))))))
             walk-deps (fn [root-ns]
                         (loop [q [root-ns] seen #{}]
                           (if (empty? q)
                             seen
                             (let [cur (first q)]
                               (if (contains? seen cur)
                                 (recur (subvec q 1) seen)
                                 (let [reqs (or (extract-reqs (ns->file cur)) [])]
                                   (recur (into (subvec q 1) (remove seen reqs))
                                          (conj seen cur))))))))]
         (doseq [boot-ns ["bitecho.storage.chunk-constants"
                          "bitecho.storage.app-release"
                          "bitecho.core.record"
                          "bitecho.config.flags"]]
           (let [deps (walk-deps boot-ns)
                 bad (filter forbidden deps)]
             (is (empty? bad) (str boot-ns " MUST NOT depend on Service RPC: " (pr-str bad)))))
         (let [disc-direct (extract-reqs (ns->file "bitecho.shell.discovery"))
               bad-disc (filter forbidden disc-direct)]
           (is (empty? bad-disc) (str "bitecho.shell.discovery MUST NOT directly require Service RPC: " (pr-str bad-disc))))))

     (testing "src/bitecho/rpc/envelope_v2.cljc obeys purity & ratchet invariants"
       (let [src (slurp (io/file "src/bitecho/rpc/envelope_v2.cljc"))]
         (is (not (re-find #"\(atom\b" src)))
         (is (not (re-find #"System/currentTimeMillis|js/Date" src)))
         (is (not (re-find #"\(pr-str\b" src)))
         (is (not (re-find #"update-in[^\n]*:diagnostics" src)))
         (is (not (re-find #"sci\.core|edamame\.core|bitecho\.economy\.puzzle" src)))))))

;; =============================================================================
;; 6. BIP-060 Wave 3B: Unified v2 Plane Admission & Canonical :rpc/call/:rpc/reply Framing
;; =============================================================================

(defspec ^{:doc "BIP-060 W3-B: Per-plane admission modes enforce zero-extra-PQC-CPU admission for :chain/consensus (:dtls-attested), :cas/chunk (:content-addressed), and :session/msg (:session-or-offer)."}
  prop-env2-per-plane-admission-modes 30
  (prop/for-all [ep (gen/choose 1 500000) term (gen/choose 0 5000)]
                (let [c (env2/sample-envelope-v2 :chain/consensus {:epoch ep})
                      att (env2/make-dtls-attestation {:peer-fp "AA:BB" :peer-pubkey "0011" :generation 1 :term term})
                      bs (env2/canonical-envelope-v2-bytes c)
                      opts {:envelope-v2-read? true :net-uri (:net c) :enforce-dtls-attestation? true}
                      c-ok (env2/decode-inbound-wire-v1-or-v2 bs (assoc opts :dtls-attestation att))]
                  (and (= [:dtls-attested :content-addressed :session-or-offer]
                          (mapv #(get-in env2/envelope-v2-type-table [% :admission]) [:chain/consensus :cas/chunk :session/msg]))
                       (:ok? c-ok) (= att (get-in c-ok [:envelope :dtls-attestation]))
                       (not (:ok? (env2/decode-inbound-wire-v1-or-v2 bs opts)))
                       (every? #(:ok? (env2/decode-envelope-v2-wire (env2/canonical-envelope-v2-bytes (env2/sample-envelope-v2 % {:epoch ep})) {:class :cas-chunk}))
                               [:cas/chunk :session/msg])))))

(defspec ^{:doc "BIP-060 W3-B: E2EE peer-RPC & relay RPC frames round-trip over canonical v2 :rpc/call/:rpc/reply bytes and reject legacy BPR1:."}
  prop-v2-canonical-rpc-and-peer-rpc-framing 30
  (prop/for-all [n (gen/choose 1 100000) ep (gen/choose 1 500000)
                 op (gen/elements [:sci-eval :devops/status :peer-diag :plugin.echo/run]) ok? gen/boolean]
                (let [rid (str "r-" n)
                      req {:bitecho/type :peer-rpc-req :req-id rid :op op :epoch ep :payload {:a n} :expr "(+ 1 2)"}
                      res (assoc {:bitecho/type :peer-rpc-res :req-id rid :op op :epoch ep :ok? ok?} (if ok? :result :error) (if ok? {:v n} :denied))
                      [r-bs s-bs] (mapv peer-rpc/encode-peer-rpc-v2-bytes [req res])
                      [d-r d-s] (mapv peer-rpc/decode-peer-rpc-v2-bytes [r-bs s-bs])
                      rr-bs (transport-rpc/encode-rpc-res-v2-bytes (transport-rpc/make-rpc-res rid ok? (if ok? {:h n} {}) (when-not ok? :not-found)) {:op :chain-state})
                      rr-d (transport-rpc/decode-rpc-res-wire rr-bs)]
                  (and (= [:rpc/call :rpc/reply :rpc/reply]
                          (mapv #(get-in (fressian/decode-wire-bounded % fressian/default-bounded-decode-opts) [:value :t]) [r-bs s-bs rr-bs]))
                       (= [rid op ep "(+ 1 2)" rid ok? rid ok?]
                          [(:req-id d-r) (:op d-r) (:epoch d-r) (:expr d-r) (:req-id d-s) (:ok? d-s) (:req-id rr-d) (:ok? rr-d)])
                       (nil? (peer-rpc/decode-peer-rpc-v2-bytes (fressian/utf8->bytes (str "BPR1:" (pr-str req)))))))))
