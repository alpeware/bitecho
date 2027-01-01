(ns bitecho.crypto.hybrid-pqc-test
  "Canonical PQC & hybrid crypto-agility test suite (graduated from BIP-047 Phases 1–3C):
   - Sealed & signature crypto-suite registries, FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65 KATs,
     cross-runtime provider roundtrips (JDK 25+, BouncyCastle, @noble/post-quantum).
   - Pure HKDF-SHA256 hybrid combiner, hybrid session keys, live light-node offer/accept/send
     round-trip, N+1 v1/v2 fallback, fail-closed tampering, and browser persistence hygiene.
   - Hybrid Ed25519 + ML-DSA-65 signatures, IHybridKeyProvider, BIP-043 repo manifests,
     core/data pointers, subnet pointer-verify-ctx, Streamlet BFT blocks/votes/checkpoint QCs,
     key-substitution & pinned anti-downgrade guards, and DTLS 1.3 + X25519MLKEM768 diagnostics."
  (:require    [bitecho.basalt.core :as basalt]
               [bitecho.core.bip043 :as bip043]
               [bitecho.core.data :as data]
               [bitecho.core.infra :as core-infra]
               [bitecho.core.mesh :as core-mesh]
               [bitecho.core.record :as record]
               [bitecho.core.subnet :as subnet]
               [bitecho.crypto :as crypto]
               [bitecho.crypto.key-provider :as kp]
               [bitecho.crypto.pqc :as pqc]
               [bitecho.crypto.sealed :as sealed]
               [bitecho.defense.core :as defense]
               [bitecho.fressian :as fressian]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch]
               [bitecho.hub.persistence :as hub-pers]
               [bitecho.hub.session :as hub-session]
               [bitecho.shell.browser :as browser]
               #?(:clj [bitecho.shell.light-node :as light-shell])
               #?(:clj [bitecho.shell.mesh :as shell-mesh])
               [bitecho.state-machine :as sm]
               [bitecho.streamlet.core :as streamlet]
               [clojure.test :refer [deftest is testing]]
               [clojure.test.check.clojure-test :refer [defspec]]
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop]
               [datachannel.buffer :as b]
               [datachannel.dtls :as dtls]
               [datachannel.dtls13 :as dtls13]))

;; =============================================================================
;; Shared PQC Helpers & Deterministic FIPS 203 / 204 KAT Vectors
;; =============================================================================

(defn- byte->hex2 [n]
  #?(:clj (format "%02x" (long n))
     :cljs (.padStart (.toString n 16) 2 "0")))

(defn- bytes->sha256-hex [bs]
  (basalt/bytes->hex (crypto/sha256 bs)))

(defn- bytes= [a b]
  (and (some? a) (some? b) (= (fressian/bytes->hex a) (fressian/bytes->hex b))))

(defn- flip-first-hex [hex]
  (str (if (= \0 (first hex)) "1" "0") (subs hex 1)))

(defn- flip-first-byte [bs]
  (basalt/hex->bytes (flip-first-hex (basalt/bytes->hex bs))))

(defn- gen-non-zero-32b []
  (gen/fmap (fn [bs]
              (let [arr #?(:clj (byte-array bs)
                           :cljs (js/Uint8Array. (clj->js bs)))]
                #?(:clj (when (every? zero? bs) (aset arr 0 (byte 1)))
                   :cljs (when (every? zero? bs) (aset arr 0 1)))
                arr))
            (gen/vector (gen/choose 0 255) 32)))

(defn- wire-offer [st msg priv]
  (let [[s fx] (hub-session/handle-wire-offer st msg priv)]
    {:state s :effects fx}))

(defn- wire-accept [st msg priv]
  (hub-dispatch/handle-wire-payload st msg priv))

(defn- make-test-node [opts]
  (let [kp-ed (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp-ed))
        priv (:private kp-ed)
        st (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                      (merge {:epoch 10
                                              :economy-enabled? false
                                              :autonomous? false
                                              :subnet-id "devnet.bitecho.org"}
                                             opts))]
    {:state st :pubkey pub-hex :priv priv}))

(defn- extract-gossip-payload [envelopes]
  (some (fn [env]
          (when-let [raw (or (get-in env [:event :message :payload])
                             (get-in env [:message :payload])
                             (:payload env))]
            (fressian/decode-wire raw)))
        envelopes))

(defn- make-hybrid-identity []
  (let [ed (crypto/generate-keypair)
        prov (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private ed)))
        raw-pub (kp/public-key prov)
        spki-pub (kp/pubkey-hex->spki-hex raw-pub)
        dsa-pk-hex (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key prov)))]
    {:ed ed
     :provider prov
     :raw-pub raw-pub
     :spki-pub spki-pub
     :pub-bytes (:public ed)
     :dsa-pk-hex dsa-pk-hex}))

(defn- sample-manifest []
  {:manifest/version 1
   :storage-format :git-bundle-v2
   :repo "alpeware/bitecho"
   :ref "refs/heads/main"
   :commit-sha "56daa30bd0d70db1ac085df0eb88c01ecbeced44"
   :manifest-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
   :bundle-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})

(def ^:private kat-kem-seed-hex (apply str (map byte->hex2 (range 64))))
(def ^:private kat-kem-msg-hex (apply str (map #(byte->hex2 (+ 128 %)) (range 32))))
(def ^:private kat-kem-ek-sha256 "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9")
(def ^:private kat-kem-dk-sha256 "dac268bde6a8dd238e9887117d6b664e7a7a9350ad6b7c08a948e504809572a5")
(def ^:private kat-kem-ct-sha256 "1f16e217ad23771f7f72522c602dcf10cd1e2eea2648e72d29c1255a3949c33e")
(def ^:private kat-kem-ss-hex "ef91db44b6cd5b2c50f483481a3d6e2a08cc149764fcb8dc568851332da45ed9")

(def ^:private kat-dsa-seed-hex (apply str (map byte->hex2 (range 32))))
(def ^:private kat-dsa-msg-str "bitecho-bip047-phase2a-fips204-kat")
(def ^:private kat-dsa-pk-sha256 "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9")
(def ^:private kat-dsa-sk-sha256 "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063")
(def ^:private kat-dsa-sig-sha256 "95a320223a31ba534a40a71b7350b31161f610156f048c6843c9808358de3d04")

(defn- drive-dtls-pair [c-eng s-eng]
  (dtls/begin-handshake! c-eng)
  (dtls/begin-handshake! s-eng)
  (loop [rounds 0
         c->s (:packets (dtls/handshake-step c-eng b/empty-bytes))
         s->c []]
    (cond
      (and (dtls/handshake-finished? c-eng) (dtls/handshake-finished? s-eng)) true
      (>= rounds 24) false
      (seq c->s) (recur (inc rounds) [] (reduce #(into %1 (:packets (dtls/handshake-step s-eng %2))) [] c->s))
      (seq s->c) (recur (inc rounds) (reduce #(into %1 (:packets (dtls/handshake-step c-eng %2))) [] s->c) [])
      :else false)))

;; =============================================================================
;; 1. Generative Invariants (13 defspecs covering Phases 1–3C)
;; =============================================================================

(defspec ^{:doc "Registered sealed & signature suites resolve deterministically; unknown suites fail closed with :diagnose."}
  prop-pqc-suite-registry-and-unknown-suite-fail-closed 40
  (prop/for-all
   [bad-suffix (gen/not-empty gen/string-alphanumeric)]
   (let [unknown-sealed (str "suite-v99-unknown-" bad-suffix)
         unknown-sig (keyword (str "sig-unknown-" bad-suffix))
         r-v1 (pqc/resolve-sealed-suite sealed/suite-v1-aes256gcm)
         r-v2 (pqc/resolve-sealed-suite sealed/suite-v2-x25519-mlkem768-aes256gcm)
         r-bad-sealed (pqc/resolve-sealed-suite unknown-sealed)
         r-nil-sealed (pqc/resolve-sealed-suite nil)
         r-ed (crypto/resolve-signature-suite :ed25519)
         r-hyb (crypto/resolve-signature-suite :hybrid-ed25519-mldsa65)
         r-bad-sig (crypto/resolve-signature-suite unknown-sig)]
     (and (true? (:ok? r-v1))
          (false? (get-in r-v1 [:suite :pqc?]))
          (true? (:ok? r-v2))
          (true? (get-in r-v2 [:suite :pqc?]))
          (= :ml-kem-768 (get-in r-v2 [:suite :kem]))
          (false? (:ok? r-bad-sealed))
          (= :unknown-crypto-suite (:error r-bad-sealed))
          (= :fx/diagnose (get-in r-bad-sealed [:diagnose :fx/type]))
          (= :unknown-crypto-suite (get-in r-bad-sealed [:diagnose :reason]))
          (false? (:ok? r-nil-sealed))
          (true? (:ok? r-ed))
          (true? (:ok? r-hyb))
          (true? (get-in r-hyb [:suite :pqc?]))
          (false? (:ok? r-bad-sig))
          (= :unknown-signature-suite (:error r-bad-sig))
          (= :fx/diagnose (get-in r-bad-sig [:diagnose :fx/type]))))))

(defspec ^{:doc "Hybrid peers negotiate suite-v2-x25519-mlkem768-*; legacy v1 peers cleanly fall back to suite-v1-*."}
  prop-pqc-hybrid-negotiation-and-n-plus-1-fallback 30
  (prop/for-all
   [legacy-suite (gen/elements [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305])
    hybrid-suite (gen/elements [sealed/suite-v2-x25519-mlkem768-aes256gcm
                                sealed/suite-v2-x25519-mlkem768-chacha20poly1305])]
   (let [both-hybrid (sealed/negotiate-crypto-suite [hybrid-suite legacy-suite]
                                                    sealed/hybrid-default-crypto-suites)
         n-plus-1 (sealed/negotiate-crypto-suite [hybrid-suite legacy-suite]
                                                 [legacy-suite])
         unknown-only (sealed/negotiate-crypto-suite ["suite-v99-bogus"]
                                                     sealed/hybrid-default-crypto-suites)]
     (and (true? (:ok? both-hybrid))
          (= hybrid-suite (:selected-suite both-hybrid))
          (true? (sealed/hybrid-suite? (:selected-suite both-hybrid)))
          (true? (:ok? n-plus-1))
          (= legacy-suite (:selected-suite n-plus-1))
          (false? (sealed/hybrid-suite? (:selected-suite n-plus-1)))
          (false? (:ok? unknown-only))
          (= "no-mutually-supported-crypto-suite" (:error unknown-only))))))

(defspec ^{:doc "HKDF-SHA256 hybrid combiner depends on x25519_ss, mlkem768_ss, and session_id; invalid inputs fail closed with :diagnose."}
  prop-pqc-hybrid-combiner-non-degeneracy-and-fail-closed 30
  (prop/for-all
   [x-ss (gen-non-zero-32b)
    m-ss (gen-non-zero-32b)
    sid (gen/not-empty gen/string-alphanumeric)]
   (let [flip-first (fn [arr]
                      (let [copy #?(:clj (aclone ^bytes arr)
                                    :cljs (js/Uint8Array. arr))]
                        #?(:clj (aset copy 0 (unchecked-byte (bit-xor (aget copy 0) 1)))
                           :cljs (aset copy 0 (bit-xor (aget copy 0) 1)))
                        copy))
         r1 (pqc/combine-hybrid-shared-secret x-ss m-ss sid sealed/hkdf-sha256)
         r1-again (pqc/combine-hybrid-shared-secret x-ss m-ss sid sealed/hkdf-sha256)
         r-diff-x (pqc/combine-hybrid-shared-secret (flip-first x-ss) m-ss sid sealed/hkdf-sha256)
         r-diff-m (pqc/combine-hybrid-shared-secret x-ss (flip-first m-ss) sid sealed/hkdf-sha256)
         r-diff-sid (pqc/combine-hybrid-shared-secret x-ss m-ss (str sid "-alt") sealed/hkdf-sha256)
         short-bytes #?(:clj (byte-array 16) :cljs (js/Uint8Array. 16))
         zero-bytes #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))
         r-bad-len (pqc/combine-hybrid-shared-secret short-bytes m-ss sid sealed/hkdf-sha256)
         r-bad-zero (pqc/combine-hybrid-shared-secret x-ss zero-bytes sid sealed/hkdf-sha256)
         r-bad-nil-sid (pqc/combine-hybrid-shared-secret x-ss m-ss nil sealed/hkdf-sha256)
         r-bad-blank-sid (pqc/combine-hybrid-shared-secret x-ss m-ss "   " sealed/hkdf-sha256)]
     (and (true? (:ok? r1))
          (= 32 (fressian/count-bytes (:shared-secret r1)))
          (bytes= (:shared-secret r1) (:shared-secret r1-again))
          (not (bytes= (:shared-secret r1) (:shared-secret r-diff-x)))
          (not (bytes= (:shared-secret r1) (:shared-secret r-diff-m)))
          (not (bytes= (:shared-secret r1) (:shared-secret r-diff-sid)))
          (false? (:ok? r-bad-len))
          (= :pqc-combiner-invalid-input (:error r-bad-len))
          (= :fx/diagnose (get-in r-bad-len [:diagnose :fx/type]))
          (false? (:ok? r-bad-zero))
          (= :pqc-combiner-invalid-input (:error r-bad-zero))
          (false? (:ok? r-bad-nil-sid))
          (= :invalid-session-id (:detail r-bad-nil-sid))
          (false? (:ok? r-bad-blank-sid))
          (= :invalid-session-id (:detail r-bad-blank-sid))))))

(defspec ^{:doc "Hybrid derive-hybrid-session-keys + seal-message/open-message round-trip under suite-v2-* and reject downgrade suite mismatch."}
  prop-pqc-hybrid-sealed-roundtrip-and-anti-downgrade 25
  (prop/for-all
   [mlkem-ss (gen-non-zero-32b)
    suite (gen/elements [sealed/suite-v2-x25519-mlkem768-aes256gcm
                         sealed/suite-v2-x25519-mlkem768-chacha20poly1305])
    msg-str (gen/not-empty gen/string-ascii)
    seq-n (gen/choose 1 1000)]
   (let [kp-a (sealed/generate-x25519-keypair)
         kp-b (sealed/generate-x25519-keypair)
         sid (str "sess-pqc-" seq-n)
         ka (sealed/derive-hybrid-session-keys (:private kp-a) (:public kp-b) mlkem-ss sid :caller)
         kb (sealed/derive-hybrid-session-keys (:private kp-b) (:public kp-a) mlkem-ss sid :callee)
         pt (fressian/utf8->bytes msg-str)
         aad (fressian/utf8->bytes sid)
         sealed-frame (sealed/seal-message (:tx-key ka) seq-n pt aad suite)
         opened (sealed/open-message (:rx-key kb) seq-n (:ciphertext sealed-frame) aad suite (:suite sealed-frame))
         downgraded (sealed/open-message (:rx-key kb) seq-n (:ciphertext sealed-frame) aad suite sealed/suite-v1-aes256gcm)]
     (and (true? (:ok? ka))
          (true? (:ok? kb))
          (= suite (:suite sealed-frame))
          (bytes= pt opened)
          (nil? downgraded)))))

(defspec ^{:doc "Omitted :suite-id defaults to :ed25519 for N+1 compat; valid tags validate; unknown :suite-id fails closed with :diagnose."}
  prop-pqc-envelope-suite-id-plumbing 30
  (prop/for-all
   [bad-tag (gen/not-empty gen/string-alphanumeric)]
   (let [legacy-env {:type :gossip :payload "hello"}
         v-legacy (crypto/validate-envelope-suite legacy-env)
         tagged (crypto/tag-envelope-suite legacy-env :ed25519)
         v-tagged (crypto/validate-envelope-suite (:envelope tagged))
         bad-env (assoc legacy-env :suite-id (keyword (str "bogus-" bad-tag)))
         v-bad (crypto/validate-envelope-suite bad-env)
         bad-tag-res (crypto/tag-envelope-suite legacy-env (keyword (str "bogus-" bad-tag)))]
     (and (true? (:ok? v-legacy))
          (= :ed25519 (:suite-id v-legacy))
          (true? (:defaulted? v-legacy))
          (true? (:ok? tagged))
          (= :ed25519 (get-in tagged [:envelope :suite-id]))
          (true? (:ok? v-tagged))
          (false? (:defaulted? v-tagged))
          (false? (:ok? v-bad))
          (= :unknown-signature-suite (:error v-bad))
          (= :fx/diagnose (get-in v-bad [:diagnose :fx/type]))
          (false? (:ok? bad-tag-res))))))

(defspec ^{:doc "v2 <-> v2 light nodes negotiate suite-v2-x25519-mlkem768-aes256gcm and exchange sealed messages."}
  prop-live-hybrid-v2-offer-accept-roundtrip 10
  (prop/for-all
   [msg-text (gen/not-empty gen/string-ascii)]
   (let [alice (make-test-node {})
         bob (make-test-node {})
         offer-res (hub-dispatch/handle-command (:state alice)
                                                {"cmd" "offer" "callee" (:pubkey bob) "price" 0 "burn" 0}
                                                (:priv alice))
         offer-msg (extract-gossip-payload (hub-common/fx-envelopes offer-res))
         sid (hub-common/fx-reply offer-res "session_id")
         bob-recv (wire-offer (:state bob) offer-msg (:priv bob))
         bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob))
         accept-msg (extract-gossip-payload (hub-common/fx-envelopes bob-acc))
         alice-open (wire-accept (:state offer-res) accept-msg (:priv alice))
         alice-sess (get-in alice-open [:state :sessions sid])
         bob-sess (get-in bob-acc [:state :sessions sid])
         send-res (hub-dispatch/handle-command (:state alice-open)
                                               {"cmd" "send" "session_id" sid "text" msg-text}
                                               (:priv alice))
         sealed-msg (extract-gossip-payload (hub-common/fx-envelopes send-res))
         bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc) sealed-msg (:priv bob))]
     (and (true? (hub-common/fx-reply offer-res "ok"))
          (string? (:caller-mlkem-ek offer-msg))
          (= (* 2 pqc/mlkem768-ek-bytes) (count (:caller-mlkem-ek offer-msg)))
          (string? (:caller-mlkem-sig offer-msg))
          (string? (:callee-mlkem-ct accept-msg))
          (= (* 2 pqc/mlkem768-ct-bytes) (count (:callee-mlkem-ct accept-msg)))
          (= sealed/suite-v2-x25519-mlkem768-aes256gcm (:suite alice-sess))
          (= sealed/suite-v2-x25519-mlkem768-aes256gcm (:suite bob-sess))
          (nil? (:ephemeral-kem-dk alice-sess))
          (= "open" (:state alice-sess))
          (= "open" (:state bob-sess))
          (= msg-text (get (first (hub-common/fx-stdout-events bob-msg)) "text"))))))

(defspec ^{:doc "Hybrid Ed25519+ML-DSA-65 sign/verify requires BOTH valid signatures; tampering either fails closed."}
  prop-hybrid-ed25519-mldsa65-both-required 10
  (prop/for-all
   [msg-str (gen/not-empty gen/string-ascii)]
   (let [ed-kp (crypto/generate-keypair)
         dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
         msg (fressian/utf8->bytes msg-str)
         hyb-pk {:sig-alg :hybrid-ed25519-mldsa65
                 :ed25519-pk (:public ed-kp)
                 :mldsa65-pk (:public-key dsa-kp)}
         hyb-sk {:sig-alg :hybrid-ed25519-mldsa65
                 :ed25519-sk (:private ed-kp)
                 :mldsa65-sk (:private-key dsa-kp)}
         sig (pqc/hybrid-sign hyb-sk msg crypto/sign)
         ver-ok (pqc/hybrid-verify hyb-pk msg sig crypto/verify)
         ver-bad-ed (pqc/hybrid-verify hyb-pk msg (update sig :ed25519-sig flip-first-byte) crypto/verify)
         ver-bad-dsa (pqc/hybrid-verify hyb-pk msg (update sig :mldsa65-sig flip-first-byte) crypto/verify)
         acct-id (pqc/compute-account-id hyb-pk crypto/sha256)]
     (and (true? (:ok? sig))
          (= :hybrid-ed25519-mldsa65 (:sig-alg sig))
          (true? (:ok? ver-ok))
          (false? (:ok? ver-bad-ed))
          (= :fx/diagnose (get-in ver-bad-ed [:diagnose :fx/type]))
          (false? (:ok? ver-bad-dsa))
          (= :fx/diagnose (get-in ver-bad-dsa [:diagnose :fx/type]))
          (string? acct-id)
          (= 64 (count acct-id))))))

(defspec ^{:doc "BIP-043 repo-manifest accepts hybrid v2 sigs, mixed v1+v2 quorums, and fails closed on either sig tampered."}
  prop-bip043-hybrid-manifest-quorum-and-tamper-fail-closed 8
  (prop/for-all
   [commit-prefix (gen/vector (gen/elements [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f]) 40)]
   (let [sha40 (apply str commit-prefix)
         m0 (assoc (sample-manifest) :commit-sha sha40)
         k1 (crypto/generate-keypair)
         k2 (crypto/generate-keypair)
         p1 (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private k1)))
         p2-pub (basalt/bytes->hex (:public k2))
         m-hyb (bip043/sign-repo-manifest-hybrid m0 p1)
         m-mixed (bip043/sign-repo-manifest m-hyb (:private k2) p2-pub)
         trusted [(kp/public-key p1) p2-pub]
         q-hyb1 (bip043/verify-repo-manifest-quorum m-hyb trusted 1)
         q-mixed2 (bip043/verify-repo-manifest-quorum m-mixed trusted 2)
         q-bad-dsa (bip043/verify-repo-manifest-quorum (update-in m-hyb [:sigs 0 :mldsa65-sig] flip-first-hex) trusted 1)
         q-bad-ed (bip043/verify-repo-manifest-quorum (update-in m-hyb [:sigs 0 :sig] flip-first-hex) trusted 1)
         q-bad-alg (bip043/verify-repo-manifest-quorum (assoc-in m-hyb [:sigs 0 :sig-alg] :unknown-sig-alg) trusted 1)]
     (and (true? (:ok? q-hyb1))
          (true? (:ok? q-mixed2))
          (= 2 (count (:verified-signers q-mixed2)))
          (false? (:ok? q-bad-dsa))
          (false? (:ok? q-bad-ed))
          (false? (:ok? q-bad-alg))))))

(defspec ^{:doc "core/data hybrid pointers verify both Ed25519 & ML-DSA-65, preserve N+1 v1 compat, and fail closed on tampering."}
  prop-hybrid-pointer-sign-verify-and-fail-closed 8
  (prop/for-all
   [seq-num (gen/choose 1 1000)]
   (let [ed-kp (crypto/generate-keypair)
         prov (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private ed-kp)))
         base-ptr {:pointer/subnet "bitecho.org/dev"
                   :pointer/path "plans/pqc-phase2b-test.md"
                   :pointer/seq seq-num
                   :pointer/target "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                   :pointer/timestamp 1796875000000
                   :pointer/proof {:proof/type :self}}
         hyb-ptr (data/sign-pointer-hybrid base-ptr prov)
         ver-ok (data/verify-pointer hyb-ptr)
         ver-legacy (data/verify-pointer (dissoc hyb-ptr :pointer/sig-alg :pointer/mldsa65-sig :pointer/mldsa65-pk :pointer/mldsa65-pk-sig))
         ver-bad-dsa (data/verify-pointer (update hyb-ptr :pointer/mldsa65-sig flip-first-hex))
         ver-bad-ed (data/verify-pointer (update hyb-ptr :pointer/sig flip-first-hex))
         ver-bad-alg (data/verify-pointer (assoc hyb-ptr :pointer/sig-alg :unknown-future-alg))]
     (and (true? (:ok? ver-ok))
          (= :hybrid-ed25519-mldsa65 (get-in ver-ok [:pointer :pointer/sig-alg]))
          (true? (:ok? ver-legacy))
          (false? (:ok? ver-bad-dsa))
          (= :invalid-pointer-pqc-signature (:error ver-bad-dsa))
          (false? (:ok? ver-bad-ed))
          (= :invalid-pointer-signature (:error ver-bad-ed))
          (false? (:ok? ver-bad-alg))
          (= :unsupported-pointer-sig-alg (:error ver-bad-alg))))))

(defspec ^{:doc "Hybrid Streamlet block signing verifies unpinned/pinned and fails closed on tamper or pinned downgrade."}
  prop-hybrid-streamlet-block-sign-verify-and-fail-closed 8
  (prop/for-all
   [epoch (gen/choose 1 10000)
    payload-str gen/string-alphanumeric]
   (let [v (make-hybrid-identity)
         raw-block (streamlet/->Block epoch "genesis" [payload-str] (:spki-pub v))
         v1-block (streamlet/sign-block raw-block (get-in v [:ed :private]))
         hyb-block (streamlet/sign-block-hybrid raw-block (:provider v))
         pin-opts {:trusted-mldsa65-pubkeys {(:spki-pub v) (:dsa-pk-hex v)}}]
     (and (true? (streamlet/verify-block-signature v1-block (:pub-bytes v)))
          (= :hybrid-ed25519-mldsa65 (:sig-alg hyb-block))
          (true? (streamlet/verify-block-signature hyb-block (:pub-bytes v)))
          (true? (streamlet/verify-block-signature hyb-block (:pub-bytes v) pin-opts))
          (false? (streamlet/verify-block-signature (update hyb-block :mldsa65-sig flip-first-hex) (:pub-bytes v)))
          (false? (streamlet/verify-block-signature (update hyb-block :signature flip-first-hex) (:pub-bytes v)))
          (false? (streamlet/verify-block-signature (assoc hyb-block :sig-alg :unknown-pqc-alg) (:pub-bytes v)))
          (false? (streamlet/verify-block-signature v1-block (:pub-bytes v) pin-opts))))))

(defspec ^{:doc "Hybrid Streamlet vote signing verifies unpinned/pinned and fails closed on tamper or pinned downgrade."}
  prop-hybrid-streamlet-vote-sign-verify-and-fail-closed 8
  (prop/for-all
   [epoch (gen/choose 1 10000)
    payload-str gen/string-alphanumeric]
   (let [v (make-hybrid-identity)
         block (streamlet/sign-block-hybrid
                (streamlet/->Block epoch "genesis" [payload-str] (:spki-pub v))
                (:provider v))
         state {:keypair (:ed v) :voted-epochs #{} :notarized-blocks #{} :blocks {}}
         v1-vote (streamlet/cast-vote state block)
         hyb-vote (streamlet/cast-vote-hybrid state block (:provider v))
         pin-opts {:trusted-mldsa65-pubkeys {(:spki-pub v) (:dsa-pk-hex v)}}]
     (and (true? (streamlet/verify-vote-signature v1-vote (:pub-bytes v)))
          (= :hybrid-ed25519-mldsa65 (:sig-alg hyb-vote))
          (true? (streamlet/verify-vote-signature hyb-vote (:pub-bytes v)))
          (true? (streamlet/verify-vote-signature hyb-vote (:pub-bytes v) pin-opts))
          (false? (streamlet/verify-vote-signature (update hyb-vote :mldsa65-sig flip-first-hex) (:pub-bytes v)))
          (false? (streamlet/verify-vote-signature (update hyb-vote :voter-signature flip-first-hex) (:pub-bytes v)))
          (false? (streamlet/verify-vote-signature v1-vote (:pub-bytes v) pin-opts))))))

(defspec ^{:doc "Hybrid pointers survive core-infra/normalize-artifact-pointer (EDN + JSON) and verify fail-closed."}
  prop-hybrid-pointer-survives-normalize-artifact-pointer 8
  (prop/for-all
   [seq-num (gen/choose 1 1000)
    path-suffix (gen/not-empty gen/string-alphanumeric)]
   (let [auth (make-hybrid-identity)
         base-ptr {:pointer/subnet "bitecho.org/dev"
                   :pointer/path (str "plans/" path-suffix ".edn")
                   :pointer/seq seq-num
                   :pointer/target "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                   :pointer/timestamp 1796880000000
                   :pointer/proof {:proof/type :self}}
         hyb-ptr (data/sign-pointer-hybrid base-ptr (:provider auth))
         norm-edn (core-infra/normalize-artifact-pointer hyb-ptr)
         json-map {"subnet" (:pointer/subnet hyb-ptr)
                   "path" (:pointer/path hyb-ptr)
                   "seq" (:pointer/seq hyb-ptr)
                   "target" (:pointer/target hyb-ptr)
                   "timestamp" (:pointer/timestamp hyb-ptr)
                   "authority" (:pointer/authority hyb-ptr)
                   "sig" (:pointer/sig hyb-ptr)
                   "proof" {"type" "self"}
                   "sig_alg" "hybrid-ed25519-mldsa65"
                   "mldsa65_pk" (:pointer/mldsa65-pk hyb-ptr)
                   "mldsa65_sig" (:pointer/mldsa65-sig hyb-ptr)
                   "mldsa65_pk_sig" (:pointer/mldsa65-pk-sig hyb-ptr)}
         norm-json (core-infra/normalize-artifact-pointer json-map)
         pin-ctx {:path-acl [{:pattern "plans/*" :principal {:type :allowlist :signers #{(:spki-pub auth)}}}]
                  :trusted-mldsa65-pubkeys {(:spki-pub auth) (:dsa-pk-hex auth)}}
         norm-tampered (core-infra/normalize-artifact-pointer
                        (assoc json-map "mldsa65_sig" (flip-first-hex (:pointer/mldsa65-sig hyb-ptr))))]
     (and (= :hybrid-ed25519-mldsa65 (:pointer/sig-alg norm-edn))
          (= (:pointer/mldsa65-pk hyb-ptr) (:pointer/mldsa65-pk norm-edn))
          (= (:pointer/mldsa65-sig hyb-ptr) (:pointer/mldsa65-sig norm-edn))
          (= (:pointer/mldsa65-pk-sig hyb-ptr) (:pointer/mldsa65-pk-sig norm-edn))
          (true? (:ok? (data/verify-pointer norm-edn pin-ctx)))
          (= :hybrid-ed25519-mldsa65 (:pointer/sig-alg norm-json))
          (= (:pointer/mldsa65-pk hyb-ptr) (:pointer/mldsa65-pk norm-json))
          (= (:pointer/mldsa65-sig hyb-ptr) (:pointer/mldsa65-sig norm-json))
          (= (:pointer/mldsa65-pk-sig hyb-ptr) (:pointer/mldsa65-pk-sig norm-json))
          (true? (:ok? (data/verify-pointer norm-json pin-ctx)))
          (false? (:ok? (data/verify-pointer norm-tampered pin-ctx)))))))

(defspec ^{:doc "Pure mesh-conn-diagnostics-summary surfaces per-peer :dtls_version / :dtls_group and aggregate DTLS 1.3 PQC counts."}
  prop-mesh-conn-diagnostics-dtls13-aggregation 30
  (prop/for-all
   [peers-vec (gen/vector
               (gen/let [ver (gen/elements [nil "1.2" "1.3"])
                         grp (gen/elements [nil "x25519" "X25519MLKEM768" "ecdhe"])
                         ok? gen/boolean]
                 {:phase (if ok? :open :dialing)
                  :generation 1
                  :ok? ok?
                  :dtls-version ver
                  :dtls-group grp})
               0 8)]
   (let [peers-map (into {} (map-indexed (fn [i p] [(str "p" i) p]) peers-vec))
         summary (core-mesh/mesh-conn-diagnostics-summary peers-map {})
         expected-13 (count (filter #(= "1.3" (:dtls-version %)) peers-vec))
         expected-pqc (count (filter #(and (= "1.3" (:dtls-version %))
                                           (= "X25519MLKEM768" (:dtls-group %)))
                                     peers-vec))]
     (and (= expected-13 (:dtls13_peers summary))
          (= expected-pqc (:dtls13_pqc_peers summary))
          (every? (fn [[k orig]]
                    (let [s (get-in summary [:peers k])]
                      (and (= (:dtls-version orig) (:dtls_version s))
                           (= (:dtls-group orig) (:dtls_group s)))))
                  peers-map)))))

;; =============================================================================
;; 2. FIPS 203 / 204 Providers, KAT Vectors & Cross-Provider Interop
;; =============================================================================

(deftest fips-constants-providers-and-kat-vectors-test
  (testing "FIPS 203/204 byte-size constants, default hybrid suite promotion & malformed X25519 fail-closed"
    (is (and (= 1184 pqc/mlkem768-ek-bytes)
             (= 1206 pqc/mlkem768-spki-ek-bytes)
             (= 1088 pqc/mlkem768-ct-bytes)
             (= 32 pqc/mlkem768-ss-bytes)
             (= 1952 pqc/mldsa65-pk-bytes)
             (= 3309 pqc/mldsa65-sig-bytes)
             (= sealed/suite-v2-x25519-mlkem768-aes256gcm (first sealed/default-crypto-suites))
             (= sealed/hybrid-default-crypto-suites sealed/default-crypto-suites)
             (true? (some #(= sealed/suite-v1-aes256gcm %) sealed/default-crypto-suites))
             (true? (sealed/hybrid-suite? sealed/suite-v2-x25519-mlkem768-aes256gcm))
             (false? (sealed/hybrid-suite? sealed/suite-v1-aes256gcm))
             (= :ed25519 pqc/default-signature-suite)))
    (let [mlkem-ss (fressian/hex->bytes "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
          res (sealed/derive-hybrid-session-keys "not-valid-hex" "also-bad" mlkem-ss "sess-x" :initiator)]
      (is (and (false? (:ok? res))
               (= :pqc-x25519-failed (:error res))
               (= :fx/diagnose (get-in res [:diagnose :fx/type]))))))

  (testing "Default ML-KEM-768 provider roundtrip & deterministic FIPS 203 KAT"
    (let [prov (pqc/default-mlkem768-provider)
          kp-kem (pqc/mlkem768-keygen prov)
          enc (pqc/mlkem768-encapsulate prov (:public-key kp-kem))
          dec (pqc/mlkem768-decapsulate prov (:private-key kp-kem) (:ciphertext enc))]
      (is (and (true? (:ok? kp-kem))
               (= pqc/mlkem768-ek-bytes (fressian/count-bytes (:public-key kp-kem)))
               (fressian/bytes? (:private-key kp-kem))
               (true? (:ok? enc))
               (= pqc/mlkem768-ct-bytes (fressian/count-bytes (:ciphertext enc)))
               (= pqc/mlkem768-ss-bytes (fressian/count-bytes (:shared-secret enc)))
               (true? (:ok? dec))))
      (is (= (basalt/bytes->hex (:shared-secret enc)) (basalt/bytes->hex (:shared-secret dec)))))
    (let [seed (basalt/hex->bytes kat-kem-seed-hex)
          msg (basalt/hex->bytes kat-kem-msg-hex)
          kp-kat (pqc/mlkem768-keygen-deterministic seed)
          enc-kat (pqc/mlkem768-encapsulate-deterministic (:public-key kp-kat) msg)
          prov #?(:clj (pqc/make-bc-mlkem768-provider)
                  :cljs (pqc/make-noble-mlkem768-provider))
          dec-kat (pqc/mlkem768-decapsulate prov (:private-key kp-kat) (:ciphertext enc-kat))]
      (is (and (true? (:ok? kp-kat))
               (true? (:ok? enc-kat))
               (true? (:ok? dec-kat))
               (= pqc/mlkem768-ek-bytes (fressian/count-bytes (:public-key kp-kat)))
               (= pqc/mlkem768-dk-bytes (fressian/count-bytes (:private-key kp-kat)))
               (= pqc/mlkem768-ct-bytes (fressian/count-bytes (:ciphertext enc-kat)))
               (= kat-kem-ek-sha256 (bytes->sha256-hex (:public-key kp-kat)))
               (= kat-kem-dk-sha256 (bytes->sha256-hex (:private-key kp-kat)))
               (= kat-kem-ct-sha256 (bytes->sha256-hex (:ciphertext enc-kat)))
               (= kat-kem-ss-hex (basalt/bytes->hex (:shared-secret enc-kat)))))
      (is (= kat-kem-ss-hex (basalt/bytes->hex (:shared-secret dec-kat))))))

  (testing "Default ML-DSA-65 provider roundtrip & deterministic FIPS 204 KAT"
    (let [prov (pqc/default-mldsa65-provider)
          kpair (pqc/mldsa65-keygen prov)
          msg (fressian/utf8->bytes "bitecho-phase2a-roundtrip")
          sig-res (pqc/mldsa65-sign prov (:private-key kpair) msg)
          ver-ok (pqc/mldsa65-verify prov (:public-key kpair) msg (:signature sig-res))
          ver-bad-msg (pqc/mldsa65-verify prov (:public-key kpair) (fressian/utf8->bytes "tampered") (:signature sig-res))
          ver-bad-sig (pqc/mldsa65-verify prov (:public-key kpair) msg (flip-first-byte (:signature sig-res)))]
      (is (and (true? (:ok? kpair))
               (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key kpair)))
               (fressian/bytes? (:private-key kpair))
               (true? (:ok? sig-res))
               (= pqc/mldsa65-sig-bytes (fressian/count-bytes (:signature sig-res)))
               (true? (:ok? ver-ok))
               (false? (:ok? ver-bad-msg))
               (= :pqc-dsa-verify-failed (:error ver-bad-msg))
               (false? (:ok? ver-bad-sig))))
      (is (= :pqc-dsa-verify-failed (:error ver-bad-sig))))
    (let [seed (basalt/hex->bytes kat-dsa-seed-hex)
          msg (fressian/utf8->bytes kat-dsa-msg-str)
          kpair (pqc/mldsa65-keygen-deterministic seed)
          sig-res (pqc/mldsa65-sign-deterministic (:private-key kpair) msg)
          prov #?(:clj (pqc/make-bc-mldsa65-provider)
                  :cljs (pqc/make-noble-mldsa65-provider))
          ver (pqc/mldsa65-verify prov (:public-key kpair) msg (:signature sig-res))]
      (is (and (true? (:ok? kpair))
               (true? (:ok? sig-res))
               (true? (:ok? ver))
               (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key kpair)))
               (= pqc/mldsa65-sk-bytes (fressian/count-bytes (:private-key kpair)))
               (= pqc/mldsa65-sig-bytes (fressian/count-bytes (:signature sig-res)))
               (= kat-dsa-pk-sha256 (bytes->sha256-hex (:public-key kpair)))
               (= kat-dsa-sk-sha256 (bytes->sha256-hex (:private-key kpair)))))
      (is (= kat-dsa-sig-sha256 (bytes->sha256-hex (:signature sig-res))))))

  #?(:clj
     (testing "JVM JDK 25+ native JCA and BouncyCastle ML-KEM-768 & ML-DSA-65 interop + fail-closed"
       (let [bc-kem (pqc/make-bc-mlkem768-provider)
             bc-kem-kp (pqc/mlkem768-keygen bc-kem)
             bc-dsa (pqc/make-bc-mldsa65-provider)
             bc-dsa-kp (pqc/mldsa65-keygen bc-dsa)
             jdk-kem (pqc/make-jdk-mlkem768-provider)
             msg (fressian/utf8->bytes "cross-provider-mldsa65")]
         (is (and (true? (pqc/bc-mlkem768-available?))
                  (true? (:ok? bc-kem-kp))
                  (true? (pqc/bc-mldsa65-available?))
                  (true? (:ok? bc-dsa-kp))))
         (if (pqc/jdk-mlkem768-available?)
           (let [jdk-kp (pqc/mlkem768-keygen jdk-kem)
                 enc-bc (pqc/mlkem768-encapsulate bc-kem (:public-key jdk-kp))
                 dec-jdk (pqc/mlkem768-decapsulate jdk-kem (:private-key jdk-kp) (:ciphertext enc-bc))
                 enc-jdk (pqc/mlkem768-encapsulate jdk-kem (:public-key bc-kem-kp))
                 dec-bc (pqc/mlkem768-decapsulate bc-kem (:private-key bc-kem-kp) (:ciphertext enc-jdk))
                 kp-a (sealed/generate-x25519-keypair)
                 kp-b (sealed/generate-x25519-keypair)
                 ka (sealed/derive-hybrid-session-keys (:private kp-a) (:public kp-b) (:shared-secret enc-jdk) "sess-jdk25-live" :caller)
                 kb (sealed/derive-hybrid-session-keys (:private kp-b) (:public kp-a) (:shared-secret dec-bc) "sess-jdk25-live" :callee)
                 pt (fressian/utf8->bytes "post-quantum-hello")
                 frame (sealed/seal-message (:tx-key ka) 1 pt nil sealed/suite-v2-x25519-mlkem768-aes256gcm)
                 opened (sealed/open-message (:rx-key kb) 1 (:ciphertext frame) nil sealed/suite-v2-x25519-mlkem768-aes256gcm (:suite frame))
                 bad-ek (pqc/mlkem768-encapsulate jdk-kem (byte-array 32))
                 bad-ct (pqc/mlkem768-decapsulate jdk-kem (:private-key jdk-kp) (byte-array 32))]
             (is (and (true? (:ok? jdk-kp))
                      (= pqc/mlkem768-ek-bytes (fressian/count-bytes (:public-key jdk-kp)))
                      (true? (:ok? enc-bc))
                      (true? (:ok? dec-jdk))
                      (bytes= (:shared-secret enc-bc) (:shared-secret dec-jdk))
                      (true? (:ok? enc-jdk))
                      (= pqc/mlkem768-ct-bytes (alength ^bytes (:ciphertext enc-jdk)))
                      (= pqc/mlkem768-ss-bytes (alength ^bytes (:shared-secret enc-jdk)))
                      (true? (:ok? dec-bc))
                      (bytes= (:shared-secret enc-jdk) (:shared-secret dec-bc))
                      (bytes= pt opened)
                      (false? (:ok? bad-ek))
                      (= :pqc-kem-invalid-key (:error bad-ek))
                      (= :fx/diagnose (get-in bad-ek [:diagnose :fx/type]))
                      (false? (:ok? bad-ct))
                      (= :pqc-kem-invalid-ciphertext (:error bad-ct))))
             (is (= :fx/diagnose (get-in bad-ct [:diagnose :fx/type]))))
           (let [unavail (pqc/mlkem768-keygen jdk-kem)]
             (is (and (false? (:ok? unavail))
                      (= :pqc-provider-unavailable (:error unavail))
                      (= :fx/diagnose (get-in unavail [:diagnose :fx/type]))))))
         (when (pqc/jdk-mldsa65-available?)
           (let [jdk-dsa (pqc/make-jdk-mldsa65-provider)
                 jdk-dsa-kp (pqc/mldsa65-keygen jdk-dsa)
                 sig-bc (pqc/mldsa65-sign bc-dsa (:private-key bc-dsa-kp) msg)
                 sig-jdk (pqc/mldsa65-sign jdk-dsa (:private-key jdk-dsa-kp) msg)]
             (is (and (true? (:ok? jdk-dsa-kp))
                      (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key jdk-dsa-kp)))
                      (true? (:ok? sig-bc))
                      (true? (:ok? sig-jdk))
                      (true? (:ok? (pqc/mldsa65-verify jdk-dsa (:public-key bc-dsa-kp) msg (:signature sig-bc))))))
             (is (true? (:ok? (pqc/mldsa65-verify bc-dsa (:public-key jdk-dsa-kp) msg (:signature sig-jdk)))))))))))

;; =============================================================================
;; 3. Live Hybrid Session Handshake, N+1 Fallback, Tampering & Persistence
;; =============================================================================

(deftest hybrid-session-handshake-interop-tampering-and-persistence-test
  (testing "N+1 interop: v2 <-> v1 and v1 <-> v2 cleanly negotiate suite-v1-aes256gcm"
    (let [alice (make-test-node {})
          bob-v1 (make-test-node {:crypto-suites [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305]})
          offer-res (hub-dispatch/handle-command (:state alice) {"cmd" "offer" "callee" (:pubkey bob-v1) "price" 0 "burn" 0} (:priv alice))
          offer-msg (extract-gossip-payload (hub-common/fx-envelopes offer-res))
          sid (hub-common/fx-reply offer-res "session_id")
          bob-recv (wire-offer (:state bob-v1) (dissoc offer-msg :caller-mlkem-ek :caller-mlkem-sig) (:priv bob-v1))
          bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob-v1))
          accept-msg (extract-gossip-payload (hub-common/fx-envelopes bob-acc))
          alice-open (wire-accept (:state offer-res) accept-msg (:priv alice))
          send-res (hub-dispatch/handle-command (:state alice-open) {"cmd" "send" "session_id" sid "text" "hello-v1-peer"} (:priv alice))
          bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc) (extract-gossip-payload (hub-common/fx-envelopes send-res)) (:priv bob-v1))]
      (is (and (= sealed/suite-v1-aes256gcm (get-in alice-open [:state :sessions sid :suite]))
               (= sealed/suite-v1-aes256gcm (get-in bob-acc [:state :sessions sid :suite]))
               (nil? (:callee-mlkem-ct accept-msg))
               (nil? (get-in alice-open [:state :sessions sid :ephemeral-kem-dk]))))
      (is (= "hello-v1-peer" (get (first (hub-common/fx-stdout-events bob-msg)) "text"))))
    (let [alice-v1 (make-test-node {:crypto-suites [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305]})
          bob-v2 (make-test-node {})
          offer-res (hub-dispatch/handle-command (:state alice-v1) {"cmd" "offer" "callee" (:pubkey bob-v2) "price" 0 "burn" 0} (:priv alice-v1))
          offer-msg (extract-gossip-payload (hub-common/fx-envelopes offer-res))
          sid (hub-common/fx-reply offer-res "session_id")
          bob-recv (wire-offer (:state bob-v2) offer-msg (:priv bob-v2))
          bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob-v2))
          accept-msg (extract-gossip-payload (hub-common/fx-envelopes bob-acc))
          alice-open (wire-accept (:state offer-res) accept-msg (:priv alice-v1))
          send-res (hub-dispatch/handle-command (:state alice-open) {"cmd" "send" "session_id" sid "text" "hello-v2-peer"} (:priv alice-v1))
          bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc) (extract-gossip-payload (hub-common/fx-envelopes send-res)) (:priv bob-v2))]
      (is (and (nil? (:caller-mlkem-ek offer-msg))
               (nil? (:callee-mlkem-ct accept-msg))
               (= sealed/suite-v1-aes256gcm (get-in alice-open [:state :sessions sid :suite]))
               (= sealed/suite-v1-aes256gcm (get-in bob-acc [:state :sessions sid :suite]))))
      (is (= "hello-v2-peer" (get (first (hub-common/fx-stdout-events bob-msg)) "text")))))

  (testing "Missing or tampered KEM ek/ct fails closed with counted :diagnostics"
    (let [alice (make-test-node {})
          bob (make-test-node {})
          offer-res (hub-dispatch/handle-command (:state alice) {"cmd" "offer" "callee" (:pubkey bob) "price" 0 "burn" 0} (:priv alice))
          offer-msg (extract-gossip-payload (hub-common/fx-envelopes offer-res))
          sid (hub-common/fx-reply offer-res "session_id")
          res-missing (wire-offer (:state bob) (dissoc offer-msg :caller-mlkem-ek) (:priv bob))
          res-tampered (wire-offer (:state bob) (update offer-msg :caller-mlkem-ek flip-first-hex) (:priv bob))
          bob-recv (wire-offer (:state bob) offer-msg (:priv bob))
          bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob))
          accept-msg (extract-gossip-payload (hub-common/fx-envelopes bob-acc))
          acc-missing (wire-accept (:state offer-res) (dissoc accept-msg :callee-mlkem-ct) (:priv alice))
          acc-tampered (wire-accept (:state offer-res) (update accept-msg :callee-mlkem-ct flip-first-hex) (:priv alice))]
      (is (and (nil? (get-in res-missing [:state :pending-offers sid]))
               (pos? (long (get-in res-missing [:state :diagnostics :pqc-offer-kem-invalid] 0)))
               (nil? (get-in res-tampered [:state :pending-offers sid]))
               (pos? (long (get-in res-tampered [:state :diagnostics :pqc-offer-kem-invalid] 0)))
               (= "offered" (get-in acc-missing [:state :sessions sid :state]))
               (pos? (long (get-in acc-missing [:state :diagnostics :pqc-accept-kem-failed] 0)))
               (= "offered" (get-in acc-tampered [:state :sessions sid :state]))))
      (is (pos? (long (get-in acc-tampered [:state :diagnostics :pqc-accept-kem-failed] 0))))))

  (testing "Rendezvous never claims hybrid suite without ML-KEM; browser & core persistence preserve public KEM and strip secret dk"
    (let [alice (make-test-node {})
          bob (make-test-node {})
          rend-res (hub-dispatch/handle-command (:state alice) {"cmd" "rendezvous-offer" "callee" (:pubkey bob) "burn" 0 "topic" "pqc-h1"} (:priv alice))
          rend-msg (extract-gossip-payload (hub-common/fx-envelopes rend-res))
          oh (:offer-hash rend-msg)
          bob-r (hub-dispatch/handle-wire-payload (:state bob) rend-msg (:priv bob))
          bob-ack (hub-dispatch/handle-command (:state bob-r) {"cmd" "rendezvous-accept" "offer_hash" oh} (:priv bob))
          ack-msg (extract-gossip-payload (hub-common/fx-envelopes bob-ack))
          alice-est (hub-dispatch/handle-wire-payload (:state rend-res) ack-msg (:priv alice))
          rend-sid (get-in rend-res [:state :outbound-rendezvous oh :session-id])]
      (is (and (every? (complement sealed/hybrid-suite?) (:crypto-suites rend-msg))
               (= sealed/suite-v1-aes256gcm (:selected-suite ack-msg))
               (= sealed/suite-v1-aes256gcm (get-in alice-est [:state :sessions rend-sid :suite]))))
      (is (false? (sealed/hybrid-suite? (get-in alice-est [:state :sessions rend-sid :suite])))))
    (let [alice (make-test-node {})
          bob (make-test-node {})
          offer-res (hub-dispatch/handle-command (:state alice) {"cmd" "offer" "callee" (:pubkey bob) "price" 0 "burn" 0} (:priv alice))
          offer-msg (extract-gossip-payload (hub-common/fx-envelopes offer-res))
          sid (hub-common/fx-reply offer-res "session_id")
          bob-recv (wire-offer (:state bob) offer-msg (:priv bob))
          sanitized-bob (browser/sanitize-state-for-persistence (:state bob-recv))
          sanitized-alice (browser/sanitize-state-for-persistence (:state offer-res))
          [core-sanitized-alice _] (hub-pers/sanitize-core-state-for-persistence (:state offer-res))
          bob-acc (hub-dispatch/handle-command sanitized-bob {"cmd" "accept" "session_id" sid} (:priv bob))
          accept-msg (extract-gossip-payload (hub-common/fx-envelopes bob-acc))
          alice-open (wire-accept sanitized-alice accept-msg (:priv alice))
          send-res (hub-dispatch/handle-command (:state alice-open) {"cmd" "send" "session_id" sid "text" "post-reload-pqc-ok"} (:priv alice))
          bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc) (extract-gossip-payload (hub-common/fx-envelopes send-res)) (:priv bob))]
      (is (and (= (:caller-mlkem-ek offer-msg) (get-in sanitized-bob [:pending-offers sid :caller-mlkem-ek]))
               (= (:caller-mlkem-sig offer-msg) (get-in sanitized-bob [:pending-offers sid :caller-mlkem-sig]))
               (nil? (get-in sanitized-alice [:sessions sid :ephemeral-kem-dk]))
               (nil? (get-in core-sanitized-alice [:sessions sid :ephemeral-kem-dk]))
               (true? (hub-common/fx-reply bob-acc "ok"))
               (= sealed/suite-v2-x25519-mlkem768-aes256gcm (get-in bob-acc [:state :sessions sid :suite]))
               (= "open" (get-in alice-open [:state :sessions sid :state]))
               (= sealed/suite-v2-x25519-mlkem768-aes256gcm (get-in alice-open [:state :sessions sid :suite]))))
      (is (= "post-reload-pqc-ok" (get (first (hub-common/fx-stdout-events bob-msg)) "text"))))))

;; =============================================================================
;; 4. Hybrid Key Provider, MTU/Defense Budgets, Key-Substitution & Pointer Ingress
;; =============================================================================

(deftest hybrid-key-provider-mtu-budget-and-key-substitution-test
  (testing "IHybridKeyProvider, manifest sig widening (raw bytes + hex), and compute-account-id length checks"
    (let [ed-kp (crypto/generate-keypair)
          prov (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private ed-kp)))
          msg (fressian/utf8->bytes "bip043-repo-manifest-digest")
          legacy-sig (kp/sign prov msg)
          hyb-sig (kp/sign-hybrid prov msg)
          hyb-pk (kp/hybrid-public-key prov)
          v1-ok (pqc/verify-manifest-sig-entry {:ed25519-pk (kp/public-key-bytes prov)} msg (basalt/bytes->hex legacy-sig) crypto/verify)
          v1-raw (pqc/verify-manifest-sig-entry {:ed25519-pk (:public ed-kp)} msg {:sig-alg :ed25519 :ed25519-sig (crypto/sign (:private ed-kp) msg)} crypto/verify)
          v2-ok (pqc/verify-manifest-sig-entry hyb-pk msg {:sig-alg :hybrid-ed25519-mldsa65 :ed25519-sig (basalt/bytes->hex (:ed25519-sig hyb-sig)) :mldsa65-sig (basalt/bytes->hex (:mldsa65-sig hyb-sig))} crypto/verify)
          bad-alg (pqc/verify-manifest-sig-entry hyb-pk msg {:sig-alg :unknown-future-alg :ed25519-sig (basalt/bytes->hex (:ed25519-sig hyb-sig))} crypto/verify)
          short-bytes (fressian/utf8->bytes "too-short")]
      (is (and (= :hybrid-ed25519-mldsa65 (kp/sig-alg prov))
               (= 64 (count (kp/public-key prov)))
               (= 64 (count (kp/account-id prov)))
               (= 64 (fressian/count-bytes legacy-sig))
               (true? (:ok? hyb-sig))
               (true? (:ok? v1-ok))
               (= :ed25519 (:sig-alg v1-ok))
               (true? (:ok? v1-raw))
               (= :ed25519 (:sig-alg v1-raw))
               (true? (:ok? v2-ok))
               (= :hybrid-ed25519-mldsa65 (:sig-alg v2-ok))
               (false? (:ok? bad-alg))
               (= :pqc-unsupported-sig-alg (:error bad-alg))
               (nil? (pqc/compute-account-id {:sig-alg :hybrid-ed25519-mldsa65 :ed25519-pk short-bytes :mldsa65-pk (:mldsa65-pk hyb-pk)} crypto/sha256))))
      (is (nil? (pqc/compute-account-id {:sig-alg :hybrid-ed25519-mldsa65 :ed25519-pk (:public ed-kp) :mldsa65-pk short-bytes} crypto/sha256)))))

  (testing "Pure Phase 2 MTU budget & defense/check-hybrid-bft-frame-budget ceilings"
    (let [unanchored-cap (:max-frame-bytes-unanchored defense/default-defense-policy)
          auth-cap (:max-frame-bytes-authenticated defense/default-defense-policy)
          qc3 (pqc/phase2-mtu-budget {:quorum-sigs 3 :payload-bytes 1024})
          qc4 (pqc/phase2-mtu-budget {:quorum-sigs 4 :payload-bytes 1024})
          qc4-large (pqc/phase2-mtu-budget {:quorum-sigs 4 :payload-bytes 4096})
          chk-auth (pqc/check-phase2-frame-budget qc4 {:max-frame-bytes-unanchored unanchored-cap :max-frame-bytes-authenticated auth-cap :transport-class :authenticated})
          chk-unanch-over (pqc/check-phase2-frame-budget qc4-large {:max-frame-bytes-unanchored unanchored-cap :max-frame-bytes-authenticated auth-cap :transport-class :unanchored})
          ok-4of6 (defense/check-hybrid-bft-frame-budget defense/default-defense-policy {:quorum-sigs 4 :payload-bytes 2048 :transport-class :authenticated})
          fail-unanch (defense/check-hybrid-bft-frame-budget defense/default-defense-policy {:quorum-sigs 4 :payload-bytes 4096 :transport-class :unanchored})
          fail-sctp (defense/check-hybrid-bft-frame-budget defense/default-defense-policy {:quorum-sigs 4 :payload-bytes 2048 :transport-class :authenticated :max-message-size 8192})]
      (is (and (= 3373 (:hybrid-sig-bytes qc3))
               (= 1984 (:hybrid-pk-bytes qc3))
               (= 10119 (:qc-sigs-bytes qc3))
               (= 13492 (:qc-sigs-bytes qc4))
               (true? (:ok? chk-auth))
               (<= (:total-bytes qc4) auth-cap)
               (false? (:ok? chk-unanch-over))
               (= :pqc-frame-exceeds-budget (:error chk-unanch-over))
               (= :fx/diagnose (get-in chk-unanch-over [:diagnose :fx/type]))
               (= 262144 pqc/default-sctp-max-message-size)
               (true? (:ok? ok-4of6))
               (= 65536 (:effective-cap-bytes ok-4of6))
               (false? (:ok? fail-unanch))
               (= :pqc-frame-exceeds-budget (:error fail-unanch))
               (false? (:ok? fail-sctp))))
      (is (= 8192 (:effective-cap-bytes fail-sctp)))))

  (testing "H1 key-substitution & pinned anti-downgrade on pointers, manifests, fetch-plan, subnet ctx & storage replication"
    (let [alice (make-hybrid-identity)
          eve (make-hybrid-identity)
          base-ptr {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "plans/h1-test.md"
                    :pointer/seq 1
                    :pointer/target "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                    :pointer/timestamp 1796875000000
                    :pointer/proof {:proof/type :self}}
          alice-v1-ptr (data/sign-pointer (get-in alice [:ed :private]) (assoc base-ptr :pointer/authority (:spki-pub alice)))
          payload-bytes (crypto/canonical-signing-bytes (data/canonical-pointer-signing-payload alice-v1-ptr))
          eve-ptr-sig (:mldsa65-sig (kp/sign-hybrid (:provider eve) payload-bytes))
          eve-bind-sig (kp/sign (:provider eve) (pqc/mldsa65-pk-binding-bytes (:raw-pub alice) (:dsa-pk-hex eve)))
          mitm-ptr (assoc alice-v1-ptr
                          :pointer/sig-alg :hybrid-ed25519-mldsa65
                          :pointer/mldsa65-pk (:dsa-pk-hex eve)
                          :pointer/mldsa65-sig (basalt/bytes->hex eve-ptr-sig)
                          :pointer/mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig))
          crqc-bind-sig (kp/sign (:provider alice) (pqc/mldsa65-pk-binding-bytes (:raw-pub alice) (:dsa-pk-hex eve)))
          crqc-ptr (assoc mitm-ptr :pointer/mldsa65-pk-sig (basalt/bytes->hex crqc-bind-sig))
          alice-hyb-ptr (data/sign-pointer-hybrid base-ptr (:provider alice))
          m0 (sample-manifest)
          alice-v1-m (bip043/sign-repo-manifest m0 (get-in alice [:ed :private]) (:raw-pub alice))
          m-bytes (fressian/utf8->bytes (bip043/canonical-repo-manifest-signing-str m0))
          eve-m-sig (:mldsa65-sig (kp/sign-hybrid (:provider eve) m-bytes))
          mitm-m (assoc-in alice-v1-m [:sigs 0]
                           (assoc (first (:sigs alice-v1-m))
                                  :sig-alg :hybrid-ed25519-mldsa65
                                  :mldsa65-pk (:dsa-pk-hex eve)
                                  :mldsa65-sig (basalt/bytes->hex eve-m-sig)
                                  :mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig)))
          crqc-m (assoc-in mitm-m [:sigs 0 :mldsa65-pk-sig] (basalt/bytes->hex crqc-bind-sig))
          alice-hyb-m (bip043/sign-repo-manifest-hybrid m0 (:provider alice))
          pin-ctx {:path-acl [{:pattern "plans/*" :principal {:type :allowlist :signers #{(:raw-pub alice)}}}]
                   :trusted-mldsa65-pubkeys {(:raw-pub alice) (:dsa-pk-hex alice)}}
          parent-bytes (fressian/utf8->bytes "parent-bundle")
          parent-cid (data/compute-cid parent-bytes)
          tip-bytes (fressian/utf8->bytes "tip-bundle")
          tip-cid (data/compute-cid tip-bytes)
          parent-m0 (assoc m0 :bundle-cid parent-cid :base-bundle-cid nil)
          parent-hyb (bip043/sign-repo-manifest-hybrid parent-m0 (:provider alice))
          parent-v1 (bip043/sign-repo-manifest parent-m0 (get-in alice [:ed :private]) (:raw-pub alice))
          tip-hyb (bip043/sign-repo-manifest-hybrid (assoc m0 :bundle-cid tip-cid :base-bundle-cid parent-cid) (:provider alice))
          subnet-instance {:policy {:subnet/id "bitecho.org/dev"
                                    :subnet/gate {:gate/type :allowlist
                                                  :gate/trust-anchors #{(:spki-pub alice)}
                                                  :gate/trusted-mldsa65-pubkeys {(:spki-pub alice) (:dsa-pk-hex alice)}}
                                    :subnet/path-acl [{:pattern "plans/*" :principal {:type :allowlist :signers #{(:spki-pub alice)}}}]}
                           :admitted-members #{(:spki-pub alice)}
                           :data (data/init-data-state)}
          subnet-ctx (subnet/pointer-verify-ctx subnet-instance (:spki-pub alice) 1796880000000 nil)
          st0 (hub-pers/init-light-state (:spki-pub alice) {:subnet-id "devnet.bitecho.org" :subscribed-subnets #{"bitecho.org/dev"}})
          repl-ptr (data/sign-pointer-hybrid (assoc base-ptr :pointer/path "plans/repl-test.edn" :pointer/target tip-cid) (:provider alice))
          repl-res (hub-dispatch/handle-wire-payload st0
                                                     {:type :storage-replicate
                                                      :subnet-id "bitecho.org/dev"
                                                      :path "plans/repl-test.edn"
                                                      :blob {:cid tip-cid :bytes tip-bytes :media-type "text/plain"}
                                                      :pointer repl-ptr}
                                                     (get-in alice [:ed :private]))
          stored-ptr (record/state-resolve-pointer (:state repl-res) "bitecho.org/dev" "plans/repl-test.edn")]
      (is (and (false? (:ok? (data/verify-pointer mitm-ptr)))
               (= :invalid-pointer-pqc-signature (:error (data/verify-pointer mitm-ptr)))
               (false? (:ok? (bip043/verify-repo-manifest-quorum mitm-m [(:raw-pub alice)] 1)))))
      (let [ok-ptr (data/verify-pointer alice-hyb-ptr pin-ctx)]
        (is (true? (:ok? ok-ptr)))
        (is (= (:pointer/mldsa65-pk-sig alice-hyb-ptr) (get-in ok-ptr [:pointer :pointer/mldsa65-pk-sig]))))
      (is (and (true? (:ok? (bip043/verify-repo-manifest-quorum alice-hyb-m [(:raw-pub alice)] 1 pin-ctx)))
               (= :pqc-mldsa65-pk-mismatch (:error (data/verify-pointer crqc-ptr pin-ctx)))
               (false? (:ok? (bip043/verify-repo-manifest-quorum crqc-m [(:raw-pub alice)] 1 pin-ctx)))
               (= :pqc-downgrade-rejected (:error (data/verify-pointer alice-v1-ptr pin-ctx)))
               (false? (:ok? (bip043/verify-repo-manifest-quorum alice-v1-m [(:raw-pub alice)] 1 pin-ctx)))
               (true? (:ok? (bip043/resolve-repo-fetch-plan tip-hyb {:trusted-owners [(:raw-pub alice)] :quorum-threshold 1 :trusted-mldsa65-pubkeys {(:raw-pub alice) (:dsa-pk-hex alice)} :manifest-by-bundle-cid {parent-cid parent-hyb} :blob-bytes-by-cid {parent-cid parent-bytes tip-cid tip-bytes}})))
               (false? (:ok? (bip043/resolve-repo-fetch-plan tip-hyb {:trusted-owners [(:raw-pub alice)] :quorum-threshold 1 :trusted-mldsa65-pubkeys {(:raw-pub alice) (:dsa-pk-hex alice)} :manifest-by-bundle-cid {parent-cid parent-v1} :blob-bytes-by-cid {parent-cid parent-bytes tip-cid tip-bytes}})))
               (= {(:spki-pub alice) (:dsa-pk-hex alice)} (:trusted-mldsa65-pubkeys subnet-ctx))
               (true? (:ok? (data/verify-pointer (core-infra/normalize-artifact-pointer alice-hyb-ptr) subnet-ctx)))
               (= :pqc-downgrade-rejected (:error (data/verify-pointer (core-infra/normalize-artifact-pointer alice-v1-ptr) subnet-ctx)))
               (= :pqc-mldsa65-pk-mismatch (:error (data/verify-pointer (core-infra/normalize-artifact-pointer crqc-ptr) subnet-ctx)))
               (= :hybrid-ed25519-mldsa65 (:pointer/sig-alg stored-ptr))
               (= (:pointer/mldsa65-pk repl-ptr) (:pointer/mldsa65-pk stored-ptr))
               (= (:pointer/mldsa65-sig repl-ptr) (:pointer/mldsa65-sig stored-ptr))))
      (is (= (:pointer/mldsa65-pk-sig repl-ptr) (:pointer/mldsa65-pk-sig stored-ptr))))))

;; =============================================================================
;; 5. BFT Streamlet Hybrid QCs, Live Handlers & DTLS 1.3 X25519MLKEM768
;; =============================================================================

(deftest bft-hybrid-qc-live-handlers-and-dtls13-test
  (testing "BFT key-substitution, checkpoint QC pinning/frame-budget, and live Streamlet handler anti-downgrade"
    (let [v1 (make-hybrid-identity)
          v2 (make-hybrid-identity)
          v3 (make-hybrid-identity)
          eve (make-hybrid-identity)
          vals-vec [(:spki-pub v1) (:spki-pub v2) (:spki-pub v3)]
          raw-block (streamlet/->Block 7 "genesis" ["tx"] (:spki-pub v1))
          v1-block (streamlet/sign-block raw-block (get-in v1 [:ed :private]))
          hyb-block (streamlet/sign-block-hybrid raw-block (:provider v1))
          b-hash-v1 (streamlet/hash-block v1-block)
          b-hash-hyb (streamlet/hash-block hyb-block)
          eve-blk-sig (:mldsa65-sig (kp/sign-hybrid (:provider eve) (streamlet/block-signing-bytes raw-block)))
          eve-bind-sig (kp/sign (:provider eve) (pqc/mldsa65-pk-binding-bytes (:raw-pub v1) (:dsa-pk-hex eve)))
          crqc-bind-sig (kp/sign (:provider v1) (pqc/mldsa65-pk-binding-bytes (:raw-pub v1) (:dsa-pk-hex eve)))
          mitm-block (assoc v1-block :sig-alg :hybrid-ed25519-mldsa65 :mldsa65-pk (:dsa-pk-hex eve) :mldsa65-sig (basalt/bytes->hex eve-blk-sig) :mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig))
          crqc-block (assoc mitm-block :mldsa65-pk-sig (basalt/bytes->hex crqc-bind-sig))
          vote-base {:notarized-blocks #{} :voted-epochs #{} :blocks {}}
          v1-vote (streamlet/cast-vote (assoc vote-base :keypair (:ed v1)) hyb-block)
          hyb-vote (streamlet/cast-vote-hybrid vote-base hyb-block (:provider v1))
          eve-vote-sig (:mldsa65-sig (kp/sign-hybrid (:provider eve) (fressian/utf8->bytes b-hash-hyb)))
          mitm-vote (assoc v1-vote :sig-alg :hybrid-ed25519-mldsa65 :mldsa65-pk (:dsa-pk-hex eve) :mldsa65-sig (basalt/bytes->hex eve-vote-sig) :mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig))
          crqc-vote (assoc mitm-vote :mldsa65-pk-sig (basalt/bytes->hex crqc-bind-sig))
          pin-opts {:trusted-mldsa65-pubkeys {(:spki-pub v1) (:dsa-pk-hex v1)}}
          base-snap {:finalized-epoch 7 :latest-finalized-block-hash b-hash-hyb :latest-finalized-block (into {} hyb-block)
                     :depth 7 :ledger {} :escrows {} :bounty-escrows {} :vaults {} :validator-set-history {} :home-sets {}
                     :voucher-seqs {} :settled-voucher-tuples #{} :total-minted 0 :mint-dust 0 :unclaimed-mint 0
                     :total-burned 0 :sunset-custody-burned 0 :epoch-burns {} :epoch-settlement-takes {}
                     :epoch-mint-dust {} :epoch-unclaimed-mint {} :minted-epochs #{} :last-pruned-mint-epoch -1
                     :validators vals-vec :mesh-nodes {}}
          digest (sm/compute-checkpoint-state-digest base-snap)
          att1-hyb (sm/sign-checkpoint-attestation-hybrid (:provider v1) (:spki-pub v1) 7 b-hash-hyb digest)
          att2-hyb (sm/sign-checkpoint-attestation-hybrid (:provider v2) (:spki-pub v2) 7 b-hash-hyb digest)
          att2-v1 (sm/sign-checkpoint-attestation (get-in v2 [:ed :private]) (:spki-pub v2) 7 b-hash-hyb digest)
          vote1-hyb (assoc hyb-vote :voter (:spki-pub v1))
          vote2-hyb (assoc (streamlet/cast-vote-hybrid vote-base hyb-block (:provider v2)) :voter (:spki-pub v2))
          vote2-v1 (assoc (streamlet/cast-vote (assoc vote-base :keypair (:ed v2)) hyb-block) :voter (:spki-pub v2))
          qc-state {:validators vals-vec :peers-map {(:spki-pub v1) (:pub-bytes v1) (:spki-pub v2) (:pub-bytes v2) (:spki-pub v3) (:pub-bytes v3)}}
          pinned-qc-state (assoc qc-state :trusted-mldsa65-pubkeys {(:spki-pub v1) (:dsa-pk-hex v1) (:spki-pub v2) (:dsa-pk-hex v2)})
          hyb-cp (assoc base-snap :state-digest digest :checkpoint-qc [att1-hyb att2-hyb] :notarization-proofs [vote1-hyb vote2-hyb])
          mixed-cp (assoc base-snap :state-digest digest :checkpoint-qc [att1-hyb att2-v1] :notarization-proofs [vote1-hyb vote2-v1])
          pinned-live {:epoch 7 :validators [(:spki-pub v1)] :peers-map {(:spki-pub v1) (:pub-bytes v1)}
                       :blocks {b-hash-hyb hyb-block b-hash-v1 v1-block} :notarized-blocks #{} :block-votes {}
                       :voted-epochs #{} :trusted-mldsa65-pubkeys {(:spki-pub v1) (:dsa-pk-hex v1)}}]
      (is (and (false? (streamlet/verify-block-signature mitm-block (:pub-bytes v1)))
               (false? (streamlet/verify-vote-signature mitm-vote (:pub-bytes v1)))
               (false? (streamlet/verify-block-signature crqc-block (:pub-bytes v1) pin-opts))
               (false? (streamlet/verify-vote-signature crqc-vote (:pub-bytes v1) pin-opts))
               (false? (streamlet/verify-block-signature v1-block (:pub-bytes v1) pin-opts))
               (false? (streamlet/verify-vote-signature v1-vote (:pub-bytes v1) pin-opts))
               (true? (sm/verify-checkpoint-qc? qc-state hyb-cp))
               (true? (sm/verify-checkpoint-qc? pinned-qc-state hyb-cp))
               (true? (sm/verify-checkpoint-qc? qc-state mixed-cp))
               (false? (sm/verify-checkpoint-qc? pinned-qc-state mixed-cp))
               (false? (sm/verify-checkpoint-qc? qc-state (update-in hyb-cp [:checkpoint-qc 0 :mldsa65-sig] flip-first-hex)))
               (false? (sm/verify-checkpoint-qc? qc-state (update-in hyb-cp [:notarization-proofs 0 :mldsa65-sig] flip-first-hex)))
               (false? (sm/verify-checkpoint-qc? (assoc qc-state :hybrid-bft-max-message-size 16000) hyb-cp))
               (false? (sm/verify-checkpoint-qc? (assoc qc-state :hybrid-bft-max-message-size 1024) hyb-cp))
               (false? (streamlet/valid-block-proposal? pinned-live {:block v1-block :sender (:spki-pub v1)}))
               (false? (streamlet/valid-block-proposal? pinned-live {:block crqc-block :sender (:spki-pub v1)}))
               (true? (streamlet/valid-block-proposal? pinned-live {:block hyb-block :sender (:spki-pub v1)}))
               (empty? (get-in (streamlet/accumulate-vote pinned-live v1-vote (:pub-bytes v1) 1) [:block-votes b-hash-hyb]))
               (empty? (get-in (streamlet/accumulate-vote pinned-live crqc-vote (:pub-bytes v1) 1) [:block-votes b-hash-hyb]))
               (contains? (:notarized-blocks (streamlet/accumulate-vote pinned-live hyb-vote (:pub-bytes v1) 1)) b-hash-hyb)
               (false? (:valid? (streamlet/verify-ancestor-quorum pinned-live {:block hyb-block :votes {(:spki-pub v1) v1-vote}})))
               (false? (:valid? (streamlet/verify-ancestor-quorum pinned-live {:block hyb-block :votes {(:spki-pub v1) crqc-vote}})))
               (true? (:valid? (streamlet/verify-ancestor-quorum pinned-live {:block hyb-block :votes {(:spki-pub v1) hyb-vote}})))
               (empty? (get-in (:state (streamlet/handle-streamlet-event pinned-live {:type :receive-vote :sender (:spki-pub v1) :vote v1-vote})) [:block-votes b-hash-hyb]))
               (empty? (get-in (:state (streamlet/handle-streamlet-event pinned-live {:type :receive-vote :sender (:spki-pub v1) :vote crqc-vote})) [:block-votes b-hash-hyb]))))
      (is (contains? (get-in (:state (streamlet/handle-streamlet-event pinned-live {:type :receive-vote :sender (:spki-pub v1) :vote hyb-vote})) [:notarized-blocks]) b-hash-hyb))))

  (testing "Live DTLS 1.3 + X25519MLKEM768 diagnostics, Rule-4 persistence strip & Ed25519 CertVerify fail-closed"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-eng (dtls/create-engine (dtls/create-ssl-context (:cert c-cert) (:key c-cert)) true {:dtls-version :auto})
          s-eng (dtls/create-engine (dtls/create-ssl-context (:cert s-cert) (:key s-cert)) false {:dtls-version :auto})
          ok? (drive-dtls-pair c-eng s-eng)
          expected-group (if (dtls13/default-kem-provider) "X25519MLKEM768" "x25519")
          persisted-common (hub-pers/strip-sensitive-keys {:node-pubkey "aa" :connected? true :conn-diagnostics {:dtls_version "1.3" :dtls_group expected-group}})
          ed-priv #?(:clj (.getPrivate (.generateKeyPair (java.security.KeyPairGenerator/getInstance "Ed25519")))
                     :cljs (.-privateKey (.generateKeyPairSync (js/require "crypto") "ed25519")))]
      (is (and (true? ok?)
               (= "1.3" (dtls/negotiated-version c-eng))
               (= expected-group (dtls/negotiated-group c-eng))
               (nil? (:conn-diagnostics persisted-common))
               (nil? (:connected? persisted-common))
               (nil? (dtls13/sign-certificate-verify ed-priv true (b/sha256-bytes (b/utf8->bytes "ed25519-negative-probe"))))))
      #?(:clj
         (let [fake-node {:state-atom (atom {:dtls/engine c-eng})}
               light-diag (light-shell/conn-diagnostics-summary {:phase :open :generation 1 :node fake-node})
               mesh-diag (shell-mesh/mesh-conn-diagnostics-summary {"peer-a" {:phase :open :generation 1 :ok? true :node fake-node}} {})]
           (is (and (= "1.3" (:dtls_version light-diag))
                    (= expected-group (:dtls_group light-diag))
                    (= "1.3" (get-in mesh-diag [:peers "peer-a" :dtls_version]))
                    (= expected-group (get-in mesh-diag [:peers "peer-a" :dtls_group]))
                    (= 1 (:dtls13_peers mesh-diag))))
           (is (= (if (= expected-group "X25519MLKEM768") 1 0) (:dtls13_pqc_peers mesh-diag))))))))
