(ns bitecho.d89-browser-yubikey-mldsa65-upgrade-test
  "FEAT-BROWSER-YUBIKEY-MLDSA65-UPGRADE (Strict TDD Rules 1, 2, 4, 5):
   - Pure Sans-IO deterministic PRF-backed v0 -> ML-DSA-65 rotation bundle construction
     supporting BOTH raw Ed25519 privkey bytes AND async `IAsyncKeyProvider` precomputed
     signatures (`:prev-sig-bytes`).
   - Explicit fail-closed error guards (`:identity-not-unlocked`, `:yubikey-prf-required`,
     `:epoch-not-synced`, `:prf-output-missing`) with counted `:diagnose` effects and zero
     raw `null.length` crashes.
   - Browser shell `BitechoLightNode.rotatePrincipal` + `BitechoBrowser.rotatePrincipal`
     wiring, live in-memory ML-DSA-65 signer state (NEVER persisted to localStorage/IndexedDB),
     and `/app/` (`resources/public/index.html` + `resources/public/chat.js`) 1-click UI."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]])
            #?(:clj [clojure.java.io :as io])
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [goog.object :as gobj])
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.shell.browser :as browser]
            [bitecho.webauthn :as webauthn]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-bytes-32
  (gen/fmap (fn [bs]
              #?(:clj (byte-array bs)
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector (gen/choose 0 255) 32)))

(deftest prop-prf-mldsa65-rotation-bundle-deterministic-and-dual-verified
  (testing "Generative (Rule 1): deterministic PRF-backed ML-DSA-65 rotation bundle succeeds for both raw Ed25519 privkey bytes and async IAsyncKeyProvider precomputed prev-sig, verifies fail-closed, and builds a valid :principal-rotate envelope"
    (let [res (tc/quick-check
               12
               (prop/for-all [ed-seed gen-bytes-32
                              prf-out gen-bytes-32
                              epoch (gen/choose 1 500000)]
                             (let [ed-kp (crypto/pure-ed25519-keypair ed-seed)
                                   ed-spki-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
                                   ed-raw-hex (kp/normalize-pubkey-hex ed-spki-hex)
                                   prf-derived (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out})
                                   ;; Path A: Raw Ed25519 privkey bytes (e.g., YubiKey userHandle/PRF seed unlock)
                                   b-raw (kp/build-prf-mldsa65-rotation-bundle
                                          {:ed25519-pubkey-hex ed-spki-hex
                                           :ed25519-privkey-bytes (:private ed-kp)
                                           :prf-derived prf-derived
                                           :yubikey-unlocked? true
                                           :keystore-tier :ephemeral-memory
                                           :epoch epoch})
                                   ;; Path B: Async IAsyncKeyProvider (:webauthn-prf-non-extractable) with 64-char raw hex + precomputed prev-sig
                                   rot-msg (principal/rotation-signing-bytes ed-spki-hex (:principal-id prf-derived) epoch)
                                   prev-sig (crypto/sign (:private ed-kp) rot-msg)
                                   b-async (kp/build-prf-mldsa65-rotation-bundle
                                            {:ed25519-pubkey-hex ed-raw-hex
                                             :prev-sig-bytes prev-sig
                                             :prf-derived prf-derived
                                             :keystore-tier :webauthn-prf-non-extractable
                                             :epoch epoch})
                                   ver-raw (when (:ok? b-raw) (principal/verify-rotation-record (:record b-raw)))
                                   ver-async (when (:ok? b-async) (principal/verify-rotation-record (:record b-async)))
                                   tampered (when (:ok? b-raw)
                                              (principal/verify-rotation-record
                                               (update (:record b-raw) :epoch inc)))
                                   reg-res (when (:ok? b-raw)
                                             (principal/apply-rotation-binding
                                              (principal/init-rotation-registry)
                                              (:record b-raw)))
                                   env-res (when (:ok? b-raw)
                                             (hub-dispatch/build-principal-rotate-envelope
                                              ed-spki-hex (:private ed-kp) "devnet.bitecho.org" (:record b-raw)
                                              {:mldsa65-signer {:signer-alg :mldsa65
                                                                :signer-pk (or (:public-key b-raw) (basalt/hex->bytes (:mldsa65-pk-hex b-raw)))
                                                                :signer-sk (:private-key b-raw)
                                                                :principal-id (:principal-id b-raw)}}))
                                   env (:envelope env-res)]
                               (and (true? (:ok? prf-derived))
                                    (true? (:ok? b-raw))
                                    (true? (:ok? b-async))
                                    (str/starts-with? (:principal-id b-raw) "echp1")
                                    (true? (:ok? (bech32m/bech32m->principal (:principal-id b-raw))))
                                    (= (:principal-id prf-derived) (:principal-id b-raw))
                                    (= (:principal-id b-raw) (:principal-id b-async))
                                    (= ed-spki-hex (:prev-principal-id b-raw))
                                    (= ed-spki-hex (:prev-principal-id b-async))
                                    (= "mldsa65" (:sig-alg b-raw))
                                    (= "mldsa65" (:sig-alg b-async))
                                    (= (:pk-hex prf-derived) (:mldsa65-pk-hex b-raw))
                                    (= (long epoch) (:epoch b-raw))
                                    (true? (:ok? ver-raw))
                                    (true? (:ok? ver-async))
                                    (false? (:ok? tampered))
                                    (true? (:ok? reg-res))
                                    (= (:principal-id b-raw)
                                       (get-in reg-res [:registry :prev->new ed-spki-hex :v1-id]))
                                    (true? (:ok? env-res))
                                    (= 2 (:v env))
                                    (= :principal-rotate (get-in env [:body :payload :event :type]))
                                    (map? (:proof env))
                                    (some? (get-in env [:proof :sig]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest test-prf-mldsa65-rotation-fail-closed-guards
  (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "d89-guard-ed-seed"))
        ed-kp (crypto/pure-ed25519-keypair ed-seed)
        ed-spki-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        prf-out (crypto/sha256 (fressian/utf8->bytes "d89-guard-prf-out"))
        prf-derived (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out})]
    (testing "Locked / nil privkey fails closed with :identity-not-unlocked (zero raw null.length exceptions)"
      (let [r1 (kp/validate-browser-mldsa65-rotation-preconditions
                {:ed25519-pubkey-hex ed-spki-hex
                 :ed25519-privkey-bytes nil
                 :async-signer? false
                 :keystore-tier :webauthn-locked
                 :yubikey-unlocked? false
                 :epoch 42})
            r2 (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-spki-hex
                 :ed25519-privkey-bytes nil
                 :mldsa65-seed-bytes prf-out
                 :epoch 42})
            r3 (kp/build-prf-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex nil
                 :ed25519-privkey-bytes nil
                 :prf-derived prf-derived
                 :epoch 42})]
        (is (false? (:ok? r1)))
        (is (= :identity-not-unlocked (:error r1)))
        (is (= :identity-not-unlocked (get-in r1 [:diagnose :reason])))
        (is (false? (:ok? r2)))
        (is (= :identity-not-unlocked (:error r2)))
        (is (= :identity-not-unlocked (get-in r2 [:diagnose :reason])))
        (is (false? (:ok? r3)))
        (is (= :identity-not-unlocked (:error r3)))))

    (testing "Ephemeral WebCrypto / non-YubiKey session fails closed with :yubikey-prf-required (closes BROWSER-WEBCRYPTO-EPHEMERAL-GAP)"
      (doseq [opts [{:ed25519-pubkey-hex ed-spki-hex
                     :ed25519-privkey-bytes nil
                     :async-signer? true
                     :keystore-tier :webcrypto-non-extractable
                     :yubikey-unlocked? false
                     :epoch 42}
                    {:ed25519-pubkey-hex ed-spki-hex
                     :ed25519-privkey-bytes (:private ed-kp)
                     :async-signer? false
                     :keystore-tier :ephemeral-memory
                     :yubikey-unlocked? false
                     :epoch 42}]]
        (let [r (kp/validate-browser-mldsa65-rotation-preconditions opts)]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :yubikey-prf-required (:error r)))
          (is (= :yubikey-prf-required (get-in r [:diagnose :reason])))
          (is (string? (:message r))))))

    (testing "Unsynced epoch (<= 0 or nil) fails closed with :epoch-not-synced"
      (doseq [bad-epoch [nil 0 -5]]
        (let [r (kp/validate-browser-mldsa65-rotation-preconditions
                 {:ed25519-pubkey-hex ed-spki-hex
                  :ed25519-privkey-bytes (:private ed-kp)
                  :keystore-tier :ephemeral-memory
                  :yubikey-unlocked? true
                  :epoch bad-epoch})]
          (is (false? (:ok? r)))
          (is (= :epoch-not-synced (:error r)))
          (is (= :epoch-not-synced (get-in r [:diagnose :reason]))))))

    (testing "Missing or failed PRF derivation fails closed with :prf-output-missing"
      (doseq [bad-prf [nil {:ok? false :error :prf-output-missing} {}]]
        (let [r (kp/build-prf-mldsa65-rotation-bundle
                 {:ed25519-pubkey-hex ed-spki-hex
                  :ed25519-privkey-bytes (:private ed-kp)
                  :prf-derived bad-prf
                  :yubikey-unlocked? true
                  :epoch 10})]
          (is (false? (:ok? r)))
          (is (= :prf-output-missing (:error r)))
          (is (= :prf-output-missing (get-in r [:diagnose :reason]))))))

    (testing "Tampered async :prev-sig-bytes is rejected fail-closed by verify-rotation-record"
      (let [bad-sig #?(:clj (byte-array 64) :cljs (js/Uint8Array. 64))
            r (kp/build-prf-mldsa65-rotation-bundle
               {:ed25519-pubkey-hex ed-spki-hex
                :prev-sig-bytes bad-sig
                :prf-derived prf-derived
                :keystore-tier :webauthn-prf-non-extractable
                :epoch 15})]
        (is (false? (:ok? r)))
        (is (= :rotation-prev-proof-invalid (:error r)))))))

(deftest test-browser-persistence-never-stores-mldsa65-private-keys
  (testing "sanitize-state-for-persistence retains public :principal-id & :sig-alg but strips :live-mldsa65 and all private keys"
    (let [prf-out (crypto/sha256 (fressian/utf8->bytes "d89-persist-prf"))
          derived (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out})
          node-state {:keypair {:public-key (crypto/sha256 (fressian/utf8->bytes "pub"))
                                :private-key (crypto/sha256 (fressian/utf8->bytes "priv"))}
                      :live-mldsa65 {:principal-id (:principal-id derived)
                                     :sig-alg "mldsa65"
                                     :mldsa65-pk-hex (:pk-hex derived)
                                     :mldsa65-privkey-bytes (:private-key derived)}
                      :light-state {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                    :principal-id (:principal-id derived)
                                    :sig-alg "mldsa65"
                                    :current-epoch 123}}
          sanitized (browser/sanitize-state-for-persistence node-state)]
      (is (= (:principal-id derived) (get-in sanitized [:light-state :principal-id])))
      (is (= "mldsa65" (get-in sanitized [:light-state :sig-alg])))
      (is (nil? (:live-mldsa65 sanitized)))
      (is (nil? (:keypair sanitized)))
      (is (nil? (get-in sanitized [:light-state :mldsa65-privkey-bytes])))
      (is (nil? (get-in sanitized [:light-state :mldsa65-seed-hex]))))))

#?(:cljs
   (deftest test-browser-rotate-principal-runtime-and-fail-closed
     (async done
            (let [ln (gobj/get js/globalThis "BitechoLightNode")
                  bb (gobj/get js/globalThis "BitechoBrowser")]
              (is (fn? (gobj/get ln "rotatePrincipal")) "BitechoLightNode.rotatePrincipal must be exported")
              (is (fn? (gobj/get bb "rotatePrincipal")) "BitechoBrowser.rotatePrincipal must be exported")
              (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "d89-cljs-ed-seed"))
                    ed-kp (crypto/pure-ed25519-keypair ed-seed)
                    ed-spki-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
                    prf-out (crypto/sha256 (fressian/utf8->bytes "d89-cljs-prf-out"))
                    expected-prf (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out})
                    na (atom {:keypair nil
                              :webauthn {:credential-id "cred-locked"}
                              :active-channels {}
                              :mesh-conns {:peers {}}
                              :light-state {:pubkey ed-spki-hex
                                            :subnet-id "devnet.bitecho.org"
                                            :current-epoch 77
                                            :diagnostics {}}})]
                ;; 1. Locked identity -> fail closed with :identity-not-unlocked, zero crash
                (-> (browser-main/rotate-principal! #js {:nodeAtom na :prfAssertion {:prfOutput prf-out}})
                    (.then (fn [res-locked]
                             (is (false? (gobj/get res-locked "ok")))
                             (is (= "identity-not-unlocked" (gobj/get res-locked "error")))
                             (is (pos? (long (get-in @na [:light-state :diagnostics :identity-not-unlocked] 0))))
                             ;; 2. Ephemeral WebCrypto without YubiKey -> fail closed with :yubikey-prf-required
                             (swap! na assoc
                                    :key-provider (kp/make-memory-key-provider ed-seed :webcrypto-non-extractable)
                                    :keystore-security-tier :webcrypto-non-extractable
                                    :webauthn {})
                             (browser-main/rotate-principal! #js {:nodeAtom na :prfAssertion {:prfOutput prf-out}})))
                    (.then (fn [res-webcrypto]
                             (is (false? (gobj/get res-webcrypto "ok")))
                             (is (= "yubikey-prf-required" (gobj/get res-webcrypto "error")))
                             (is (pos? (long (get-in @na [:light-state :diagnostics :yubikey-prf-required] 0))))
                             ;; 3. YubiKey unlocked but epoch = 0 -> fail closed with :epoch-not-synced
                             (swap! na assoc
                                    :key-provider nil
                                    :keystore-security-tier nil
                                    :keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                                    :webauthn {:hardware-unlocked? true :recovery-source :user-handle})
                             (swap! na assoc-in [:light-state :current-epoch] 0)
                             (browser-main/rotate-principal! #js {:nodeAtom na :prfAssertion {:prfOutput prf-out}})))
                    (.then (fn [res-epoch0]
                             (is (false? (gobj/get res-epoch0 "ok")))
                             (is (= "epoch-not-synced" (gobj/get res-epoch0 "error")))
                             ;; 4. YubiKey unlocked + synced epoch -> succeeds, honest mesh_submitted=false offline
                             (swap! na assoc-in [:light-state :current-epoch] 77)
                             (browser-main/rotate-principal! #js {:nodeAtom na :prfAssertion {:prfOutput prf-out}})))
                    (.then (fn [res-ok]
                             (is (true? (gobj/get res-ok "ok")) (js/JSON.stringify res-ok))
                             (is (= (:principal-id expected-prf) (gobj/get res-ok "principal_id")))
                             (is (= ed-spki-hex (gobj/get res-ok "prev_principal_id")))
                             (is (= "mldsa65" (gobj/get res-ok "sig_alg")))
                             (is (= 77 (gobj/get res-ok "epoch")))
                             (is (false? (gobj/get res-ok "mesh_submitted")))
                             (is (= (:principal-id expected-prf) (get-in @na [:light-state :principal-id])))
                             (is (= "mldsa65" (get-in @na [:light-state :sig-alg])))
                             (is (some? (get-in @na [:live-mldsa65 :mldsa65-privkey-bytes])))
                             ;; Verify status projection surfaces principal_id & sig_alg
                             (let [st-js (browser-main/get-status na)]
                               (is (= (:principal-id expected-prf) (gobj/get st-js "principal_id")))
                               (is (= "mldsa65" (gobj/get st-js "sig_alg"))))
                             ;; 5. Async IAsyncKeyProvider (:webauthn-prf-non-extractable, raw private-key = nil!)
                             (let [na-async (atom {:keypair {:public-key (:public ed-kp) :private-key nil}
                                                   :key-provider (kp/make-memory-key-provider ed-seed :webauthn-prf-non-extractable)
                                                   :webauthn {:prf-active? true :credential-id "cred-prf-1"}
                                                   :active-channels {}
                                                   :mesh-conns {:peers {}}
                                                   :light-state {:pubkey ed-spki-hex
                                                                 :subnet-id "devnet.bitecho.org"
                                                                 :finalized-epoch 286797
                                                                 :diagnostics {}}})]
                               (browser-main/rotate-principal! #js {:nodeAtom na-async :prfAssertion {:prfOutput prf-out}}))))
                    (.then (fn [res-async]
                             (is (true? (gobj/get res-async "ok")) (js/JSON.stringify res-async))
                             (is (= (:principal-id expected-prf) (gobj/get res-async "principal_id")))
                             (is (= "mldsa65" (gobj/get res-async "sig_alg")))
                             (is (= 286797 (gobj/get res-async "epoch")))
                             (done)))
                    (.catch (fn [err]
                              (is false (str "Unexpected rejection: " err))
                              (done)))))))))

#?(:clj
   (deftest test-app-ui-mldsa65-upgrade-wiring-and-strict-csp
     (let [html (slurp (io/file "resources/public/index.html"))
           js (slurp (io/file "resources/public/chat.js"))]
       (testing "Strict CSP: zero inline <script> blocks in resources/public/index.html"
         (is (not (re-find #"<script(?![^>]*\bsrc=)[^>]*>" html))))
       (testing "resources/public/index.html exposes Upgrade to ML-DSA-65 button and PQC status badge"
         (is (str/includes? html "btn-yk-upgrade-mldsa65"))
         (is (str/includes? html "pqc-sig-alg-badge"))
         (is (str/includes? html "anchor-principal-id")))
       (testing "resources/public/chat.js wires rotatePrincipal with progress, receipt, and fail-closed error handling"
         (is (str/includes? js "btn-yk-upgrade-mldsa65"))
         (is (str/includes? js "rotatePrincipal"))
         (is (str/includes? js "mesh_submitted"))
         (is (str/includes? js "pqc-sig-alg-badge")))
       (testing "lumen-0174: chat.js handles hardware-locked/unlocked? and labels FIDO MDS separately from unlock"
         (is (str/includes? js "dash[\"hardware-locked\"]"))
         (is (str/includes? js "FIDO MDS: ")))
       (testing "lumen-0174: browser_main.cljs uses kp/security-tier lock check and hydrates ML-DSA-65 on unlock"
         (let [bmain (slurp (io/file "src/bitecho/browser_main.cljs"))]
           (is (str/includes? bmain "(defn browser-hardware-locked?"))
           (is (str/includes? bmain "(hydrate-browser-live-mldsa65! na)"))
           (is (str/includes? bmain ":hardware-locked? hw-locked?"))
           (is (str/includes? bmain ":unlocked? (not hw-locked?)")))))))

(deftest test-anchor-dashboard-view-hardware-lock-symmetry-prop
  (testing "lumen-0174: anchor-dashboard-view projects consistent :hardware-locked?, :hardware-locked, and :unlocked?"
    (let [res (tc/quick-check
               30
               (prop/for-all [explicit-lock? (gen/elements [nil true false])
                              has-priv? gen/boolean
                              seed gen-bytes-32]
                             (let [kp-map (crypto/pure-ed25519-keypair seed)
                                   pub-hex (str/lower-case (basalt/bytes->hex (:public kp-map)))
                                   st (cond-> {:anchor-pubkey pub-hex
                                               :key-mode :yubikey-discoverable}
                                        has-priv? (assoc :privkey-bytes (:private kp-map))
                                        (some? explicit-lock?) (assoc :hardware-locked? explicit-lock?))
                                   expected-locked? (if (some? explicit-lock?)
                                                      (boolean explicit-lock?)
                                                      (not has-priv?))
                                   view (hub-fed/anchor-dashboard-view st)]
                               (and (= expected-locked? (:hardware-locked? view))
                                    (= expected-locked? (:hardware-locked view))
                                    (= (not expected-locked?) (:unlocked? view))
                                    (= expected-locked? (get-in view [:identity :hardware-locked?]))
                                    (= expected-locked? (get-in view [:identity :hardware-locked]))
                                    (= (not expected-locked?) (get-in view [:identity :unlocked?]))))))]
      (is (true? (:pass? res)) (pr-str res)))))

#?(:cljs
   (deftest test-browser-anchor-ui-tier-lock-and-live-mldsa65-projection
     (testing "lumen-0174: non-extractable PRF unlock reports unlocked + hybrid_broadcast_pqc without forging on-chain principal_id or breaking ctl transfer"
       (let [ed-seed (js/Uint8Array. (clj->js (range 11 43)))
             ed-kp (crypto/pure-ed25519-keypair ed-seed)
             ed-spki-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
             dest-kp (crypto/pure-ed25519-keypair (js/Uint8Array. (clj->js (range 51 83))))
             dest-spki-hex (str/lower-case (basalt/bytes->hex (:public dest-kp)))
             locked-node {:keypair {:public-key (:public ed-kp) :private-key nil}
                          :active-channels {}
                          :mesh-conns {:peers {}}
                          :light-state {:pubkey ed-spki-hex :subnet-id "devnet.bitecho.org" :diagnostics {}}}
             na-locked (atom locked-node)
             na-prf (atom {:keypair {:public-key (:public ed-kp) :private-key nil}
                           :key-provider (kp/make-memory-key-provider ed-seed :webauthn-prf-non-extractable)
                           :webauthn {:hardware-unlocked? true :prf-active? true}
                           :active-channels {}
                           :mesh-conns {:peers {}}
                           :light-state {:pubkey ed-spki-hex
                                         :subnet-id "devnet.bitecho.org"
                                         :account {:balance 1000 :spendable 1000 :seq 0 :deps []}
                                         :diagnostics {}}})]
         (is (true? (browser-main/browser-hardware-locked? @na-locked)))
         (is (true? (gobj/get (browser-main/get-status na-locked) "hardwareLocked")))
         (is (false? (browser-main/browser-hardware-locked? @na-prf)))
         (let [live (browser-main/hydrate-browser-live-mldsa65! na-prf)
               st-js (browser-main/get-status na-prf)
               sanitized (browser/sanitize-state-for-persistence @na-prf)
               tx-res (hub-dispatch/handle-command (:light-state @na-prf)
                                                   {"cmd" "transfer"
                                                    "recipient" dest-spki-hex
                                                    "amount" 10
                                                    "burn" 1}
                                                   (:private ed-kp))]
           (is (map? live))
           (is (false? (gobj/get st-js "hardwareLocked")))
           ;; Axiom 3262: status reports derived ML-DSA-65 signing principal & sig_alg while :light-state stays unmutated
           (is (= "mldsa65" (gobj/get st-js "sig_alg")))
           (is (true? (gobj/get st-js "hybrid_broadcast_pqc")))
           (is (string? (gobj/get st-js "principal_id")))
           (is (nil? (get-in @na-prf [:light-state :principal-id])))
           (is (nil? (get-in @na-prf [:light-state :sig-alg])))
           (is (nil? (:live-mldsa65 sanitized)))
           (is (true? (get-in tx-res [:response "ok"])) (pr-str (:response tx-res))))))))
