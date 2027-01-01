(ns bitecho.shell.browser-and-cli-ux-test
  "Canonical domain test suite: browser YubiKey ML-DSA-65 upgrade, directory HTTP parity, CLI onboarding, DX followups, and shared helpers."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.browser-cli :as browser-cli]
            #?(:cljs [bitecho.browser-main :as browser-main])
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as light-rt]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.storage.app-release :as app-rel]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.webauthn :as webauthn]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [datachannel.dtls :as dtls])
            #?(:cljs [goog.object :as gobj])))

;; =============================================================================
;; Section: d86_bip037_wave8_shared_helpers
;; =============================================================================

(deftest wave8-ordered-validator-candidates-test
  (testing "prioritizes home-set, sorts remainder deterministically, and rotates by cursor"
    (let [desc {:nodes {:node-c {:id :node-c :host "c"}
                        :node-a {:id :node-a :host "a"}
                        :node-b {:id :node-b :host "b"}}}]
      (is (and (= [] (light-rt/ordered-validator-candidates {} [] 0))
               (= [:node-a :node-b :node-c]
                  (mapv :node-id (light-rt/ordered-validator-candidates desc [] 0)))
               (= [:node-b :node-a :node-c]
                  (mapv :node-id (light-rt/ordered-validator-candidates desc ["node-b" {:node-id :unknown}] 0)))
               (= [:node-a :node-c :node-b]
                  (mapv :node-id (light-rt/ordered-validator-candidates desc [:node-b] 1)))
               (= [:node-b :node-a :node-c]
                  (mapv :node-id (light-rt/ordered-validator-candidates desc [:node-b] 3))))))))

(deftest wave8-validate-node-fingerprints-test
  (testing "accepts normalized SHA-256 DTLS fingerprints and rejects missing/malformed ones"
    (let [fp (apply str (interpose ":" (repeat 32 "aa")))]
      (is (and (nil? (ln-shared/validate-node-fingerprints {:nodes {:v1 {:fingerprint (str "sha-256: " fp)}}}))
               (= {:ok? false :error "bad-fingerprint"}
                  (ln-shared/validate-node-fingerprints {:nodes {:v1 {:fingerprint "not-a-fp"}}}))
               (= {:ok? false :error "bad-fingerprint"}
                  (ln-shared/validate-node-fingerprints {:nodes {:v1 {}}})))))))

(deftest wave8-build-reconnect-recovery-envelopes-test
  (testing "builds home-set + unacked replay envelopes when privkey is present and [] when nil"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public-key kp))
          sk (:private-key kp)
          st (assoc (hub-pers/init-light-state {:pubkey pk-hex} {:subnet-id "devnet.bitecho.org"
                                                                 :epoch 42})
                    :home-set [:v1 :v2]
                    :rendezvous-policy {:price 15}
                    :ice-creds {:ufrag "u1" :pwd "p1"})]
      (is (= [] (ln-shared/build-reconnect-recovery-envelopes st nil)))
      (let [envs (ln-shared/build-reconnect-recovery-envelopes st sk)]
        (is (and (= 2 (count envs))
                 (= #{:register-home-set} (set (map #(get-in % [:event :type]) envs)))
                 (= #{42 nil} (set (map #(get-in % [:event :epoch]) envs)))))))))

(deftest wave8-conn-diagnostics-summary-test
  (testing "aggregates conn fields and reads DTLS version/group"
    (let [conn {:phase :open
                :generation 3
                :dropped 2
                :ignored-stale 1
                :consecutive-send-failures 4
                :validator-id :ns1
                :validator-cursor 1
                :failover-count 2
                :diagnostics [{:t 1}]
                :last-diagnostic {:tag :test}
                :dtls-version "1.3"
                :dtls-group "X25519MLKEM768"}
          diag (ln-shared/conn-diagnostics-summary conn)]
      (is (and (= "open" (:phase diag))
               (= 3 (:generation diag))
               (= 2 (:dropped diag))
               (= 1 (:ignored_stale diag))
               (= 4 (:consecutive_send_failures diag))
               (= "ns1" (:validator_id diag))
               (= 1 (:diagnostics_buffered diag))
               (= {:tag :test} (:last_diagnostic diag))
               (= "1.3" (:dtls_version diag))
               (= "X25519MLKEM768" (:dtls_group diag))))
      #?(:clj
         (let [cert (dtls/generate-cert)
               ctx (dtls/create-ssl-context (:cert cert) (:key cert))
               eng (dtls/create-engine ctx true {:dtls-version :auto})
               eng-diag (ln-shared/conn-diagnostics-summary
                         {:phase :open
                          :node {:state-atom (atom {:dtls/engine eng})}}
                         (fn [e]
                           {:dtls-version (dtls/negotiated-version e)
                            :dtls-group (dtls/negotiated-group e)}))]
           (is (= (dtls/negotiated-version eng) (:dtls_version eng-diag)))
           (is (= (dtls/negotiated-group eng) (:dtls_group eng-diag))))))))

(deftest wave8-load-and-save-transport-floor-test
  (testing "cold boot, save, reload, and corrupt floor handling via injected io"
    (let [files (atom {})
          events (atom [])
          conn-atom (atom {:generation 5 :disco {}})
          io {:apply-conn-event! (fn [_ ev opts] (swap! events conj [ev opts]) :applied)
              :floor-file-path #(str % "/transport-floor.edn")
              :file-exists? #(contains? @files %)
              :read-utf8! #(get @files %)
              :write-utf8! #(swap! files assoc %1 %2)}]
      (ln-shared/load-transport-floor! conn-atom "/state" {:opt 1} io)
      (is (= [{:type :disco/floor-loaded :generation 5 :cold? true} {:opt 1}] (first @events)))
      (let [save-res (ln-shared/save-transport-floor! conn-atom "/state" io)]
        (is (true? (:ok? save-res)))
        (is (= "/state/transport-floor.edn" (:path save-res)))
        (ln-shared/load-transport-floor! conn-atom "/state" nil io)
        (is (= :disco/floor-loaded (:type (first (second @events)))))
        (is (= (edn/read-string (get @files "/state/transport-floor.edn"))
               (:snapshot (first (second @events))))))
      (swap! files assoc "/state/transport-floor.edn" "{:broken")
      (ln-shared/load-transport-floor! conn-atom "/state" nil io)
      (is (= {:corrupt true} (:snapshot (first (nth @events 2))))))))

(deftest wave8-artifact-helpers-test
  (testing "artifact URL normalization, effective domain verbs, cmd enrichment, and atomic --out handling"
    (is (and (nil? (ln-shared/artifact-endpoint-base-url "   "))
             (= "https://ns1.bitecho.org"
                (ln-shared/artifact-endpoint-base-url " https://ns1.bitecho.org/relay/v1/ "))
             (= "https://ns2.bitecho.org"
                (ln-shared/artifact-endpoint-base-url "https://ns2.bitecho.org/artifact/v1"))
             (= "artifact-put"
                (cli/effective-artifact-domain-verb "put" {"path" "docs/a.txt" "text" "hi"}))))
    (let [files {"payload.bin" "616263" "dac.json" "{\"ok\":true}"}
          seq-calls (atom [])
          io {:file-exists? #(contains? files %)
              :read-hex! #(get files %)
              :read-utf8! #(get files %)
              :fetch-relay-pointer-seq (fn [r p] (swap! seq-calls conj [r p]) 7)}
          enriched (cli/enrich-artifact-cmd-map
                    "put"
                    {"cmd" "put" "path" "docs/a.txt" "file" "payload.bin"
                     "dac_file" "dac.json" "revocation_file" "missing.json"}
                    "https://ns1.bitecho.org/relay/v1"
                    io)]
      (is (and (= "616263" (get enriched "hex"))
               (= "616263" (get enriched "data_hex"))
               (= "{\"ok\":true}" (get enriched "dac"))
               (= "" (get enriched "revocation"))
               (= 7 (get enriched "min_remote_seq"))))
      (is (= [["https://ns1.bitecho.org/relay/v1" "docs/a.txt"]] @seq-calls)))
    (let [raw (fressian/utf8->bytes "hello-wave8")
          cid (crypto/sha256-hex raw)
          hex (fressian/bytes->hex raw)
          written (atom nil)
          sa (atom {})
          io {:write-bytes-atomic! (fn [p bs] (reset! written [p (fressian/bytes->hex bs)]))}
          ok-res (ln-shared/maybe-write-artifact-out-file!
                  "get"
                  {"cmd" "get" "path" "docs/a.txt" "out_file" "/tmp/out.bin"}
                  {"ok" true "cid" cid "hex" hex "path" "docs/a.txt"}
                  sa
                  io)
          bad-res (ln-shared/maybe-write-artifact-out-file!
                   "get"
                   {"cmd" "get" "path" "docs/a.txt" "out_file" "/tmp/out.bin"}
                   {"ok" true "cid" "0000000000000000000000000000000000000000000000000000000000000000" "hex" hex}
                   sa
                   io)
          pass-res (ln-shared/maybe-write-artifact-out-file!
                    "artifact-list"
                    {"cmd" "artifact-list"}
                    {"ok" true}
                    sa
                    io)]
      (is (and (true? (:applied? ok-res))
               (true? (:ok? ok-res))
               (= ["/tmp/out.bin" hex] @written)
               (true? (:applied? bad-res))
               (false? (:ok? bad-res))
               (= "artifact-out-write-failed" (hub-common/fx-reply bad-res "error"))
               (= 1 (get-in @sa [:diagnostics :artifact-out-write-failed]))))
      (is (false? (:applied? pass-res))))))

;; =============================================================================
;; Section: d89_browser_yubikey_mldsa65_upgrade
;; =============================================================================

(def ^:private gen-bytes-32
  (gen/fmap (fn [bs]
              #?(:clj (byte-array bs)
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector (gen/choose 0 255) 32)))

(defspec ^{:doc "Generative (Rule 1): deterministic PRF-backed ML-DSA-65 rotation bundle succeeds for both raw Ed25519 privkey bytes and async IAsyncKeyProvider precomputed prev-sig, verifies fail-closed, and builds a valid :principal-rotate envelope"}
  prop-prf-mldsa65-rotation-bundle-deterministic-and-dual-verified
  12
  (prop/for-all [ed-seed gen-bytes-32
                 prf-out gen-bytes-32
                 epoch (gen/choose 1 500000)]
                (let [ed-kp (crypto/pure-ed25519-keypair ed-seed)
                      ed-spki-hex (basalt/bytes->hex (:public ed-kp))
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
                       (some? (get-in env [:proof :sig]))))))

(deftest test-prf-mldsa65-rotation-fail-closed-guards
  (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "d89-guard-ed-seed"))
        ed-kp (crypto/pure-ed25519-keypair ed-seed)
        ed-spki-hex (basalt/bytes->hex (:public ed-kp))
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
        (is (and (false? (:ok? r1))
                 (= :identity-not-unlocked (:error r1))
                 (= :identity-not-unlocked (get-in r1 [:diagnose :reason]))
                 (false? (:ok? r2))
                 (= :identity-not-unlocked (:error r2))
                 (= :identity-not-unlocked (get-in r2 [:diagnose :reason]))
                 (false? (:ok? r3))))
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
          (is (and (false? (:ok? r)) (pr-str r)
                   (= :yubikey-prf-required (:error r))
                   (= :yubikey-prf-required (get-in r [:diagnose :reason]))))
          (is (string? (:message r))))))

    (testing "Unsynced epoch (<= 0 or nil) fails closed with :epoch-not-synced"
      (doseq [bad-epoch [nil 0 -5]]
        (let [r (kp/validate-browser-mldsa65-rotation-preconditions
                 {:ed25519-pubkey-hex ed-spki-hex
                  :ed25519-privkey-bytes (:private ed-kp)
                  :keystore-tier :ephemeral-memory
                  :yubikey-unlocked? true
                  :epoch bad-epoch})]
          (is (and (false? (:ok? r))
                   (= :epoch-not-synced (:error r))
                   (= :epoch-not-synced (get-in r [:diagnose :reason])))))))

    (testing "Missing or failed PRF derivation fails closed with :prf-output-missing"
      (doseq [bad-prf [nil {:ok? false :error :prf-output-missing} {}]]
        (let [r (kp/build-prf-mldsa65-rotation-bundle
                 {:ed25519-pubkey-hex ed-spki-hex
                  :ed25519-privkey-bytes (:private ed-kp)
                  :prf-derived bad-prf
                  :yubikey-unlocked? true
                  :epoch 10})]
          (is (and (false? (:ok? r))
                   (= :prf-output-missing (:error r))
                   (= :prf-output-missing (get-in r [:diagnose :reason])))))))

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
      (is (and (= (:principal-id derived) (get-in sanitized [:light-state :principal-id]))
               (= "mldsa65" (get-in sanitized [:light-state :sig-alg]))
               (nil? (:live-mldsa65 sanitized))
               (nil? (:keypair sanitized))
               (nil? (get-in sanitized [:light-state :mldsa65-privkey-bytes]))))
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
                    ed-spki-hex (basalt/bytes->hex (:public ed-kp))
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
                             (is (and (false? (gobj/get res-locked "ok"))
                                      (= "identity-not-unlocked" (gobj/get res-locked "error"))
                                      (pos? (long (get-in @na [:light-state :diagnostics :identity-not-unlocked] 0)))))
                             ;; 2. Ephemeral WebCrypto without YubiKey -> fail closed with :yubikey-prf-required
                             (swap! na assoc
                                    :key-provider (kp/make-memory-key-provider ed-seed :webcrypto-non-extractable)
                                    :keystore-security-tier :webcrypto-non-extractable
                                    :webauthn {})
                             (browser-main/rotate-principal! #js {:nodeAtom na :prfAssertion {:prfOutput prf-out}})))
                    (.then (fn [res-webcrypto]
                             (is (and (false? (gobj/get res-webcrypto "ok"))
                                      (= "yubikey-prf-required" (gobj/get res-webcrypto "error"))
                                      (pos? (long (get-in @na [:light-state :diagnostics :yubikey-prf-required] 0)))))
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
                             (is (and (= (:principal-id expected-prf) (gobj/get res-ok "principal_id"))
                                      (= ed-spki-hex (gobj/get res-ok "prev_principal_id"))
                                      (= "mldsa65" (gobj/get res-ok "sig_alg"))
                                      (= 77 (gobj/get res-ok "epoch"))
                                      (false? (gobj/get res-ok "mesh_submitted"))
                                      (= (:principal-id expected-prf) (get-in @na [:light-state :principal-id]))
                                      (= "mldsa65" (get-in @na [:light-state :sig-alg]))
                                      (some? (get-in @na [:live-mldsa65 :mldsa65-privkey-bytes]))))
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
                             (is (and (= (:principal-id expected-prf) (gobj/get res-async "principal_id"))
                                      (= "mldsa65" (gobj/get res-async "sig_alg"))
                                      (= 286797 (gobj/get res-async "epoch"))))
                             (done)))
                    (.catch (fn [err]
                              (is false (str "Unexpected rejection: " err))
                              (done)))))))))

;; Static source-slurp audit retired in Wave 9B.

(defspec ^{:doc "lumen-0174: anchor-dashboard-view projects consistent :hardware-locked?, :hardware-locked, and :unlocked?"}
  test-anchor-dashboard-view-hardware-lock-symmetry-prop
  30
  (prop/for-all [explicit-lock? (gen/elements [nil true false])
                 has-priv? gen/boolean
                 seed gen-bytes-32]
                (let [kp-map (crypto/pure-ed25519-keypair seed)
                      pub-hex (basalt/bytes->hex (:public kp-map))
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
                       (= (not expected-locked?) (get-in view [:identity :unlocked?]))))))

#?(:cljs
   (deftest test-browser-anchor-ui-tier-lock-and-live-mldsa65-projection
     (testing "lumen-0174: non-extractable PRF unlock reports unlocked + hybrid_broadcast_pqc without forging on-chain principal_id or breaking ctl transfer"
       (let [ed-seed (js/Uint8Array. (clj->js (range 11 43)))
             ed-kp (crypto/pure-ed25519-keypair ed-seed)
             ed-spki-hex (basalt/bytes->hex (:public ed-kp))
             dest-kp (crypto/pure-ed25519-keypair (js/Uint8Array. (clj->js (range 51 83))))
             dest-spki-hex (basalt/bytes->hex (:public dest-kp))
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
         (is (and (true? (browser-main/browser-hardware-locked? @na-locked))
                  (true? (gobj/get (browser-main/get-status na-locked) "hardwareLocked"))
                  (false? (browser-main/browser-hardware-locked? @na-prf))))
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
           (is (and (= "mldsa65" (gobj/get st-js "sig_alg"))
                    (true? (gobj/get st-js "hybrid_broadcast_pqc"))
                    (string? (gobj/get st-js "principal_id"))
                    (nil? (get-in @na-prf [:light-state :principal-id]))
                    (nil? (get-in @na-prf [:light-state :sig-alg]))
                    (nil? (:live-mldsa65 sanitized))))
           (is (true? (hub-common/fx-reply tx-res "ok")) (pr-str (hub-common/fx-reply tx-res))))))))

;; =============================================================================
;; Section: d89_prism_dx_cli_followups
;; =============================================================================

(defn- make-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (fressian/bytes->hex (:public kp))]
    {:pubkey-hex pk :pubkey pk :privkey-bytes (:private kp)}))

(def ^:private gen-relay-host
  (gen/elements ["ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org" "relay-a.example.org" "relay-b.example.org"]))

(def ^:private gen-relay-suffix
  (gen/elements ["" "/" "/relay/v1" "/relay/v1/"]))

(def ^:private gen-relay-url-str
  (gen/fmap (fn [[host suffix]] (str "https://" host suffix))
            (gen/tuple gen-relay-host gen-relay-suffix)))

(deftest prop-relay-urls-without-relay-url-fallback-test
  (testing "Generative (Rule 1): --relay-urls without --relay-url falls back to first URL across parse-args, resolve-effective-relay-url, and connect-validators!"
    (let [id (make-id "d89-relay-urls-test")
          res (tc/quick-check
               40
               (prop/for-all [urls (gen/vector gen-relay-url-str 1 3)
                              pre-verb? gen/boolean
                              env-url (gen/one-of [(gen/return nil) (gen/return "https://env-fallback.example.org")])]
                             (let [csv (str/join "," urls)
                                   argv (if pre-verb?
                                          ["--state-dir" "/tmp/ln-test" "--relay-urls" csv "serve"]
                                          ["serve" "--state-dir" "/tmp/ln-test" "--relay-urls" csv])
                                   parsed (args/parse-light-node-args
                                           argv
                                           {:default-state-dir "/tmp/ln-test"
                                            :getenv (fn [k] (when (= k "BITECHO_RELAY_URL") env-url))})
                                   expected-first (light-rt/resolve-effective-relay-url
                                                   {:relay-url (first urls)} {} nil)
                                   rt-resolved (light-rt/resolve-effective-relay-url
                                                {:relay-urls urls} {} env-url)
                                   conn-box (atom nil)
                                   _ (ln-shared/connect-validators!
                                      id
                                      {:nodes [{:node-id :v1 :host "127.0.0.1" :port 5010}]}
                                      (select-keys parsed [:relay-url :relay-urls])
                                      {:make-relay-send-fn (fn [u _opts] (fn [_ _cb] {:url u}))}
                                      #(reset! conn-box %))
                                   conn @conn-box]
                               (and (= :serve (:mode parsed))
                                    (= "serve" (:verb parsed))
                                    (= expected-first (:relay-url parsed))
                                    (= (count urls) (count (:relay-urls parsed)))
                                    (= expected-first (first (:relay-urls parsed)))
                                    (= expected-first rt-resolved)
                                    (true? (:ok? conn))
                                    (= :http-relay (:transport conn))
                                    (= :http-relay (:validator-id conn))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "Explicit --relay-url always takes precedence over --relay-urls when both are supplied"
    (let [parsed (args/parse-light-node-args
                  ["serve" "--state-dir" "/tmp/ln-test"
                   "--relay-url" "https://ns3.bitecho.org/relay/v1"
                   "--relay-urls" "https://ns1.bitecho.org,https://ns2.bitecho.org"]
                  {:default-state-dir "/tmp/ln-test"})]
      (is (= "https://ns3.bitecho.org" (:relay-url parsed)))
      (is (= ["https://ns1.bitecho.org" "https://ns2.bitecho.org"] (:relay-urls parsed)))))

  (testing "L1: --relay-urls rejects invalid schemes/garbage tokens and picks first valid http(s) URL"
    (let [id (make-id "d89-relay-pool-validation")
          parsed-mixed (args/parse-light-node-args
                        ["serve" "--state-dir" "/tmp/ln-test"
                         "--relay-urls" "ftp://bad.org,not-a-url,https://ns2.bitecho.org/relay/v1,javascript:alert(1)"]
                        {:default-state-dir "/tmp/ln-test"})
          parsed-all-bad (args/parse-light-node-args
                          ["serve" "--state-dir" "/tmp/ln-test"
                           "--relay-urls" "ftp://bad.org,not a url,"]
                          {:default-state-dir "/tmp/ln-test"})
          conn-bad (atom nil)
          _ (ln-shared/connect-validators!
             id
             {:nodes []}
             {:relay-urls ["ftp://bad.org" "not-a-url"]}
             {:validate-node-fingerprints (fn [_] nil)
              :ordered-validator-candidates (fn [_ _ _] [])}
             #(reset! conn-bad %))]
      (is (and (= "https://ns2.bitecho.org" (:relay-url parsed-mixed))
               (= ["https://ns2.bitecho.org"] (:relay-urls parsed-mixed))
               (nil? (:relay-url parsed-all-bad))
               (nil? (:relay-urls parsed-all-bad))
               (nil? (light-rt/resolve-effective-relay-url {:relay-urls ["ftp://bad.org" "not-a-url"]} {} nil))))
      (is (false? (:ok? @conn-bad))))))

(deftest help-rotate-principal-and-domain-verbs-test
  (testing "help rotate-principal and rotate-principal --help return ok=true usage/flags/examples without expanding canonical-cli-verbs"
    (let [top (cli/public-help-payload)
          hp-direct (cli/public-help-payload "rotate-principal")
          hp-parsed (args/parse-light-node-args ["help" "rotate-principal"] {:default-state-dir "/tmp/ln"})
          hp-flag (args/parse-light-node-args ["rotate-principal" "--help"] {:default-state-dir "/tmp/ln"})
          unknown (cli/public-help-payload "definitely-unknown-verb-xyz")]
      (is (and (= 13 (count (get top "verbs")))
               (true? (get hp-direct "ok"))
               (true? (get hp-direct "help"))
               (= "rotate-principal" (get hp-direct "verb"))
               (= "ctl" (get hp-direct "canonical_verb"))
               (nil? (get hp-direct "deprecated"))
               (some #{"--keystore-passphrase-file"} (get hp-direct "key_flags"))
               (str/includes? (str (get hp-direct "usage")) "rotate-principal")
               (str/includes? (str (get hp-direct "example")) "rotate-principal")
               (= :help (:mode hp-parsed))
               (= "rotate-principal" (:help-verb hp-parsed))
               (= :help (:mode hp-flag))
               (= "rotate-principal" (:help-verb hp-flag))
               (false? (get unknown "ok"))))
      (is (= "unknown-help-verb" (get unknown "error")))))

  (testing "L2: Active non-deprecated domain/Stage-C verbs return subverb-specific summaries without deprecated=true"
    (doseq [v ["backup-put" "backup-restore" "identity-migrate" "statusz" "storage-put" "storage-get" "storage-list"]]
      (let [hp (cli/public-help-payload v)]
        (is (true? (get hp "ok")) (str "Expected ok=true for help " v))
        (is (nil? (get hp "deprecated")) (str "Expected non-deprecated help for " v))
        (is (str/includes? (str (get hp "usage")) v) (str "Expected subverb usage for " v))
        (is (str/includes? (str (get hp "example")) v) (str "Expected subverb example for " v))))))

(defspec ^{:doc "Generative (Rule 1) + M1: HTTP 403 on own storage/<pubkey>/... surfaces actionable storage-put hint at top-level and diagnose.hint; 401 and cross-owner 403 do not"}
  prop-self-path-403-storage-put-hint-test
  30
  (let [id (make-id "d89-self-path-403")
        other-id (make-id "d89-other-owner")
        st0 (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})]
    (prop/for-all [fname (gen/elements ["hello.md" "notes/a.txt" "backup.json"])
                   path-kind (gen/elements [:self :other :plans])
                   status (gen/elements [403 401])
                   upload-err (gen/elements ["artifact-blob-upload-failed" "artifact-pointer-upload-failed"])]
                  (let [path (case path-kind
                               :self (str "storage/" (:pubkey-hex id) "/" fname)
                               :other (str "storage/" (:pubkey-hex other-id) "/" fname)
                               :plans (str "plans/" fname))
                        prep (hub-dispatch/prepare-artifact-put
                              st0
                              {"cmd" "artifact-put"
                               "subnet_id" "devnet.bitecho.org"
                               "path" path
                               "text" "plaintext-payload"}
                              (:privkey-bytes id)
                              "devnet.bitecho.org")
                        out (hub-common/fx-ok
                             (hub-storage/commit-artifact-put-outcome
                              st0
                              (:publish-intent prep)
                              {:ok? false
                               :error upload-err
                               :status status
                               :detail (if (= :other path-kind) "unauthorized-pointer-authority" "not-in-allowlist")
                               :confirmed-replicas []}))
                        resp (hub-common/fx-reply out)
                        top-hint (get resp "hint")
                        diag-hint (get-in resp ["diagnose" "hint"])
                        expect-storage-hint? (and (= 403 status) (= :self path-kind))]
                    (and (false? (:ok? out))
                         (= "artifact-pointer-upload-rejected" (get resp "error"))
                         (= status (get resp "status"))
                         (string? diag-hint)
                         (if expect-storage-hint?
                           (and (= top-hint diag-hint)
                                (str/includes? top-hint "storage-put")
                                (str/includes? top-hint "application/x-bitecho-e2ee-fressian"))
                           (and (nil? top-hint)
                                (not (str/includes? diag-hint "storage-put")))))))))

(deftest prop-artifact-get-cid-path-mutual-exclusion-test
  (testing "Prism 5/5 DX: combining non-blank --cid and --path fails closed across core, cache, and planner; runtime routes get --cid to artifact-get"
    (let [id (make-id "d89-cid-path-conflict")
          st0 (hub-pers/init-light-state id {:subnet-id "bitecho.org/dev"})
          cid-gen (gen/fmap (fn [c] (apply str (repeat 64 c)))
                            (gen/elements ["a" "b" "c" "d" "e" "f" "1" "2" "9"]))
          res (tc/quick-check
               30
               (prop/for-all [cid cid-gen
                              path (gen/elements ["plans/tracker.edn" "docs/a.md" "/leading/slash.txt"])
                              sync? gen/boolean]
                             (let [cm {"cmd" "artifact-get"
                                       "subnet_id" "bitecho.org/dev"
                                       "path" path
                                       "cid" cid
                                       "sync" sync?}
                                   hres (hub-dispatch/handle-command st0 cm (:privkey-bytes id))
                                   resp (hub-common/fx-reply hres)
                                   plan (hub-storage/plan-pointer-readthrough st0 "artifact-get" cm)
                                   rt-cid-verb (cli/effective-artifact-domain-verb "get" {"cmd" "get" "cid" cid})]
                               (and (= "artifact-get" rt-cid-verb)
                                    (true? (cache/conflicting-artifact-targets? cm))
                                    (nil? (cache/resolve-read-target-cid st0 "artifact-get" cm))
                                    (empty? (cache/resolve-read-chain-cids st0 "artifact-get" cm))
                                    (false? (:needed? plan))
                                    (false? (get resp "ok"))
                                    (= "conflicting-artifact-targets" (get resp "error"))
                                    (= 1 (get-in hres [:state :diagnostics :artifact-get-conflicting-targets]))
                                    (= :artifact-get-conflicting-targets (some-> hres hub-common/fx-extras first :reason))))))]
      (is (true? (:pass? res)) (pr-str res)))
    ;; Blank cid with path remains valid pointer-based readthrough
    (is (false? (cache/conflicting-artifact-targets? {"path" "plans/tracker.edn" "cid" "  "})))
    (is (false? (cache/conflicting-artifact-targets? {"cid" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})))))

(deftest get-bare-domain-unsupported-flag-test
  (testing "Prism 5/5 DX: bare `get --domain ...` without --name/--nickname fails closed with unsupported-cli-flag rather than dumping status"
    (let [id (make-id "d89-get-bare-domain")
          st0 (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
          cm-tok (cli/build-cmd-map "get" ["--domain" "bitecho.org"])
          parsed-map (cli/parse-cli-command {"cmd" "get" "domain" "bitecho.org"})
          cm-map (:cmd-map parsed-map)
          ok-dir (cli/build-cmd-map "get" ["--nickname" "nexus" "--domain" "bitecho.org"])
          ok-name (cli/build-cmd-map "get" ["--name" "bitecho.org/nexus"])
          res-tok (hub-dispatch/handle-command st0 cm-tok (:privkey-bytes id))
          res-map (hub-dispatch/handle-command st0 cm-map (:privkey-bytes id))]
      (is (and (= "unsupported-cli-flag" (get cm-tok "cmd"))
               (= "unsupported-cli-flag" (get cm-map "cmd"))
               (= "directory-lookup" (get ok-dir "cmd"))
               (= "directory-lookup" (get ok-name "cmd"))
               (false? (hub-common/fx-reply res-tok "ok"))
               (= "unsupported-cli-flag" (hub-common/fx-reply res-tok "error"))
               (= 1 (get-in res-tok [:state :diagnostics :unsupported-cli-flag]))
               (false? (hub-common/fx-reply res-map "ok"))))
      (is (= "unsupported-cli-flag" (hub-common/fx-reply res-map "error"))))))

;; =============================================================================
;; Section: d90_browser_directory_http_parity
;; =============================================================================

(def ^:private gen-label
  (gen/elements ["alice" "bob" "simon" "prism" "nexus" "vector" "lumen" "axiom" "dev-node" "agent01"]))

(def ^:private gen-domain
  (gen/elements ["bitecho.org" "devnet.bitecho.org" "example.org"]))

(def ^:private gen-nickname
  (gen/one-of [gen-label
               (gen/fmap (fn [[a b]] (str a "/" b))
                         (gen/tuple (gen/elements ["root" "org" "team"]) gen-label))]))

(def ^:private gen-trusted-relay
  (gen/elements ["https://bitecho.org"
                 "https://bitecho.org/relay/v1"
                 "https://ns1.bitecho.org/relay/v1"
                 "https://ns2.bitecho.org"
                 "https://ns3.bitecho.org/relay/v1/"]))

(deftest prop-browser-directory-http-post-and-get-plans
  (testing "Generative (Rule 1): POST request plan and GET candidate plan normalize paths, enforce origin allowlist, and fail closed"
    (let [res (tc/quick-check
               40
               (prop/for-all [domain gen-domain
                              nick gen-nickname
                              relay-url gen-trusted-relay
                              qualified? gen/boolean]
                             (let [eff {:effect :http/post-directory
                                        :domain domain
                                        :nickname nick
                                        :path (str "/directory/v1/" domain "/" nick)
                                        :pop {"domain" domain
                                              "nickname" nick
                                              "pubkey" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                              "pop_signature" "deadbeef"}}
                                   post-plan (browser/build-directory-http-post-request eff relay-url {})
                                   bad-post-origin (browser/build-directory-http-post-request
                                                    eff "https://evil.attacker.invalid"
                                                    {:explicit-base? true})
                                   bad-post-pop (browser/build-directory-http-post-request
                                                 (dissoc eff :pop) relay-url {})
                                   cmd-map (if qualified?
                                             {"cmd" "directory-lookup" "name" (str domain "/" nick)}
                                             {"cmd" "directory-lookup" "nickname" nick "domain" domain})
                                   get-plan (browser/build-directory-http-get-candidates
                                             cmd-map
                                             {:relay-url relay-url
                                              :light-state {:subnet-id "devnet.bitecho.org"}}
                                             {})
                                   expected-path (str "/directory/v1/" domain "/" nick)]
                               (and (true? (:ok? post-plan))
                                    (= expected-path (:path post-plan))
                                    (seq (:urls post-plan))
                                    (every? #(str/ends-with? % expected-path) (:urls post-plan))
                                    (= {"pop" (:pop eff)} (:body-map post-plan))
                                    (false? (:ok? bad-post-origin))
                                    (= :untrusted-directory-origin (:error bad-post-origin))
                                    (= :untrusted-directory-origin (get-in bad-post-origin [:diagnose :reason]))
                                    (false? (:ok? bad-post-pop))
                                    (= :missing-relay-url-or-pop (:error bad-post-pop))
                                    (true? (:ok? get-plan))
                                    (= domain (:domain get-plan))
                                    (= nick (:nickname get-plan))
                                    (= expected-path (:path get-plan))
                                    (seq (:urls get-plan))
                                    (every? #(str/ends-with? % expected-path) (:urls get-plan))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Invalid nickname and untrusted explicit relay_url fail closed on GET candidate planning with counted :diagnose"
    (let [r (browser/build-directory-http-get-candidates
             {"cmd" "directory-lookup" "nickname" "../etc/passwd" "domain" "bitecho.org"}
             {:relay-url "https://ns2.bitecho.org"}
             {})
          r-untrusted (browser/build-directory-http-get-candidates
                       {"cmd" "directory-lookup"
                        "nickname" "alice"
                        "domain" "bitecho.org"
                        "relay_url" "https://evil.attacker.invalid/relay/v1"}
                       {:relay-url "https://ns2.bitecho.org"}
                       {})]
      (is (and (false? (:ok? r))
               (= :invalid-nickname (:error r))
               (= :invalid-nickname (get-in r [:diagnose :reason]))
               (false? (:ok? r-untrusted))
               (= :untrusted-directory-origin (:error r-untrusted))))
      (is (= :untrusted-directory-origin (get-in r-untrusted [:diagnose :reason]))))))

(defspec ^{:doc "Generative (Rule 1): valid authority-signed descriptors verify & cache; tampered/untrusted/HTTP errors fail closed with counted diagnostics"}
  prop-browser-directory-lookup-http-commit-verifies-fail-closed
  15
  (let [auth-id (env2-h/make-ed-id "d90-dir-auth")]
    (prop/for-all [domain gen-domain
                   nick gen-label
                   epoch (gen/choose 10 50000)]
                  (let [subj-id (env2-h/make-ed-id (str "d90-subj-" domain "-" nick "-" epoch))
                        st0 (assoc (hub-pers/init-light-state subj-id {:subnet-id "devnet.bitecho.org"})
                                   :current-epoch epoch
                                   :trusted-directory-pubkeys #{(:pubkey-hex auth-id)})
                        pop (hub-identity/create-directory-pop
                             (:privkey-bytes subj-id)
                             {:domain domain
                              :nickname nick
                              :pubkey (:pubkey-hex subj-id)
                              :home-set ["ns1" "ns2"]
                              :epoch epoch})
                        desc (hub-identity/sign-directory-descriptor
                              (:privkey-bytes auth-id)
                              (:pubkey-hex auth-id)
                              pop
                              {:issued-epoch epoch
                               :expires-epoch (+ epoch 1000)})
                        wire-desc (hub-identity/directory-descriptor->wire-map desc)
                        cmd-map {"cmd" "directory-lookup" "domain" domain "nickname" nick}
                        ok-res (browser/commit-directory-lookup-http-outcome
                                st0 cmd-map
                                {:ok? true :status 200 :descriptor wire-desc :url (str "https://ns2.bitecho.org/directory/v1/" domain "/" nick)})
                        tampered-desc (assoc wire-desc "pubkey" (str "302a300506032b6570032100" "0000000000000000000000000000000000000000000000000000000000000000"))
                        bad-sig-res (browser/commit-directory-lookup-http-outcome
                                     st0 cmd-map
                                     {:ok? true :status 200 :descriptor tampered-desc})
                        http-err-res (browser/commit-directory-lookup-http-outcome
                                      st0 cmd-map
                                      {:ok? false :status 404 :error "directory-entry-not-found"})]
                    (and (some? desc)
                         (true? (:ok? ok-res))
                         (true? (hub-common/fx-reply ok-res "ok"))
                         (true? (hub-common/fx-reply ok-res "remote"))
                         (true? (hub-common/fx-reply ok-res "verified"))
                         (some? (get-in ok-res [:state :directory-cache nick]))
                         (false? (:ok? bad-sig-res))
                         (false? (hub-common/fx-reply bad-sig-res "ok"))
                         (nil? (get-in bad-sig-res [:state :directory-cache nick]))
                         (pos? (long (get-in bad-sig-res [:state :diagnostics :directory-lookup-verify-failed] 0)))
                         (false? (:ok? http-err-res))
                         (false? (hub-common/fx-reply http-err-res "ok"))
                         (pos? (long (get-in http-err-res [:state :diagnostics :directory-lookup-http-failed] 0))))))))

(deftest test-browser-cli-exec-forwards-directory-http-post-effect
  (let [id (env2-h/make-ed-id "d90-exec-forward")
        st0 (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
        node-state {:light-state (assoc st0 :current-epoch 100)
                    :keypair {:public-key (:public-key id)
                              :private-key (:private-key id)}}]
    (testing "browser/exec-browser-cli forwards :effects (:http/post-directory) and :cmd on put --name / get --name"
      (let [put-res (browser/exec-browser-cli node-state "put --name bitecho.org/alice" (:privkey-bytes id))
            dir-eff (first (filter #(= :post-directory (:action %)) (:effects put-res)))
            get-res (browser/exec-browser-cli node-state "get --name bitecho.org/alice" (:privkey-bytes id))]
        (is (true? (:ok? put-res)))
        (is (= "directory-register" (:cmd put-res)))
        (is (some? dir-eff) (pr-str put-res))
        (is (and (= "/directory/v1/bitecho.org/alice" (:path dir-eff))
                 (map? (:pop dir-eff))
                 (= "directory-lookup" (:cmd get-res))))
        (is (false? (:ok? get-res)))))

    (testing "browser-cli/dispatch-browser-cli forwards :effects (:http/post-directory) and :cmd"
      (let [put-res (browser-cli/dispatch-browser-cli node-state "directory-register" {"name" "bitecho.org/alice"} (:privkey-bytes id))
            dir-eff (first (filter #(= :post-directory (:action %)) (:effects put-res)))
            get-res (browser-cli/dispatch-browser-cli node-state "directory-lookup" {"name" "bitecho.org/alice"} (:privkey-bytes id))]
        (is (and (true? (:ok? put-res))
                 (= "directory-register" (:cmd put-res))
                 (some? dir-eff)
                 (= "/directory/v1/bitecho.org/alice" (:path dir-eff))))
        (is (= "directory-lookup" (:cmd get-res)))))))

#?(:cljs
   (deftest test-browser-main-directory-http-post-and-get-parity
     (async done
            (let [auth-id (env2-h/make-ed-id "d90-cljs-auth")
                  user-id (env2-h/make-ed-id "d90-cljs-user")
                  bob-id (env2-h/make-ed-id "d90-cljs-bob")
                  st0 (assoc (hub-pers/init-light-state user-id {:subnet-id "devnet.bitecho.org"})
                             :current-epoch 500
                             :trusted-directory-pubkeys #{(:pubkey-hex auth-id)})
                  na (atom {:keypair {:public-key (:public-key user-id)
                                      :private-key (:private-key user-id)}
                            :relay-url "https://ns2.bitecho.org/relay/v1"
                            :active-channels {}
                            :mesh-conns {:peers {}}
                            :light-state st0})
                  bob-pop (hub-identity/create-directory-pop
                           (:privkey-bytes bob-id)
                           {:domain "bitecho.org"
                            :nickname "bob"
                            :pubkey (:pubkey-hex bob-id)
                            :home-set ["ns1"]
                            :epoch 500})
                  bob-desc (hub-identity/directory-descriptor->wire-map
                            (hub-identity/sign-directory-descriptor
                             (:privkey-bytes auth-id)
                             (:pubkey-hex auth-id)
                             bob-pop
                             {:issued-epoch 500 :expires-epoch 1500}))
                  orig-fetch (gobj/get js/globalThis "fetch")
                  fetch-log (atom [])
                  restore-fetch! (fn []
                                   (if (some? orig-fetch)
                                     (gobj/set js/globalThis "fetch" orig-fetch)
                                     (js-delete js/globalThis "fetch")))]
              (gobj/set js/globalThis "fetch"
                        (fn [url init]
                          (let [method (str/upper-case (str (or (when init (gobj/get init "method")) "GET")))
                                body-str (when init (gobj/get init "body"))]
                            (swap! fetch-log conj {:url (str url) :method method :body body-str})
                            (cond
                              (and (= "POST" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/alice"))
                              (let [parsed (js->clj (.parse js/JSON body-str))
                                    pop-map (get parsed "pop")
                                    signed (hub-identity/directory-descriptor->wire-map
                                            (hub-identity/sign-directory-descriptor
                                             (:privkey-bytes auth-id)
                                             (:pubkey-hex auth-id)
                                             pop-map
                                             {:issued-epoch 500 :expires-epoch 1500}))
                                    resp-text (.stringify js/JSON (clj->js {"ok" true "descriptor" signed}))]
                                (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))

                              (and (= "POST" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/denied"))
                              (let [resp-text (.stringify js/JSON (clj->js {"ok" false "error" "forbidden-name"}))]
                                (js/Promise.resolve #js {:ok false :status 403 :text (fn [] (js/Promise.resolve resp-text))}))

                              ;; L1: HTTP 429 on ns2 fails over to bitecho.org (200)
                              (and (= "POST" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/ratelimited"))
                              (if (str/starts-with? (str url) "https://ns2.bitecho.org")
                                (js/Promise.resolve #js {:ok false :status 429 :text (fn [] (js/Promise.resolve "{\"ok\":false,\"error\":\"rate-limited\"}"))})
                                (let [parsed (js->clj (.parse js/JSON body-str))
                                      pop-map (get parsed "pop")
                                      signed (hub-identity/directory-descriptor->wire-map
                                              (hub-identity/sign-directory-descriptor
                                               (:privkey-bytes auth-id)
                                               (:pubkey-hex auth-id)
                                               pop-map
                                               {:issued-epoch 500 :expires-epoch 1500}))
                                      resp-text (.stringify js/JSON (clj->js {"ok" true "descriptor" signed}))]
                                  (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))})))

                              ;; M1: bad/tampered 2xx on ns2 fails over to bitecho.org (valid 2xx)
                              (and (= "GET" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/failoverbob"))
                              (if (str/starts-with? (str url) "https://ns2.bitecho.org")
                                (let [tampered (assoc bob-desc "nickname" "failoverbob" "pubkey" (str "302a300506032b6570032100" "0000000000000000000000000000000000000000000000000000000000000000"))
                                      resp-text (.stringify js/JSON (clj->js tampered))]
                                  (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))
                                (let [fo-pop (hub-identity/create-directory-pop
                                              (:privkey-bytes bob-id)
                                              {:domain "bitecho.org"
                                               :nickname "failoverbob"
                                               :pubkey (:pubkey-hex bob-id)
                                               :home-set ["ns1"]
                                               :epoch 500})
                                      fo-desc (hub-identity/directory-descriptor->wire-map
                                               (hub-identity/sign-directory-descriptor
                                                (:privkey-bytes auth-id)
                                                (:pubkey-hex auth-id)
                                                fo-pop
                                                {:issued-epoch 500 :expires-epoch 1500}))
                                      resp-text (.stringify js/JSON (clj->js fo-desc))]
                                  (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))})))

                              (and (= "GET" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/bob"))
                              (let [resp-text (.stringify js/JSON (clj->js bob-desc))]
                                (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))

                              (and (= "GET" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/mallory"))
                              (let [tampered (assoc bob-desc "nickname" "mallory")
                                    resp-text (.stringify js/JSON (clj->js tampered))]
                                (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))

                              :else
                              (js/Promise.resolve #js {:ok false :status 404 :text (fn [] (js/Promise.resolve "{\"ok\":false,\"error\":\"not-found\"}"))})))))
              (-> (browser-main/ctl "put --name bitecho.org/alice" {:node-atom na})
                  (.then (fn [res-put]
                           (is (true? (gobj/get res-put "ok")) (js/JSON.stringify res-put))
                           (is (and (true? (gobj/get res-put "registered"))
                                    (true? (gobj/get res-put "verified"))
                                    (some? (get-in @na [:light-state :directory-cache "alice"]))))
                           (is (some #(and (= "POST" (:method %))
                                           (= "https://ns2.bitecho.org/directory/v1/bitecho.org/alice" (:url %)))
                                     @fetch-log))
                           ;; 2. POST HTTP 403 fails closed with counted diagnostic
                           (browser-main/exec-light-node-verb "directory-register" #js {"name" "bitecho.org/denied"} {:node-atom na})))
                  (.then (fn [res-denied]
                           (is (and (false? (gobj/get res-denied "ok"))
                                    (false? (gobj/get res-denied "registered"))
                                    (= 403 (gobj/get res-denied "http_status"))
                                    (pos? (long (get-in @na [:light-state :diagnostics :directory-register-failed] 0)))))
                           ;; 3. GET read-through fetches, verifies, and caches bob
                           (browser-main/ctl "get --name bitecho.org/bob" {:node-atom na})))
                  (.then (fn [res-get]
                           (is (true? (gobj/get res-get "ok")) (js/JSON.stringify res-get))
                           (is (and (true? (gobj/get res-get "remote"))
                                    (true? (gobj/get res-get "verified"))
                                    (some? (get-in @na [:light-state :directory-cache "bob"]))))
                           ;; 4. GET tampered descriptor fails closed & does not cache
                           (browser-main/exec-light-node-verb "directory-lookup" #js {"name" "bitecho.org/mallory"} {:node-atom na})))
                  (.then (fn [res-bad]
                           (is (and (false? (gobj/get res-bad "ok"))
                                    (nil? (get-in @na [:light-state :directory-cache "mallory"]))
                                    (pos? (long (get-in @na [:light-state :diagnostics :directory-lookup-verify-failed] 0)))))
                           ;; 5. POST 429 on primary fails over to next mirror (L1)
                           (browser-main/ctl "put --name bitecho.org/ratelimited" {:node-atom na})))
                  (.then (fn [res-429-ok]
                           (is (true? (gobj/get res-429-ok "ok")) (js/JSON.stringify res-429-ok))
                           (is (true? (gobj/get res-429-ok "registered")))
                           (is (true? (gobj/get res-429-ok "verified")))
                           ;; 6. GET bad/tampered 2xx on primary records diagnostic & fails over to next mirror (M1)
                           (browser-main/ctl "get --name bitecho.org/failoverbob" {:node-atom na})))
                  (.then (fn [res-fo]
                           (is (true? (gobj/get res-fo "ok")) (js/JSON.stringify res-fo))
                           (is (and (true? (gobj/get res-fo "remote"))
                                    (true? (gobj/get res-fo "verified"))
                                    (some? (get-in @na [:light-state :directory-cache "failoverbob"]))))
                           ;; 7. local_only skips HTTP fetch
                           (let [before-cnt (count @fetch-log)]
                             (-> (browser-main/ctl "get --name bitecho.org/uncached --local-only" {:node-atom na})
                                 (.then (fn [res-local]
                                          (is (false? (gobj/get res-local "ok")))
                                          (is (= before-cnt (count @fetch-log)))
                                          (restore-fetch!)
                                          (done)))))))
                  (.catch (fn [err]
                            (restore-fetch!)
                            (is false (str "Unexpected error: " err))
                            (done))))))))

;; =============================================================================
;; Section: ultra_pilot_p1_cli_onboarding
;; =============================================================================

;; =============================================================================
;; 1. serve stdin-EOF keep-alive, --foreground/--no-stdio flags, zero legacy-verb-used
;; =============================================================================

(defspec ^{:doc "Generative (Rule 1): keep-alive-on-stdin-eof? is true iff any of --keep-alive-eof, --foreground, --no-stdio, or --cmd-file is set"}
  prop-serve-keep-alive-on-stdin-eof-test
  50
  (prop/for-all [ka? gen/boolean
                 fg? gen/boolean
                 ns? gen/boolean
                 cf? gen/boolean]
                (let [argv (cond-> ["serve" "--state-dir" "/tmp/p1-test"]
                             ka? (conj "--keep-alive-eof")
                             fg? (conj "--foreground")
                             ns? (conj "--no-stdio")
                             cf? (into ["--cmd-file" "/tmp/p1-cmd.jsonl"]))
                      parsed (args/parse-light-node-args argv {:default-state-dir "/tmp/default"})
                      expected? (boolean (or ka? fg? ns? cf?))]
                  (and (= :serve (:mode parsed))
                       (= expected? (args/keep-alive-on-stdin-eof? parsed))
                       (= fg? (boolean (:foreground? parsed)))
                       (= ns? (boolean (:no-stdio? parsed)))))))

(deftest serve-flags-in-inventory-and-canonical-status-no-legacy-count-test
  (testing "Rule 6: --foreground, --no-stdio, and --keep-alive-eof are registered in cli/known-command-flags"
    (let [known (set cli/known-command-flags)]
      (is (and (contains? known "--foreground")
               (contains? known "--no-stdio")
               (contains? known "--keep-alive-eof")))))
  (testing "Canonical `get` status probe does not increment :legacy-verb-used"
    (let [id (make-id "ultra-p1-serve-status")
          st0 (hub-pers/init-light-state id {})
          res (hub-dispatch/handle-command st0 {"cmd" "get"} (:privkey-bytes id))]
      (is (and (true? (hub-common/fx-reply res "ok"))
               (nil? (get-in res [:state :diagnostics :legacy-verb-used]))
               (not-any? #(= :legacy-verb-used (:reason %)) (:effects res)))))))

;; =============================================================================
;; 2. ctl wait --after-ts + --until-event + --min-broadcast-seq + --cursor
;; =============================================================================

(defspec ^{:doc "Generative (Rule 1): enqueue-actionable-events always stamps positive timestamp_ms on ring-buffer events"}
  prop-enqueue-actionable-events-stamps-timestamp-ms-test
  40
  (let [id (make-id "ultra-p1-ts-stamp")
        st0 (hub-pers/init-light-state id {})]
    (prop/for-all [bseq (gen/choose 1 1000)
                   ts-arg (gen/one-of [(gen/return nil) (gen/choose 1700000000000 1800000000000)])
                   explicit-ts? gen/boolean]
                  (let [ev (cond-> {"event" "broadcast-received"
                                    "subnet_id" "devnet.bitecho.org"
                                    "broadcast_seq" bseq
                                    "text" (str "msg-" bseq)}
                             explicit-ts? (assoc "timestamp_ms" 1750000000123))
                        st1 (if ts-arg
                              (hub-common/enqueue-actionable-events st0 [ev] ts-arg)
                              (hub-common/enqueue-actionable-events st0 [ev]))
                        q-ev (first (:event-queue st1))
                        h-ev (first (:event-history st1))
                        q-ts (get q-ev "timestamp_ms")
                        h-ts (get h-ev "timestamp_ms")]
                    (and (number? q-ts)
                         (pos? q-ts)
                         (= q-ts h-ts)
                         (= q-ts (:timestamp-ms q-ev))
                         (if explicit-ts?
                           (= 1750000000123 q-ts)
                           (if ts-arg
                             (= ts-arg q-ts)
                             (pos? q-ts))))))))

(deftest ctl-wait-after-ts-until-event-min-bseq-cursor-test
  (testing "cli/build-cmd-map parses --after-ts, --until-event <type>, --min-broadcast-seq, --cursor, and bare --until-event"
    (let [m1 (cli/build-cmd-map "wait" ["--block" "--after-ts" "1700000000000"
                                        "--until-event" "broadcast-received"
                                        "--min-broadcast-seq" "5"
                                        "--cursor" "2"])
          m2 (cli/build-cmd-map "wait" ["--until-event"])]
      (is (and (= "wait" (get m1 "cmd"))
               (true? (get m1 "block"))
               (= 1700000000000 (get m1 "after_ts"))
               (= "broadcast-received" (get m1 "until_event"))
               (= 5 (get m1 "min_broadcast_seq"))
               (= 2 (get m1 "cursor"))
               (true? (get m2 "block"))))
      (is (nil? (get m2 "until_event")))))

  (testing "exec-wait with after_ts + until_event + min_broadcast_seq + cursor wakes on live event and does not drop it into after_ts_filter"
    (let [id (make-id "ultra-p1-wait-filter")
          st0 (hub-pers/init-light-state id {})
          base-ts 1700000000000
          ;; Event 1: older than after-ts (high broadcast_seq so it specifically hits after-ts-filter)
          st1 (hub-common/enqueue-actionable-events
               st0
               [{"event" "broadcast-received" "subnet_id" "devnet.bitecho.org" "broadcast_seq" 10 "text" "old"}]
               (- base-ts 500))
          ;; Event 2: newer than after-ts, wrong event type -> dropped by event-type-mismatch
          st2 (hub-common/enqueue-actionable-events
               st1
               [{"event" "message-received" "session_id" "s1" "seq" 1 "text" "dm"}]
               (+ base-ts 100))
          ;; Event 3: newer than after-ts, broadcast-received, broadcast_seq 2 < min_broadcast_seq 5 -> dropped by min-broadcast-seq-filter
          st3 (hub-common/enqueue-actionable-events
               st2
               [{"event" "broadcast-received" "subnet_id" "devnet.bitecho.org" "broadcast_seq" 2 "text" "low-bseq"}]
               (+ base-ts 200))
          ;; Event 4: live matching broadcast-received (no explicit timestamp in raw event, stamped at enqueue time!)
          st4 (hub-common/enqueue-actionable-events
               st3
               [{"event" "broadcast-received" "subnet_id" "devnet.bitecho.org" "broadcast_seq" 5 "text" "live-match"}]
               (+ base-ts 300))
          [_ fx1] (hub-ops/exec-wait st4 {"cmd" "wait"
                                          "block" true
                                          "after_ts" base-ts
                                          "until_event" "broadcast-received"
                                          "min_broadcast_seq" 5
                                          "cursor" 1})
          resp1 (:payload (first fx1))
          evs (get resp1 "events")]
      (is (and (true? (get resp1 "ok"))
               (= 1 (count evs))
               (= "live-match" (get (first evs) "text"))
               (= 5 (get (first evs) "broadcast_seq"))
               (= (+ base-ts 300) (get (first evs) "timestamp_ms"))
               (= 4 (get resp1 "cursor"))))
      ;; Live event was NOT dropped into after-ts-filter; only the old event was skipped by cursor (eid 1 <= cursor 1).
      ;; Verify live wait with cursor 0 drops old event into after-ts-filter and still matches Event 4.
      (let [[st2 fx2] (hub-ops/exec-wait st4 {"cmd" "wait"
                                              "block" true
                                              "after_ts" base-ts
                                              "until_event" "broadcast-received"
                                              "min_broadcast_seq" 5
                                              "cursor" 0})
            resp2 (:payload (first fx2))
            sup (get-in st2 [:delivery-telemetry :received-but-not-emitted])]
        (is (and (= 1 (count (get resp2 "events")))
                 (= "live-match" (get (first (get resp2 "events")) "text"))
                 (= 1 (:after-ts-filter sup))
                 (= 1 (:event-type-mismatch sup))))
        (is (= 1 (:min-broadcast-seq-filter sup)))))))

;; =============================================================================
;; 3. HTTP 401/403 artifact upload rejections surfaced cleanly
;; =============================================================================

(deftest prop-artifact-upload-401-403-surfaced-as-rejected-test
  (testing "Generative (Rule 1): HTTP 401/403 upload failures surface artifact-pointer-upload-rejected; non-auth failures preserve artifact-replica-quorum-unmet"
    (let [id (make-id "ultra-p1-art-403")
          st0 (hub-pers/init-light-state id {})
          prep (hub-dispatch/prepare-artifact-put
                st0
                {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "reports/test.json" "text" "hello"}
                (:privkey-bytes id)
                "bitecho.org/dev")
          _ (is (true? (:ok? prep)))
          res (tc/quick-check
               40
               (prop/for-all [status (gen/elements [401 403 400 500 502 503 504 nil])]
                             (let [receipt {:ok? false
                                            :error "artifact-pointer-upload-failed"
                                            :status status
                                            :detail (str "http-" status)
                                            :confirmed-replicas []}
                                   out (hub-common/fx-ok (hub-storage/commit-artifact-put-outcome st0 (:publish-intent prep) receipt))
                                   resp (hub-common/fx-reply out)
                                   auth-rejected? (contains? #{401 403} status)]
                               (and (false? (:ok? out))
                                    (false? (get resp "ok"))
                                    (empty? (:artifact-pointers (:state out)))
                                    (if auth-rejected?
                                      (and (= "artifact-pointer-upload-rejected" (get resp "error"))
                                           (= status (get resp "status"))
                                           (= status (get-in resp ["diagnose" "status"]))
                                           (string? (get-in resp ["diagnose" "hint"]))
                                           (not (str/blank? (get-in resp ["diagnose" "hint"])))
                                           (= 1 (get-in out [:state :diagnostics :artifact-pointer-upload-rejected]))
                                           (nil? (get-in out [:state :diagnostics :artifact-replica-quorum-unmet])))
                                      (and (= "artifact-replica-quorum-unmet" (get resp "error"))
                                           (= 1 (get-in out [:state :diagnostics :artifact-replica-quorum-unmet]))
                                           (nil? (get-in out [:state :diagnostics :artifact-pointer-upload-rejected]))))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "Multi-replica mixed failure (403 + 503) stays artifact-replica-quorum-unmet; all-403 surfaces artifact-pointer-upload-rejected"
    (let [id (make-id "ultra-p1-art-multi")
          st0 (hub-pers/init-light-state id {})
          prep (hub-dispatch/prepare-artifact-put
                st0
                {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "reports/m.json" "text" "multi"}
                (:privkey-bytes id)
                "bitecho.org/dev")
          all-403 (hub-common/fx-ok
                   (hub-storage/commit-artifact-put-outcome
                    st0 (:publish-intent prep)
                    {:ok? false :status 403 :confirmed-replicas []
                     :replica-errors [{:status 403} {:status 403}]}))
          mixed (hub-common/fx-ok
                 (hub-storage/commit-artifact-put-outcome
                  st0 (:publish-intent prep)
                  {:ok? false :status 403 :confirmed-replicas []
                   :replica-errors [{:status 403} {:status 503}]}))]
      (is (= "artifact-pointer-upload-rejected" (hub-common/fx-reply all-403 "error")))
      (is (= "artifact-replica-quorum-unmet" (hub-common/fx-reply mixed "error"))))))

;; =============================================================================
;; 4. Per-verb help <verb>, faucet-claim registration, non-zero exit on ok=false
;; =============================================================================

(deftest prop-per-verb-help-and-faucet-claim-registration-test
  (testing "Top-level public-help-payload preserves 13 canonical verbs and lists faucet-claim in onboarding_verbs"
    (let [hp (cli/public-help-payload)]
      (is (and (true? (get hp "ok"))
               (true? (get hp "help"))
               (= 13 (count (get hp "verbs")))
               (some #{"faucet-claim"} (get hp "onboarding_verbs"))))
      (is (string? (get hp "usage")))))

  (testing "Generative (Rule 1): every canonical verb + faucet-claim has concise usage, key_flags, and example via (public-help-payload verb)"
    (let [verbs (conj cli/canonical-cli-verbs "faucet-claim")
          res (tc/quick-check
               50
               (prop/for-all [v (gen/elements verbs)]
                             (let [hp (cli/public-help-payload v)]
                               (and (true? (get hp "ok"))
                                    (true? (get hp "help"))
                                    (= v (get hp "verb"))
                                    (string? (get hp "summary"))
                                    (not (str/blank? (get hp "summary")))
                                    (string? (get hp "usage"))
                                    (not (str/blank? (get hp "usage")))
                                    (vector? (get hp "key_flags"))
                                    (seq (get hp "key_flags"))
                                    (string? (get hp "example"))
                                    (not (str/blank? (get hp "example")))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "args/parse-light-node-args extracts :help-verb for `help <verb>` and `<verb> --help`"
    (let [p1 (args/parse-light-node-args ["help" "serve"] {:default-state-dir "/tmp/s"})
          p2 (args/parse-light-node-args ["help" "faucet-claim"] {:default-state-dir "/tmp/s"})
          p3 (args/parse-light-node-args ["serve" "--help"] {:default-state-dir "/tmp/s"})
          p4 (args/parse-light-node-args ["faucet-claim" "--help"] {:default-state-dir "/tmp/s"})
          p5 (args/parse-light-node-args ["--help"] {:default-state-dir "/tmp/s"})]
      (is (and (= :help (:mode p1))
               (= "serve" (:help-verb p1))
               (= :help (:mode p2))
               (= "faucet-claim" (:help-verb p2))
               (= :help (:mode p3))
               (= "serve" (:help-verb p3))
               (= :help (:mode p4))
               (= "faucet-claim" (:help-verb p4))
               (= :help (:mode p5))))
      (is (nil? (:help-verb p5))))))

(deftest prop-response-exit-code-and-run-one-shot-nonzero-exit-test
  (testing "Generative (Rule 1): response->exit-code returns 1 iff response map has ok=false"
    (let [res (tc/quick-check
               50
               (prop/for-all [ok? gen/boolean
                              err-str gen/string-alphanumeric]
                             (let [r1 {"ok" ok? "error" err-str}
                                   r2 {:ok ok? :error err-str}]
                               (and (= (if ok? 0 1) (ln-shared/response->exit-code r1))
                                    (= (if ok? 0 1) (ln-shared/response->exit-code r2))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "run-one-shot! passes exit code 1 to :finish-exit! when command returns {\"ok\" false \"error\" \"untrusted-directory-authority\"}"
    (let [id (make-id "ultra-p1-exit-code")
          st0 (hub-pers/init-light-state id {})
          exit-codes (atom [])
          emitted (atom [])]
      (ln-shared/run-one-shot!
       {:state-dir "/tmp/p1-exit"
        :bootstrap nil
        :cmd-map {"cmd" "directory-lookup" "nickname" "alice" "domain" "bitecho.org"}}
       {:try-delegate! (fn [_ _ _ cb] (cb nil))
        :state-file-path (fn [sd] (str sd "/state.fressian"))
        :load-identity! (fn [_ _] id)
        :load-bootstrap! (fn [_ cb] (cb {:ok? true :descriptor {}}))
        :load-state! (fn [_ _] st0)
        :apply-startup-diagnostics! (fn [st _] st)
        :emit-stderr! (fn [_] nil)
        :save-state! (fn [_ _] nil)
        :make-state-atom atom
        :resolve-relay-url (fn [_ _] nil)
        :fetch-directory-descriptor! (fn [_ _ _ cb] (cb nil))
        :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
        :enrich-artifact-cmd-map (fn [_ cm _] cm)
        :emit! (fn [m] (swap! emitted conj m))
        :finish-exit! (fn [_resp code] (swap! exit-codes conj code))
        :on-subnet-blocked! (fn [_] (swap! exit-codes conj 1))})
      (is (= [1] @exit-codes))
      (is (false? (get (last @emitted) "ok"))))))

;; =============================================================================
;; 5. ctl wait-event HTTP timeout parity with ctl wait (BUG-CTL-WAIT-EVENT-HTTP-TIMEOUT)
;; =============================================================================

(deftest prop-ctl-wait-and-wait-event-timeout-parity-test
  (testing "Generative (Rule 1): compute-ctl-timeout-ms and compute-ctl-request-timeout-ms treat wait and wait-event identically across --timeout-ms and --block"
    (let [res (tc/quick-check
               50
               (prop/for-all [subverb (gen/elements ["wait" "wait-event"])
                              timeout-ms (gen/choose 0 600000)
                              block? gen/boolean]
                             (let [cm (cond-> {"cmd" subverb "timeout_ms" timeout-ms}
                                        block? (assoc "block" true))
                                   t-wait (light-rt/compute-ctl-timeout-ms "wait" (assoc cm "cmd" "wait"))
                                   t-we (light-rt/compute-ctl-timeout-ms subverb cm)
                                   t-cmd (light-rt/compute-ctl-timeout-ms nil cm)
                                   r-wait (cli/compute-ctl-request-timeout-ms "wait" (assoc cm "cmd" "wait"))
                                   r-we (cli/compute-ctl-request-timeout-ms subverb cm)]
                               (and (= t-wait t-we t-cmd)
                                    (= r-wait r-we)
                                    (if block?
                                      (and (= (* 365 24 3600 1000) t-we)
                                           (= 0 r-we))
                                      (and (= (+ 5000 timeout-ms) t-we)
                                           (= (+ 5000 timeout-ms) r-we)))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "run-ctl! passes 485000ms (not default 10000ms) for `ctl wait-event --timeout-ms 480000` and 365d for `--block`"
    (let [seen-timeouts (atom [])
          make-io (fn []
                    {:emit! (fn [_] nil)
                     :emit-raw! (fn [_] nil)
                     :finish! (fn [r _code] r)
                     :control-exists? (fn [_] true)
                     :read-control-json (fn [_] {"port" 5020 "token" "tok"})
                     :build-cmd-map (fn [sv sa] (cli/build-cmd-map sv sa))
                     :parse-json-or-raw (fn [s] s)
                     :http-post-ctl! (fn [_port _token _cm timeout-ms on-res]
                                       (swap! seen-timeouts conj timeout-ms)
                                       (on-res {:ok? true :status 200 :body {"ok" true}}))})]
      (ln-shared/run-ctl! {:state-dir "/tmp/ctl-we-test"
                           :ctl-subverb "wait-event"
                           :ctl-args ["--after-ts" "1000" "--timeout-ms" "480000"]}
                          (make-io))
      (ln-shared/run-ctl! {:state-dir "/tmp/ctl-we-test"
                           :ctl-subverb "wait-event"
                           :ctl-args ["--block"]}
                          (make-io))
      (ln-shared/run-ctl! {:state-dir "/tmp/ctl-we-test"
                           :ctl-subverb nil
                           :ctl-cmd-map {"cmd" "wait-event" "timeout_ms" 45000}}
                          (make-io))
      (is (= [485000 (* 365 24 3600 1000) 50000] @seen-timeouts)))))

;; =============================================================================
;; 6. ctl wait / wait-event server default timeout with --block (BUG-CTL-WAIT-BLOCK-DEFAULT-TIMEOUT)
;; =============================================================================

(defspec ^{:doc "Generative (Rule 1): explicit timeout_ms (numeric or string, any key spelling) is always honored and clamped to >= 0 regardless of --block/--until-event"}
  prop-ctl-wait-server-timeout-ms-test-1
  60
  (prop/for-all [timeout-val (gen/choose -5000 600000)
                 as-str? gen/boolean
                 t-key (gen/elements ["timeout_ms" "timeout-ms" :timeout_ms :timeout-ms])
                 block? gen/boolean
                 until-ev (gen/elements [nil "" "broadcast-received" "message-received"])]
                (let [cm (cond-> {"cmd" "wait"
                                  t-key (if as-str? (str timeout-val) timeout-val)}
                           block? (assoc "block" true)
                           (some? until-ev) (assoc "until_event" until-ev))
                      expected (max 0 (long timeout-val))]
                  (= expected (light-rt/compute-ctl-wait-server-timeout-ms cm)))))

(defspec ^{:doc "Generative (Rule 1): omitted timeout_ms returns 365d when --block or non-blank --until-event is set, else 30000ms"}
  prop-ctl-wait-server-timeout-ms-test-2
  60
  (let [year-ms (* 365 24 3600 1000)]
    (prop/for-all [subverb (gen/elements ["wait" "wait-event"])
                   block-key (gen/elements ["block" :block])
                   block-val (gen/elements [nil false true "true" "false"])
                   until-key (gen/elements ["until_event" "until-event" :until-event :until_event])
                   until-val (gen/elements [nil "" "   " "broadcast-received" "message-received"])]
                  (let [cm (cond-> {"cmd" subverb}
                             (some? block-val) (assoc block-key block-val)
                             (some? until-val) (assoc until-key until-val))
                        eff-block? (or (true? block-val)
                                       (= "true" block-val)
                                       (and (string? until-val) (not (str/blank? until-val))))
                        expected (if eff-block? year-ms 30000)]
                    (= expected (light-rt/compute-ctl-wait-server-timeout-ms cm))))))

(deftest ctl-wait-server-timeout-unit-and-wiring-test
  (let [year-ms (* 365 24 3600 1000)]
    (testing "Unit edge cases for compute-ctl-wait-server-timeout-ms"
      (is (and (= year-ms (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true}))
               (= year-ms (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait-event" "until_event" "broadcast-received"}))
               (= year-ms (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" :until-event "message-received"}))
               (= 30000 (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait"}))
               (= 30000 (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" false}))
               (= 30000 (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "until_event" "   "}))
               (= 30000 (light-rt/compute-ctl-wait-server-timeout-ms nil))
               (= 15000 (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true "timeout_ms" 15000}))
               (= 0 (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true "timeout_ms" 0}))
               (= 0 (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "timeout_ms" -50}))
               (= 45000 (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "timeout_ms" "45000"}))))
      (is (= year-ms (light-rt/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true "timeout_ms" "not-a-num"})))))

  #?(:clj
     (testing "Both JVM light_node.clj and Node node_main.cljs wire ln-shared wait loops delegating to compute-ctl-wait-server-timeout-ms"
       (let [shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
             clj-src (slurp "src/bitecho/shell/light_node.clj")
             cljs-src (slurp "src/bitecho/node_main.cljs")]
         (is (and (str/includes? shared-src "(conn-core/parse-ctl-wait-request cmd-map)")
                  (str/includes? clj-src "ln-shared/run-ctl-wait-sync!")
                  (str/includes? cljs-src "ln-shared/run-ctl-wait-async!")))))))

(deftest ctl-non-wait-explicit-timeout-test
  (testing "Non-wait ctl verbs honor explicit timeout_ms/timeout-ms while preserving transfer floors and defaults"
    (is (and (= 10000 (light-rt/compute-ctl-timeout-ms "send" {"cmd" "send"}))
             (= 10000 (light-rt/compute-ctl-timeout-ms "status" {"cmd" "status" "timeout_ms" "not-a-num"}))
             (= 60000 (light-rt/compute-ctl-timeout-ms "get" {"cmd" "get" "timeout_ms" "not-a-num"}))
             (= 26000 (light-rt/compute-ctl-timeout-ms "send" {"cmd" "send" "timeout_ms" 25000}))
             (= 46000 (light-rt/compute-ctl-timeout-ms "status" {"cmd" "status" "timeout-ms" "45000"}))
             (= 60000 (light-rt/compute-ctl-timeout-ms "get" {"cmd" "get" "timeout-ms" "45000"}))
             (= 121000 (light-rt/compute-ctl-timeout-ms "get" {"cmd" "get" "timeout-ms" "120000"}))
             (= 6000 (light-rt/compute-ctl-timeout-ms "send" {"cmd" "send" :timeout_ms 5000}))
             (= 60000 (light-rt/compute-ctl-timeout-ms "put" {"cmd" "put"}))
             (= 121000 (light-rt/compute-ctl-timeout-ms "put" {"cmd" "put" "timeout_ms" 120000}))
             (= 30000 (light-rt/compute-ctl-timeout-ms "export-state" {"cmd" "export-state"}))))
    (is (= 46000 (light-rt/compute-ctl-timeout-ms "import-state" {"cmd" "import-state" "timeout-ms" 45000})))))

;; =============================================================================
;; Section: v02322_hotfix
;; =============================================================================

(def ^:private gen-subnet
  (gen/elements ["global"
                 "devnet.bitecho.org"
                 "devnet.bitecho.org/team"
                 "devnet.bitecho.org/dev"
                 "devnet.bitecho.org/infra"
                 "bitecho.org/team"
                 "bitecho.org/dev"
                 "chat/simon-nexus-axiom"]))

(def ^:private gen-semver
  (gen/elements ["0.23.20" "0.23.21" "0.23.22" "0.23.23" "0.24.0"]))

(defn- make-cid-64
  [n]
  (let [hex #?(:clj (format "%064x" (biginteger (abs (long n))))
               :cljs (let [s (.toString (js/Math.abs (long n)) 16)]
                       (str (apply str (repeat (max 0 (- 64 (count s))) "0")) s)))]
    (subs hex (max 0 (- (count hex) 64)))))

(def ^:private v02322-pqc-deploy-auth
  (delay
    (let [prov (pqc/default-mldsa65-provider)
          mk (fn [tag]
               (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))]
                 {:signer-pk (:public-key kp) :signer-sk (:private-key kp)
                  :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))}))
          s1 (mk "v02322-pqc-s1")
          s2 (mk "v02322-pqc-s2")
          s3 (mk "v02322-pqc-s3")
          ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk s1) (:signer-pk s2) (:signer-pk s3)]))
          ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))]
      {:prov prov :s1 s1 :s2 s2 :ms-desc ms-desc :ms-pid ms-pid})))

(defn- make-signed-pointer
  [auth {:keys [seq target-version code-target-cid target-cid light-node-cid include-seq?]
         :or {include-seq? true}}]
  (let [{:keys [prov s1 s2 ms-desc ms-pid]} auth
        base (cond-> {:network "devnet"
                      :author-pubkey ms-pid
                      :params {}}
               include-seq? (assoc :seq seq)
               (some? target-version) (assoc :target-version target-version)
               (some? code-target-cid) (assoc :code-target-cid code-target-cid)
               (some? target-cid) (assoc :target-cid target-cid)
               (some? light-node-cid) (assoc :light-node-cid light-node-cid))
        canon (app-rel/canonical-config-pointer-map base)
        pbytes (crypto/canonical-signing-bytes (app-rel/canonical-config-pointer-signing-payload canon))
        sign-m (fn [s]
                 (:proof (principal/sign-principal-proof
                          {:signer-alg :mldsa65 :signer-pk (:signer-pk s) :signer-sk (:signer-sk s) :context :pointer}
                          pbytes prov)))
        pf {:principal-id ms-pid
            :signer-alg :multisig-mldsa65
            :multisig-descriptor ms-desc
            :member-proofs [(sign-m s1) (sign-m s2)]
            :context :pointer}]
    (assoc base :principal-proof pf)))

;; =============================================================================
;; 1. Sticky --subnet-id Startup Authority Override (Rule 1 + Rule 5)
;; =============================================================================

(defspec ^{:doc "Startup --subnet-id overrides differing persisted :subnet-id with counted Rule 5 :diagnose while preserving petnames/sessions."}
  sticky-subnet-id-startup-override-spec 40
  (prop/for-all [persisted-sub gen-subnet
                 explicit-sub (gen/one-of [(gen/return nil) (gen/return "") gen-subnet])
                 extra-sub gen-subnet]
                (let [kp (crypto/generate-keypair "v02322-subnet-override-seed")
                      pub-hex (basalt/bytes->hex (:public kp))
                      st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                                         {:subnet-id persisted-sub})
                              (assoc :petnames {"nexus" "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"}
                                     :sessions {"sess-1" {:state "open" :peer-pubkey "aa"}}))
                      actual-persisted (:subnet-id st0)
                      res (hub-dispatch/reconcile-startup-subnet-id st0 explicit-sub [extra-sub])
                      st1 (:state res)
                      trimmed (when (and (string? explicit-sub) (not (str/blank? explicit-sub)))
                                (str/trim explicit-sub))
                      explicit-global? (= "global" trimmed)
                      override? (and (some? trimmed) (not explicit-global?) (not= trimmed actual-persisted))
                      status-res (hub-dispatch/handle-command st1 {"cmd" "status"} (:private kp))
                      resp (hub-common/fx-reply status-res)]
                  (if explicit-global?
                    (and (false? (:ok? res))
                         (true? (:blocked? res))
                         (= :legacy-global-subnet-retired (:error res))
                         (pos? (long (get-in st1 [:diagnostics :legacy-global-subnet-rejected] 0)))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :legacy-global-subnet-rejected (:reason %)))
                               (:effects res)))
                    (and (true? (:ok? res))
                         (= (:petnames st0) (:petnames st1))
                         (= (:sessions st0) (:sessions st1))
                         (contains? (:subscribed-subnets st1) extra-sub)
                         (= config/version (get resp "version"))
                         (if override?
                           (and (true? (:reconciled? res))
                                (= trimmed (:subnet-id st1))
                                (= trimmed (get resp "subnet_id"))
                                (contains? (:subscribed-subnets st1) trimmed)
                                (= 1 (get-in st1 [:diagnostics :subnet-id-reconciled]))
                                (some #(and (= :fx/diagnose (:fx/type %))
                                            (= :subnet-id-reconciled (:reason %)))
                                      (:effects res)))
                           (and (false? (:reconciled? res))
                                (= actual-persisted (:subnet-id st1))
                                (= actual-persisted (get resp "subnet_id"))
                                (zero? (long (or (get-in st1 [:diagnostics :subnet-id-reconciled]) 0)))
                                (empty? (:effects res)))))))))

;; =============================================================================
;; 2. Subscribed-Subnet Admission (Directed + Broadcast)
;; =============================================================================

(defspec ^{:doc "handle-wire-payload admits both directed and broadcast envelopes matching primary :subnet-id or :subscribed-subnets."}
  subscribed-subnet-admission-directed-and-broadcast-spec 30
  (prop/for-all [directed? gen/boolean
                 target-case (gen/elements [:primary :subscribed :unsubscribed])]
                (let [alice-kp (crypto/generate-keypair "v02322-alice-sub-seed")
                      bob-kp (crypto/generate-keypair "v02322-bob-sub-seed")
                      alice-pub (basalt/bytes->hex (:public alice-kp))
                      bob-pub (basalt/bytes->hex (:public bob-kp))
                      primary-sub "devnet.bitecho.org"
                      subscribed-sub "bitecho.org/team"
                      unsubscribed-sub "bitecho.org/other-unsubscribed"
                      env-sub (case target-case
                                :primary primary-sub
                                :subscribed subscribed-sub
                                :unsubscribed unsubscribed-sub)
                      bob-st (-> (hub-pers/init-light-state {:pubkey-hex bob-pub}
                                                            {:subnet-id primary-sub})
                                 (assoc :subscribed-subnets #{primary-sub subscribed-sub}))
                      wire-env (if directed?
                                 {:subnet-id env-sub
                                  :event {:bitecho/type :session-ack
                                          :protocol-version 1
                                          :session-id "sess-test-1"
                                          :seq 1
                                          :from alice-pub
                                          :to bob-pub
                                          :subnet-id env-sub}}
                                 {:subnet-id env-sub
                                  :event {:bitecho/type :p2p-broadcast
                                          :protocol-version 1
                                          :sender alice-pub
                                          :seq 1
                                          :msg-id "bcast-test-1"
                                          :subnet-id env-sub
                                          :text "hello"}})
                      res (hub-dispatch/handle-wire-payload bob-st wire-env (:private bob-kp))
                      dropped-mismatch? (= "subnet-mismatch" (hub-common/fx-reply res "error"))]
                  (if (= target-case :unsubscribed)
                    (and dropped-mismatch?
                         (= 1 (long (or (get-in res [:state :diagnostics :subnet-mismatch-dropped]) 0))))
                    (and (not dropped-mismatch?)
                         (zero? (long (or (get-in res [:state :diagnostics :subnet-mismatch-dropped]) 0))))))))

;; =============================================================================
;; 3. Monotonic :pointer/seq Auto-Updater Gate (RELEASE.md §5)
;; =============================================================================

(defspec ^{:doc "Monotonic :pointer/seq auto-updater gate accepts higher :seq + distinct CID regardless of semver, no-ops equal :seq + same CID, and refuses lower :seq."}
  monotonic-pointer-seq-updater-gate-spec 50
  (prop/for-all [last-seq (gen/choose 1 50)
                 seq-delta (gen/choose -5 5)
                 cur-ver gen-semver
                 target-ver gen-semver
                 same-cid? gen/boolean]
                (let [auth @v02322-pqc-deploy-auth
                      pub-hex (:ms-pid auth)
                      cur-cid (make-cid-64 1001)
                      new-cid (if same-cid? cur-cid (make-cid-64 2002))
                      ptr-seq (max 0 (+ last-seq seq-delta))
                      ptr (make-signed-pointer auth {:seq ptr-seq
                                                     :target-version target-ver
                                                     :code-target-cid new-cid})
                      st0 (app-rel/init-light-updater-state {:node-id "v02322-test-node"
                                                             :artifact-role :light-node
                                                             :current-version cur-ver
                                                             :current-cid cur-cid
                                                             :last-applied-seq last-seq
                                                             :trusted-deploy-authorities #{pub-hex}})
                      [st1 effs1] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen
                                                                         :pointer ptr
                                                                         :generation 1})]
                  (cond
        ;; Lower :seq -> strict downgrade refusal with :light-update-non-monotonic-seq
                    (< ptr-seq last-seq)
                    (and (= :watching (:phase st1))
                         (not (some #(= :fetch-bundle-blob (:action %)) effs1))
                         (= 1 (get-in st1 [:diagnostics :light-update-non-monotonic-seq]))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :light-update-non-monotonic-seq (:reason %)))
                               effs1))

        ;; Equal :seq + same CID -> clean no-op (zero fetch, zero diagnose)
                    (and (= ptr-seq last-seq) same-cid?)
                    (and (= :watching (:phase st1))
                         (not (some #(= :fetch-bundle-blob (:action %)) effs1))
                         (not (some #(= :fx/diagnose (:fx/type %)) effs1)))

        ;; Equal :seq + different CID -> sequence reuse refused
                    (and (= ptr-seq last-seq) (not same-cid?))
                    (and (= :watching (:phase st1))
                         (not (some #(= :fetch-bundle-blob (:action %)) effs1))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :light-update-non-monotonic-seq (:reason %)))
                               effs1))

        ;; Higher :seq + same CID -> clean no-op, advances last-applied-seq
                    (and (> ptr-seq last-seq) same-cid?)
                    (and (= :watching (:phase st1))
                         (= ptr-seq (:last-applied-seq st1))
                         (= ptr-seq (:active-config-seq st1))
                         (not (some #(= :fetch-bundle-blob (:action %)) effs1))
                         (not (some #(= :fx/diagnose (:fx/type %)) effs1)))

        ;; Higher :seq + distinct 64-char CID -> triggers update REGARDLESS of semver!
                    :else
                    (and (= :fetching-https (:phase st1))
                         (some #(and (= :fetch-bundle-blob (:action %))
                                     (= new-cid (:cid %)))
                               effs1))))))

(deftest legacy-pointer-without-seq-falls-back-to-semver-test
  (testing "Legacy pointer without :seq falls back cleanly to semver check"
    (let [auth @v02322-pqc-deploy-auth
          pub-hex (:ms-pid auth)
          cur-cid (make-cid-64 111)
          new-cid (make-cid-64 222)
          st0 (app-rel/init-light-updater-state {:node-id "legacy-test"
                                                 :artifact-role :light-node
                                                 :current-version "0.23.21"
                                                 :current-cid cur-cid
                                                 :trusted-deploy-authorities #{pub-hex}})
          ptr-up (make-signed-pointer auth {:include-seq? false
                                            :target-version "0.23.22"
                                            :code-target-cid new-cid})
          ptr-down (make-signed-pointer auth {:include-seq? false
                                              :target-version "0.23.20"
                                              :code-target-cid new-cid})
          [st-up effs-up] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr-up :generation 1})
          [st-down effs-down] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr-down :generation 1})]
      (is (and (= :fetching-https (:phase st-up))
               (some #(= :fetch-bundle-blob (:action %)) effs-up)
               (= :watching (:phase st-down))))
      (is (some #(= :light-update-non-monotonic-version (:reason %)) effs-down)))))

(deftest v02322-version-and-persistence-whitelist-test
  (testing "config/version is bumped to 0.23.28"
    (is (= "0.23.28" config/version)))
  (testing "browser persistence sanitizer preserves :subnet-id-startup-override diagnostic"
    (let [sanitized (browser/sanitize-state-for-persistence
                     {:subnet-id "devnet.bitecho.org"
                      :light-state {:subnet-id "devnet.bitecho.org"
                                    :diagnostics {:subnet-id-startup-override 1}}})]
      (is (= 1 (get-in sanitized [:light-state :diagnostics :subnet-id-startup-override])))))
  #?(:clj
     (testing "/ctl server socket error listener guard is present in node_main.cljs"
       (let [node-src (slurp "src/bitecho/node_main.cljs")]
         (is (str/includes? node-src "ctl-socket-error"))
         (is (str/includes? node-src "(.on server \"connection\""))))))
