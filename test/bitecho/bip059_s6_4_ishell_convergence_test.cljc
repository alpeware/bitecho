(ns bitecho.bip059-s6-4-ishell-convergence-test
  "BIP-059-S6-4 Strict TDD tests:
   1. Model-based `clojure.test.check` command-sequence tests for single-authority
      generation-fenced shell lifecycle (`bitecho.shell.runtime-adapter`) including
      stale-generation callbacks and failure injection across all 6 `:fx/*` families.
   2. Pure cross-platform `bootstrap.txt` / `bootstrap.edn` codec parity
      (`bitecho.shell.bootstrap-codec`) with §5.7 bootstrap acyclicity.
   3. Pure cross-platform keystore/identity load & migration state machine
      (`bitecho.shell.identity-shared`).
   4. Static purity & atom-reduction ratchet."
  (:require #?(:clj [bitecho.shell.http :as http-shell])
            #?(:clj [bitecho.shell.identity :as shell-id])
            #?(:clj [clojure.java.io :as io])
            #?(:cljs [bitecho.shell.node :as node-shell])
            #?(:cljs [bitecho.shell.server-shared :as server-shared])
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.runtime :as runtime]
            [bitecho.shell :as shell]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [bitecho.shell.identity-shared :as id-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-lifecycle-cmd
  (gen/one-of
   [(gen/return {:op :dial-start})
    (gen/fmap (fn [offset] {:op :dial-open :gen-offset offset})
              (gen/elements [-2 -1 0 1]))
    (gen/fmap (fn [[offset err]] {:op :dial-fail :gen-offset offset :error err})
              (gen/tuple (gen/elements [-2 -1 0 1])
                         (gen/elements [:ice-timeout :dtls-failed :relay-503])))
    (gen/fmap (fn [[offset reason]] {:op :close :gen-offset offset :reason reason})
              (gen/tuple (gen/elements [-2 -1 0 1])
                         (gen/elements [:peer-reset :idle-timeout :shutdown])))
    (gen/return {:op :reconnect})
    (gen/fmap (fn [req-id] {:op :persist-start :req-id req-id})
              (gen/elements [:p1 :p2 :p3]))
    (gen/fmap (fn [[offset req-id]] {:op :persist-ack :gen-offset offset :req-id req-id})
              (gen/tuple (gen/elements [-1 0 1]) (gen/elements [:p1 :p2 :p3])))
    (gen/fmap (fn [[offset req-id err]] {:op :persist-fail :gen-offset offset :req-id req-id :error err})
              (gen/tuple (gen/elements [-1 0 1])
                         (gen/elements [:p1 :p2 :p3])
                         (gen/elements [:disk-full :io-error])))]))

(deftest prop-shell-lifecycle-generation-fencing-and-zero-silent-drops-test
  (testing "Model-based command-sequence invariant: monotonic generation, stale callbacks always diagnosed, zero split-authority liveness"
    (let [res (tc/quick-check
               50
               (prop/for-all [cmds (gen/vector gen-lifecycle-cmd 1 35)]
                             (loop [st (rt-adapter/init-shell-lifecycle {:peer-id :ns1})
                                    rem-cmds cmds]
                               (if (empty? rem-cmds)
                                 (and (>= (:generation st) 0)
                                      (contains? #{:idle :dialing :open :closed :degraded} (:phase st))
                                      (= (rt-adapter/connected? st) (= :open (:phase st)))
                                      (:ok? (runtime/sanitize-persist-durable {:epoch 1 :peer-id :ns1})))
                                 (let [raw-cmd (first rem-cmds)
                                       cur-gen (:generation st)
                                       ev (if (contains? raw-cmd :gen-offset)
                                            (-> raw-cmd
                                                (dissoc :gen-offset)
                                                (assoc :generation (max 0 (+ cur-gen (:gen-offset raw-cmd)))))
                                            raw-cmd)
                                       [st' fx] (rt-adapter/transition-shell-lifecycle st ev)
                                       ev-gen (:generation ev)
                                       stale? (and (some? ev-gen)
                                                   (contains? #{:dial-open :dial-fail :close :persist-ack :persist-fail} (:op ev))
                                                   (not= ev-gen cur-gen))
                                       diag-fx (filter #(= :fx/diagnose (:fx/type %)) fx)]
                                   (and (>= (:generation st') cur-gen)
                                        (contains? #{:idle :dialing :open :closed :degraded} (:phase st'))
                                        (if stale?
                                          (and (= (:phase st') (:phase st))
                                               (= (:generation st') cur-gen)
                                               (= (:ignored-stale st') (inc (:ignored-stale st)))
                                               (some #(= :stale-generation-ignored (:code %)) diag-fx))
                                          true)
                                        (recur st' (rest rem-cmds))))))))]
      (is (:result res) (str "Property failed: " (pr-str res))))))

(deftest ishell-platform-adapter-failure-injection-and-zero-silent-drops-test
  (testing "IShell make-platform-shell executes all 6 canonical :fx/* families, catches injected failures, and diagnoses invalid/unhandled effects"
    (let [seen (atom [])
          enqueued (atom [])
          enqueue! (fn [evs] (swap! enqueued into evs))
          adapter (rt-adapter/make-platform-shell
                   {:stream (fn [fx _enq]
                              (swap! seen conj (:fx/type fx))
                              (when (:fail? fx)
                                (throw (ex-info "injected-stream-failure" {:code :stream-boom}))))
                    :cas (fn [fx enq]
                           (swap! seen conj (:fx/type fx))
                           (enq [{:op :cas-done :cid (:cid fx)}]))
                    :persist (fn [fx enq]
                               (swap! seen conj (:fx/type fx))
                               (if (:fail? fx)
                                 (throw (ex-info "injected-disk-full" {:code :disk-full}))
                                 (enq [{:op :persist-ack :req-id (:req-id fx)}])))
                    :crypto (fn [fx _enq] (swap! seen conj (:fx/type fx)))
                    :timer (fn [fx _enq] (swap! seen conj (:fx/type fx)))
                    :telemetry (fn [fx _enq] (swap! seen conj (:fx/type fx)))})
          summary (shell/exec-effects!
                   adapter
                   [{:fx/type :fx/stream :op :send}
                    {:fx/type :fx/stream :op :send :fail? true}
                    {:fx/type :fx/cas :op :get :cid "abc"}
                    {:fx/type :fx/persist :op :save :req-id :r1}
                    {:fx/type :fx/persist :op :save :req-id :r2 :fail? true}
                    {:fx/type :fx/crypto :op :sign}
                    {:fx/type :fx/timer :op :schedule :ms 100}
                    {:fx/type :fx/telemetry :op :emit}
                    {:fx/type :fx/unknown-rogue :op :noop}]
                   enqueue!)]
      (is (= 8 (:executed summary)))
      (is (= 2 (:errors summary)))
      (is (= 1 (:invalid summary)))
      (is (= [:fx/stream :fx/stream :fx/cas :fx/persist :fx/persist :fx/crypto :fx/timer :fx/telemetry]
             @seen))
      (is (some #(= :cas-done (:op %)) @enqueued))
      (is (some #(= :persist-ack (:op %)) @enqueued))
      (is (= 2 (count (filter #(= :shell-effect-failed (:code %)) @enqueued))))
      (is (= 1 (count (filter #(= :invalid-shell-effect (:code %)) @enqueued))))))

  (testing "IShell adapter diagnoses missing handler cleanly (zero silent drops)"
    (let [enqueued (atom [])
          adapter (rt-adapter/make-platform-shell {:stream (fn [_ _] nil)})
          summary (shell/exec-effects!
                   adapter
                   [{:fx/type :fx/stream :op :send}
                    {:fx/type :fx/timer :op :schedule :ms 50}]
                   #(swap! enqueued into %))]
      (is (= 1 (:executed summary)))
      (is (= 1 (:unhandled summary)))
      (is (= 1 (count (filter #(= :unhandled-shell-effect (:code %)) @enqueued)))))))

(def ^:private sample-pk-64
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(def ^:private sample-fp
  (str/join ":" (repeat 32 "aa")))

(deftest bootstrap-codec-cross-platform-parity-test
  (testing "parse-bootstrap-txt and parse-bootstrap-edn produce identical canonical maps"
    (let [txt (str "Network: devnet\n"
                   "Domain: bitecho.org\n"
                   "Relay URL: https://ns1.bitecho.org\n"
                   "Treasury Public Key: " sample-pk-64 "\n"
                   "Custody Public Key: " sample-pk-64 "\n"
                   "Economy Enabled: true\n"
                   "Burn Floor: 100\n"
                   "Min Signaling Burn: 5\n\n"
                   "Node: node1\n"
                   "Cluster Address: 35.212.129.138:9001\n"
                   "Agent Ingress: 35.212.129.138:9101\n"
                   "Agent TCP Ingress: 35.212.129.138:9201\n"
                   "Agent HTTPS/Proxy Ingress: ns1.bitecho.org:443\n"
                   "Ed25519 Pubkey: " sample-pk-64 "\n"
                   "DTLS Fingerprint: " sample-fp "\n"
                   "ICE Credentials: ufrag=u1234 pwd=abcdefghijklmnopqrstuvwx\n")
          parsed-txt (boot-codec/parse-bootstrap-txt txt)
          parsed-edn (boot-codec/parse-bootstrap-edn
                      {:network :devnet
                       :domain "bitecho.org"
                       :relay-url "https://ns1.bitecho.org"
                       :treasury-pubkey sample-pk-64
                       :custody-pubkey sample-pk-64
                       :economy-enabled? true
                       :burn-floor 100
                       :min-signaling-burn 5
                       :nodes {:node1 {:ip "35.212.129.138"
                                       :port 9001
                                       :agent-port 9101
                                       :agent-tcp-port 9201
                                       :ingress-host "ns1.bitecho.org"
                                       :ingress-port 443
                                       :pubkey sample-pk-64
                                       :fingerprint sample-fp
                                       :ice-ufrag "u1234"
                                       :ice-pwd "abcdefghijklmnopqrstuvwx"}}})]
      (is (= parsed-edn parsed-txt))
      (is (= :devnet (:network parsed-txt)))
      (is (= 9201 (get-in parsed-txt [:nodes :node1 :agent-tcp-port])))
      (is (= "ns1.bitecho.org" (get-in parsed-txt [:nodes :node1 :ingress-host])))))

  (testing "parse-bootstrap-txt fails closed on empty, missing nodes, or invalid pubkey"
    (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                 (boot-codec/parse-bootstrap-txt "")))
    (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                 (boot-codec/parse-bootstrap-txt "Network: devnet\nvalidator=badkey\n")))
    (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                 (boot-codec/parse-bootstrap-txt
                  (str "Network: devnet\nTreasury Public Key: " sample-pk-64
                       "\nCustody Public Key: " sample-pk-64 "\n"))))))

(deftest identity-shared-pure-keystore-unlock-and-migration-test
  (testing "unlock-encrypted-keystore-map fails closed on missing/wrong passphrase and succeeds on valid keystore"
    (let [kp-map (crypto/generate-keypair)
          seed (kp/extract-ed25519-seed (:private kp-map))
          pub-hex (boot-codec/bytes->lower-hex (:public kp-map))
          sealed (kp/seal-keystore-edn {:pubkey pub-hex
                                        :seed-bytes seed
                                        :passphrase "s6-4-test-pass"
                                        :iterations kp/min-kdf-iterations
                                        :created-ms 1797917000000
                                        :metadata {:cert-pem "CERT"
                                                   :key-pem "KEY"
                                                   :fingerprint sample-fp
                                                   :ice-creds {:ufrag "u1" :pwd "abcdefghijklmnopqrstuvwx"}}})
          r-missing (id-shared/unlock-encrypted-keystore-map sealed nil)
          r-wrong (id-shared/unlock-encrypted-keystore-map sealed "wrong-pass")
          r-ok (id-shared/unlock-encrypted-keystore-map sealed "s6-4-test-pass")]
      (is (false? (:ok? r-missing)))
      (is (= :keystore-unlock-failed (:error r-missing)))
      (is (false? (:ok? r-wrong)))
      (is (= :keystore-unlock-failed (:error r-wrong)))
      (is (true? (:ok? r-ok)))
      (is (= :encrypted-keystore-0600 (:keystore-security-tier r-ok)))
      (is (= pub-hex (:pubkey-hex r-ok)))
      (is (= sample-fp (get-in r-ok [:metadata :fingerprint]))))))

#?(:clj
   (deftest static-s6-4-purity-acyclicity-and-atom-ratchet-test
     (testing "BIP-059-S6-4 static ratchet: 0 atoms/wall-clock in pure shared modules, §5.7 bootstrap acyclicity, strict atom reduction <= 300"
       (doseq [p ["src/bitecho/shell/runtime_adapter.cljc"
                  "src/bitecho/shell/bootstrap_codec.cljc"
                  "src/bitecho/shell/identity_shared.cljc"]]
         (let [src (slurp (io/file p))]
           (is (nil? (re-find #"\(atom\s" src)) (str p " must have 0 atoms"))
           (is (nil? (re-find #"System/currentTimeMillis|js/Date" src)) (str p " must have 0 wall-clock calls"))))
       (let [boot-src (slurp (io/file "src/bitecho/shell/bootstrap_codec.cljc"))]
         (is (nil? (re-find #"\[bitecho\.rpc\.|\[bitecho\.hub\.|\[bitecho\.storage\.|\[sci\.core" boot-src))
             "bootstrap_codec.cljc must remain §5.7 bootstrap leaf"))
       (let [src-files (->> (file-seq (io/file "src"))
                            (filter #(.isFile ^java.io.File %))
                            (filter #(re-find #"\.(clj|cljc|cljs)$" (.getName ^java.io.File %))))
             atom-count (reduce (fn [n ^java.io.File f]
                                  (+ n (count (re-seq #"\(atom\s" (slurp f)))))
                                0
                                src-files)]
         (is (<= atom-count 300)
             (str "BIP-059-S6-4 atom ratchet violated: expected <= 300 (down from 325), got " atom-count))))))

(deftest g-d1a-load-or-create-keystore-identity-all-4-modes-test
  (let [base-io (fn [disk-atom diag-atom]
                  {:ensure-dir! (fn [] nil)
                   :read-encrypted-keystore! (fn [] @disk-atom)
                   :write-encrypted-keystore! (fn [m] (reset! disk-atom m))
                   :on-diag! (fn [d] (swap! diag-atom conj d))
                   :normalize-fingerprint (fn [fp] (str/upper-case (str fp)))
                   :generate-cert! (fn [] {:cert-pem "CERT-GEN" :key-pem "KEY-GEN" :fingerprint sample-fp})
                   :generate-ice-creds! (fn [_fp] {:ufrag "ufrag123" :pwd "abcdefghijklmnopqrstuvwx"})})]
    (testing "Branch 0: fail-closed when encrypted keystore exists and passphrase is missing"
      (let [disk (atom {:v 1})
            diags (atom [])]
        (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                              #"Keystore load failed"
                              (id-shared/load-or-create-keystore-identity!
                               {:has-encrypted? true :passphrase nil :now-ms 1000}
                               (base-io disk diags))))
        (is (seq @diags))))

    (testing "Branch 1: :ephemeral-memory generates Ed25519 + ML-DSA-65 + KEM with zero disk writes"
      (let [disk (atom nil)
            diags (atom [])
            res (id-shared/load-or-create-keystore-identity!
                 {:has-encrypted? false :ephemeral-keystore? true :now-ms 1000}
                 (base-io disk diags))]
        (is (nil? @disk) "Ephemeral memory must perform zero disk writes")
        (is (= :ephemeral-memory (:mode res)))
        (is (= :ephemeral-memory (:tier res)))
        (is (true? (:ephemeral-keystore? res)))
        (is (some? (:mldsa65-keypair res)))
        (is (some? (get-in res [:pqc-live :principal-id])))
        (is (some? (get-in res [:kem-live :kem-keys])))
        (is (= "CERT-GEN" (:cert-pem res)))))

    (testing "Branch 2 & 4: :create-encrypted seals keystore and :unlock-encrypted unlocks or fails closed"
      (let [disk (atom nil)
            diags (atom [])
            created (id-shared/load-or-create-keystore-identity!
                     {:has-encrypted? false
                      :passphrase "g-d1a-pass-1"
                      :kdf-iterations kp/min-kdf-iterations
                      :generate-pqc-on-create? true
                      :now-ms 2000}
                     (base-io disk diags))
            unlocked (id-shared/load-or-create-keystore-identity!
                      {:has-encrypted? true
                       :passphrase "g-d1a-pass-1"
                       :now-ms 2001}
                      (base-io disk diags))]
        (is (map? @disk))
        (is (= :create-encrypted (:mode created)))
        (is (= :unlock-encrypted (:mode unlocked)))
        (is (= (:pubkey-hex created) (:pubkey-hex unlocked)))
        (is (= (:cert-pem created) (:cert-pem unlocked)))
        (is (= (get-in created [:pqc-live :principal-id])
               (get-in unlocked [:pqc-live :principal-id])))
        (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                              #"Keystore unlock failed"
                              (id-shared/load-or-create-keystore-identity!
                               {:has-encrypted? true
                                :passphrase "wrong-pass"
                                :now-ms 2002}
                               (base-io disk diags))))))

    (testing "Branch 3: :migrate-legacy-to-encrypted seals, verifies round-trip open, emits diagnostic, and enforces required fields"
      (let [kp-map (crypto/generate-keypair)
            pub-hex (boot-codec/bytes->lower-hex (:public kp-map))
            priv-hex (boot-codec/bytes->lower-hex (:private kp-map))
            legacy {:pubkey-hex pub-hex
                    :privkey-hex priv-hex
                    :cert-pem "LEGACY-CERT"
                    :key-pem "LEGACY-KEY"
                    :fingerprint sample-fp
                    :ice-creds {:ufrag "legufrag" :pwd "legacy-pwd-12345678901234"}}
            disk (atom nil)
            diags (atom [])
            migrated (id-shared/load-or-create-keystore-identity!
                      {:has-encrypted? false
                       :has-legacy-plaintext? true
                       :passphrase "g-d1a-migrate-pass"
                       :kdf-iterations kp/min-kdf-iterations
                       :legacy-map legacy
                       :enc-file-path "/tmp/keystore.enc.edn"
                       :require-legacy-dtls-ice? true
                       :now-ms 3000}
                      (base-io disk diags))]
        (is (= :migrate-legacy-to-encrypted (:mode migrated)))
        (is (= pub-hex (:pubkey-hex migrated)))
        (is (= "LEGACY-CERT" (:cert-pem migrated)))
        (is (some #(= :keystore-migrated-to-encrypted (:reason %)) @diags))
        (is (true? (:ok? (kp/open-keystore-edn @disk "g-d1a-migrate-pass"))))
        (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                              #"Corrupt node-identity.edn"
                              (id-shared/load-or-create-keystore-identity!
                               {:has-encrypted? false
                                :has-legacy-plaintext? true
                                :passphrase "g-d1a-migrate-pass"
                                :legacy-map {:pubkey-hex pub-hex :privkey-hex priv-hex}
                                :require-legacy-dtls-ice? true
                                :now-ms 3001}
                               (base-io disk diags))))))))

#?(:cljs
   (deftest g-d1a-shared-io-cell-and-node-lock-helpers-test
     (testing "server-shared/make-io-cell supports IDeref, IReset, and all ISwap arities"
       (let [c (server-shared/make-io-cell 10)]
         (is (= 10 @c))
         (is (= 20 (reset! c 20)))
         (is (= 21 (swap! c inc)))
         (is (= 26 (swap! c + 5)))
         (is (= 36 (swap! c + 4 6)))
         (is (= 46 (swap! c + 1 2 3 4)))))
     (testing "node-shell/pid-alive? detects current process and rejects invalid pids"
       (is (true? (node-shell/pid-alive? (.-pid js/process))))
       (is (false? (node-shell/pid-alive? 0)))
       (is (false? (node-shell/pid-alive? -1)))
       (is (false? (node-shell/pid-alive? nil))))))

#?(:clj
   (deftest g-d1a-shared-parse-private-key-pem-test
     (testing "http-shell/parse-private-key-pem delegates to shell-id/parse-private-key-pem and parses EC, Ed25519, and RSA PKCS#8 PEMs"
       (is (identical? shell-id/parse-private-key-pem http-shell/parse-private-key-pem))
       (doseq [alg ["EC" "Ed25519" "RSA"]]
         (let [kpg (java.security.KeyPairGenerator/getInstance alg)
               _ (when (= alg "RSA") (.initialize kpg 2048))
               kp (.generateKeyPair kpg)
               pem (shell-id/encode-private-key-pem (.getPrivate kp))
               parsed (shell-id/parse-private-key-pem pem)]
           (is (some? parsed) (str "Failed to parse " alg " PKCS#8 PEM"))
           (is (java.util.Arrays/equals (.getEncoded (.getPrivate kp))
                                        (.getEncoded ^java.security.PrivateKey parsed))))))))
