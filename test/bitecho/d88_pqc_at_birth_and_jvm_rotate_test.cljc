(ns bitecho.d88-pqc-at-birth-and-jvm-rotate-test
  "FOLLOWUP-PQC-IDENTITY-AT-BIRTH (`Simon GO Axiom seq 2441`, Strict TDD Rules 1, 2, 5):
   - Fresh encrypted `keystore.enc.edn` creation auto-provisions an independent ML-DSA-65
     (`echp1...`) companion keypair at birth across both JVM (`shell/identity.clj`) and
     Node.js (`node_main.cljs`).
   - JVM `shell/light_node.clj` implements `rotate-principal` parity (fresh upgrade + idempotent
     resubmit without regenerating the ML-DSA-65 seed)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [bitecho.hub.persistence :as hub-pers])
            #?(:clj [bitecho.light-node.runtime :as light-rt])
            #?(:clj [bitecho.shell.identity :as identity])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            #?(:clj [clojure.java.io :as io])
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

(def ^:private gen-seed-32
  (gen/fmap (fn [bs]
              #?(:clj (byte-array bs)
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector (gen/choose 0 255) 32)))

(deftest prop-fresh-mldsa65-metadata-roundtrip-and-independence-test
  (testing "Generative (Rule 1): generate-fresh-mldsa65-metadata produces valid echp1... principal, round-trips through seal/open-keystore-edn, and is idempotent under provision-keystore-mldsa65"
    (let [res (tc/quick-check
               15
               (prop/for-all [ed-seed gen-seed-32
                              dsa-seed gen-seed-32]
                             (let [pass "test-pqc-birth-pass-2026"
                                   ed-kp (crypto/pure-ed25519-keypair ed-seed)
                                   ed-pub-hex (basalt/bytes->hex (:public ed-kp))
                                   fresh (kp/generate-fresh-mldsa65-metadata {:mldsa65-seed-bytes dsa-seed})
                                   sealed (when (:ok? fresh)
                                            (kp/seal-keystore-edn {:pubkey ed-pub-hex
                                                                   :seed-bytes ed-seed
                                                                   :passphrase pass
                                                                   :iterations kp/min-kdf-iterations
                                                                   :created-ms 1797434000000
                                                                   :metadata (:metadata-patch fresh)}))
                                   opened (when sealed (kp/open-keystore-edn sealed pass))
                                   mldsa (when (:ok? opened) (kp/open-keystore-mldsa65 opened))
                                   idemp (when sealed
                                           (kp/provision-keystore-mldsa65 {:keystore-map sealed
                                                                           :passphrase pass
                                                                           :now-ms 1797434001000}))]
                               (and (true? (:ok? fresh))
                                    (str/starts-with? (:principal-id fresh) "echp1")
                                    (true? (:ok? (bech32m/bech32m->principal (:principal-id fresh))))
                                    (= "mldsa65" (:sig-alg fresh))
                                    (= (str/lower-case (fressian/bytes->hex dsa-seed))
                                       (:seed-hex fresh))
                                    (true? (:ok? opened))
                                    (true? (:ok? mldsa))
                                    (true? (:present? mldsa))
                                    (= (:principal-id fresh) (:principal-id mldsa))
                                    (= (:pk-hex fresh) (:pk-hex mldsa))
                                    (true? (:ok? idemp))
                                    (true? (:already-provisioned? idemp))
                                    (false? (:modified? idemp))
                                    (= (:principal-id fresh) (:principal-id idemp))))))]
      (is (:pass? res) (pr-str res)))))

#?(:clj
   (defn- delete-tree!
     [^java.io.File root]
     (when (.exists root)
       (doseq [f (reverse (file-seq root))]
         (.delete f)))))

#?(:clj
   (deftest jvm-pqc-at-birth-and-rotate-principal-parity-test
     (testing "Fresh JVM encrypted keystore auto-provisions ML-DSA-65 at birth and persists identically across reload"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-pqc-birth-" (into-array FileAttribute [])))
             pass "pqc-birth-secret-2026"]
         (try
           (let [id1 (identity/load-key-provider-identity! (.getAbsolutePath tmp-dir) :light-node {:passphrase pass})
                 id2 (identity/load-key-provider-identity! (.getAbsolutePath tmp-dir) :light-node {:passphrase pass})]
             (is (true? (:ok? id1)))
             (is (= :encrypted-keystore-0600 (:keystore-security-tier id1)))
             (is (string? (:principal-id id1)))
             (is (str/starts-with? (:principal-id id1) "echp1"))
             (is (= "mldsa65" (:sig-alg id1)))
             (is (some? (:mldsa65-pk-hex id1)))
             (is (true? (:ok? id2)))
             (is (= (:principal-id id1) (:principal-id id2)))
             (is (= (:pubkey-hex id1) (:pubkey-hex id2)))
             ;; Idempotent JVM rotate-principal on already-PQC-at-birth keystore preserves exact principal-id
             (let [st0 (hub-pers/init-light-state id1 {:subnet-id "devnet.bitecho.org"})
                   sa (atom st0)
                   rot-res (@#'jvm-ln/handle-jvm-stage-c-verb!
                            "rotate-principal"
                            {"cmd" "rotate-principal" "passphrase" pass}
                            sa
                            id1
                            nil
                            {:state-dir (.getAbsolutePath tmp-dir)})]
               (is (true? (get-in rot-res [:response "ok"])) (pr-str rot-res))
               (is (true? (get-in rot-res [:response "already_rotated"])))
               (is (false? (get-in rot-res [:response "resubmitted"])) "offline resubmit must report false honestly")
               (is (= (:principal-id id1) (get-in rot-res [:state :principal-id])))
               (is (= "mldsa65" (get-in rot-res [:state :sig-alg])))
               (is (= (:principal-id id1) (get-in rot-res [:response "principal_id"])))
               (is (= "mldsa65" (get-in rot-res [:response "sig_alg"])))))
           (finally
             (delete-tree! tmp-dir)))))

     (testing "JVM rotate-principal upgrades a legacy Ed25519-only encrypted keystore and fails closed on missing/wrong passphrase"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-pqc-rot-" (into-array FileAttribute [])))
             pass "legacy-ks-secret-2026"
             id-dir (io/file tmp-dir "identity")
             enc-file (io/file id-dir "keystore.enc.edn")
             seed (crypto/random-bytes 32)
             provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
             sealed-legacy (kp/seal-keystore-edn {:pubkey (kp/public-key provider)
                                                  :seed-bytes seed
                                                  :passphrase pass
                                                  :iterations kp/min-kdf-iterations
                                                  :created-ms 1797434000000
                                                  :metadata {:fingerprint "aa:bb"}})]
         (try
           (.mkdirs id-dir)
           (spit enc-file (pr-str sealed-legacy))
           (let [loaded (identity/load-key-provider-identity! (.getAbsolutePath tmp-dir) :light-node {:passphrase pass})
                 st0 (hub-pers/init-light-state loaded {:subnet-id "devnet.bitecho.org"})
                 sa (atom st0)
                 missing-pw (@#'jvm-ln/handle-jvm-stage-c-verb!
                             "rotate-principal" {"cmd" "rotate-principal"} sa loaded nil
                             {:state-dir (.getAbsolutePath tmp-dir)})
                 wrong-pw (@#'jvm-ln/handle-jvm-stage-c-verb!
                           "rotate-principal" {"cmd" "rotate-principal" "passphrase" "wrong-pass"} sa loaded nil
                           {:state-dir (.getAbsolutePath tmp-dir)})
                 rot-res (@#'jvm-ln/handle-jvm-stage-c-verb!
                          "rotate-principal" {"cmd" "rotate-principal" "passphrase" pass} sa loaded nil
                          {:state-dir (.getAbsolutePath tmp-dir)})
                 reloaded (identity/load-key-provider-identity! (.getAbsolutePath tmp-dir) :light-node {:passphrase pass})]
             (is (nil? (:principal-id loaded)) "legacy encrypted keystore starts without ML-DSA-65")
             (is (false? (get-in missing-pw [:response "ok"])))
             (is (false? (get-in wrong-pw [:response "ok"])))
             (is (true? (get-in rot-res [:response "ok"])) (pr-str rot-res))
             (is (false? (boolean (get-in rot-res [:response "already_rotated"]))))
             (is (str/starts-with? (str (get-in rot-res [:response "principal_id"])) "echp1"))
             (is (= (get-in rot-res [:response "principal_id"]) (:principal-id reloaded)))
             (is (= "mldsa65" (:sig-alg reloaded)))
             ;; Live in-process :live-mldsa65-atom updated without reloading keystore
             (let [live-pqc (light-rt/identity->pqc-cmd-opts loaded)]
               (is (= (get-in rot-res [:response "principal_id"]) (:principal-id live-pqc)))
               (is (= (:mldsa65-pk-hex reloaded) (:mldsa65-pk-hex live-pqc)))
               (is (some? (:mldsa65-privkey-bytes live-pqc)))))
           (finally
             (delete-tree! tmp-dir)))))

     (testing "Node.js node_main.cljs delegates fresh encrypted keystore creation (kp/generate-fresh-mldsa65-metadata) via shell/identity_shared.cljc"
       (let [node-src (slurp "src/bitecho/node_main.cljs")
             id-shared-src (slurp "src/bitecho/shell/identity_shared.cljc")]
         (is (str/includes? node-src "id-shared/load-or-create-keystore-identity!"))
         (is (str/includes? id-shared-src "kp/generate-fresh-mldsa65-metadata"))))))
