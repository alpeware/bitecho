(ns bitecho.wave28b-light-node-shared-test
  "Wave 28B (Northstar S2/S6 payback): RED-first generative & contract tests for
   cross-runtime `hydrate-pointer-readthrough!`, `replicate-published-pointer!`,
   `handle-rotate-principal!`, `handle-provision-or-rotate-kem-keys!`, and
   Stage-C passphrase/kem-seq helpers in `bitecho.shell.light-node-shared`,
   plus static Northstar ratchets."
  (:require [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.set :as set])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (clojure.test.check — Rule 1 RED-first)
;; =============================================================================

(defspec ^{:doc "extract-cmd-passphrase-opts resolves passphrase and file aliases with cmd-map taking precedence over opts."}
  prop-extract-cmd-passphrase-opts-precedence 50
  (prop/for-all [cmd-pw (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])
                 opt-pw (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])
                 file-key (gen/elements ["keystore_passphrase_file" "keystore-passphrase-file" "passphrase_file" "passphrase-file"])
                 cmd-file (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])
                 opt-file (gen/one-of [(gen/return nil) (gen/not-empty gen/string-alphanumeric)])]
                (let [cmd-map (cond-> {}
                                cmd-pw (assoc "passphrase" cmd-pw)
                                cmd-file (assoc file-key cmd-file))
                      opts (cond-> {}
                             opt-pw (assoc :passphrase opt-pw)
                             opt-file (assoc :keystore-passphrase-file opt-file))
                      res (ln-shared/extract-cmd-passphrase-opts cmd-map opts)]
                  (and (= (or cmd-pw opt-pw) (:passphrase res))
                       (= (or cmd-file opt-file) (:passphrase-file res))))))

(defspec ^{:doc "parse-positive-kem-seq accepts positive integers/numeric strings, returns nil on nil, and :invalid otherwise."}
  prop-parse-positive-kem-seq-invariants 50
  (prop/for-all [kind (gen/elements [:nil :pos-int :pos-str :zero :neg-int :bad-str])
                 n (gen/choose 1 100000)]
                (let [raw (case kind
                            :nil nil
                            :pos-int n
                            :pos-str (str " " n " ")
                            :zero 0
                            :neg-int (- n)
                            :bad-str (str "bad-" n))
                      res (ln-shared/parse-positive-kem-seq raw)]
                  (case kind
                    :nil (nil? res)
                    (:pos-int :pos-str) (= (long n) res)
                    (= :invalid res)))))

(defspec ^{:doc "hydrate-pointer-readthrough! verifies fetched artifact-cid bytes fail-closed and counts CID mismatches."}
  prop-hydrate-pointer-readthrough-artifact-cid-verify 40
  (prop/for-all [payload (gen/not-empty gen/string-alphanumeric)
                 tamper? gen/boolean]
                (let [bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid bs)
                      served (if tamper? (fressian/utf8->bytes (str payload "-tampered")) bs)
                      sa (atom {:subnet-id "devnet.bitecho.org"})
                      out (volatile! nil)]
                  (ln-shared/hydrate-pointer-readthrough!
                   sa "artifact-get" {"cmd" "artifact-get" "cid" cid} ["https://ns1.bitecho.org/relay/v1"]
                   {:url-encode identity
                    :get-bytes! (fn [_url _path _sub _timeout cb] (cb {:ok? true :bytes served}))
                    :get-string! (fn [_url _path _sub _timeout cb] (cb nil))
                    :parse-json (fn [_] nil)}
                   #(vreset! out %))
                  (if tamper?
                    (and (nil? (get-in @out [:artifact-blobs cid]))
                         (= 1 (get-in @out [:diagnostics :remote-blob-cid-mismatch])))
                    (and (some? (get-in @out [:artifact-blobs cid]))
                         (nil? (get-in @out [:diagnostics :remote-blob-cid-mismatch])))))))

(defn- make-capability-publish-fixture
  [cap-id]
  (let [kp (crypto/generate-keypair)
        pk-hex (fressian/bytes->hex (:public-key kp))
        sk (:private-key kp)
        st0 (hub-pers/init-light-state {:pubkey pk-hex}
                                       {:subnet-id "bitecho.org/lab-01"
                                        :subscribed-subnets #{"bitecho.org/lab-01"}
                                        :epoch 42})
        pub-res (hub-dispatch/handle-command
                 st0
                 {"cmd" "capability-publish"
                  "subnet_id" "bitecho.org/lab-01"
                  "capability_id" cap-id
                  "capability_type" "storage/blob-pinning"
                  "price_echo" 10
                  "burn_floor" 1
                  "seq" 1}
                 sk)]
    {:state-atom (atom (:state pub-res))
     :pub-res pub-res
     :pubkey-hex pk-hex
     :privkey-bytes sk}))

(defspec ^{:doc "replicate-published-pointer! fails closed on payment/enforce RPC errors without invoking legacy HTTP."}
  prop-replicate-published-pointer-fails-closed-on-rpc-enforce 20
  (prop/for-all [status (gen/elements [402 403 409])
                 rpc-err (gen/elements [:payment-required :spend-dac-denied :unauthorized-pointer-path :pointer-seq-stale])]
                (let [{:keys [state-atom pub-res pubkey-hex privkey-bytes]} (make-capability-publish-fixture "cap-rpc-enforce")
                      legacy-called? (volatile! false)
                      out (volatile! nil)]
                  (ln-shared/replicate-published-pointer!
                   state-atom "capability-publish"
                   (assoc pub-res :blob-auth-identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes})
                   "https://ns1.bitecho.org/relay/v1"
                   {:bytes-pred fressian/bytes?
                    :storage-rpc-put! (fn [_ _ _ _ cb] (cb {:ok? false :status status :rpc-error rpc-err :rpc-res {:ok? false :error rpc-err} :stage :blob}))
                    :post-legacy-blob! (fn [& _] (vreset! legacy-called? true))
                    :post-legacy-pointer! (fn [& _] (vreset! legacy-called? true))}
                   #(vreset! out %))
                  (and (false? @legacy-called?)
                       (false? (:ok? @out))
                       (= status (:status @out))
                       (= (name rpc-err) (:error @out))
                       (= 1 (get-in @state-atom [:diagnostics :remote-pointer-publish-failed]))))))

;; =============================================================================
;; 2. Deterministic Contract Tests
;; =============================================================================

(deftest hydrate-pointer-readthrough-list-and-fallback-contract-test
  (testing "artifact-list readthrough hydrates pointers and skips cleanly when relay list is empty"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          out (volatile! nil)]
      (ln-shared/hydrate-pointer-readthrough!
       sa "artifact-list" {"cmd" "artifact-list" "subnet_id" "bitecho.org/dev"} []
       {:url-encode identity
        :get-string! (fn [& _] (throw (ex-info "should-not-run" {})))
        :get-bytes! (fn [& _] (throw (ex-info "should-not-run" {})))
        :parse-json (fn [_] nil)}
       #(vreset! out %))
      (is (= @sa @out))))

  (testing "replicate-published-pointer! falls back to legacy HTTP with counted diagnostic when credentials absent"
    (let [{:keys [state-atom pub-res]} (make-capability-publish-fixture "cap-legacy")
          out (volatile! nil)]
      (ln-shared/replicate-published-pointer!
       state-atom "capability-publish" pub-res
       "https://ns1.bitecho.org/relay/v1"
       {:bytes-pred fressian/bytes?
        :post-legacy-blob! (fn [_url _bs _hdrs cb] (cb {:status 200 :body "ok"}))
        :post-legacy-pointer! (fn [_url _edn cb] (cb {:status 200 :body "ok"}))}
       #(vreset! out %))
      (is (true? (:ok? @out)))
      (is (= :publish-pointer (:stage @out)))
      (is (= 1 (get-in @state-atom [:diagnostics :capability-publish-legacy-http-fallback]))))))

(deftest rotate-principal-and-kem-keys-guard-contract-test
  (testing "handle-rotate-principal! fails closed on missing passphrase and corrupt existing keystore"
    (let [sa (atom {:epoch 10 :subnet-id "devnet.bitecho.org"})
          out1 (volatile! nil)
          out2 (volatile! nil)]
      (ln-shared/handle-rotate-principal!
       {} sa {:pubkey-hex "pk"} nil {}
       {:resolve-passphrase! (constantly {:passphrase nil :diagnostics []})
        :format-error (fn [detail] {"ok" false "error" "keystore-unlock-failed" "detail" detail})}
       #(vreset! out1 %))
      (is (false? (:ok? @out1)))
      (is (= "missing-passphrase" (get-in @out1 [:response "detail"])))
      (ln-shared/handle-rotate-principal!
       {"passphrase" "secret"} sa {:pubkey-hex "pk"} nil {}
       {:resolve-passphrase! (constantly {:passphrase "secret" :diagnostics []})
        :ensure-enc-file! (constantly "/tmp/keystore.enc.edn")
        :file-exists? (constantly true)
        :read-utf8! (constantly "{:corrupt true}")
        :format-error (fn [detail] {"ok" false "error" "keystore-unlock-failed" "detail" detail})}
       #(vreset! out2 %))
      (is (false? (:ok? @out2)))
      (is (= "existing-keystore-unlock-failed" (get-in @out2 [:response "detail"])))))

  (testing "handle-provision-or-rotate-kem-keys! fails closed on missing keystore, missing passphrase, and bad kem-seq"
    (let [sa (atom {:epoch 10})
          o1 (volatile! nil)
          o2 (volatile! nil)
          o3 (volatile! nil)]
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase "pw" :diagnostics []})
        :enc-file-path (constantly "/tmp/no-ks.edn")
        :file-exists? (constantly false)}
       #(vreset! o1 %))
      (is (= "encrypted-keystore-required" (get-in @o1 [:response "error"])))
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase nil :diagnostics []})
        :enc-file-path (constantly "/tmp/ks.edn")
        :file-exists? (constantly true)}
       #(vreset! o2 %))
      (is (= "keystore-unlock-failed" (get-in @o2 [:response "error"])))
      (ln-shared/handle-provision-or-rotate-kem-keys!
       "provision-kem-keys" {"kem_seq" "not-a-num"} sa {} {}
       {:resolve-passphrase! (constantly {:passphrase "pw" :diagnostics []})
        :enc-file-path (constantly "/tmp/ks.edn")
        :file-exists? (constantly true)
        :read-utf8! (constantly "{}")}
       #(vreset! o3 %))
      (is (= "invalid-kem-seq" (get-in @o3 [:response "error"]))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

#?(:clj
   (deftest wave28b-static-northstar-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")
           defn-set (fn [src]
                      (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[({]+)" src))))
           common (set/intersection (defn-set nm) (defn-set ln))]
       (testing "common defn ceiling <= 7 and shell atom ceilings strictly held"
         (is (<= (count common) 7) (str "Expected <= 7 common defns, got " (count common) ": " (sort common)))
         (is (<= (count (re-seq #"(?m)^\s*\(def(?:once)?\s+.*\(atom\b" sh)) 1))
         (is (<= (count (re-seq #"\(atom\b" sh)) 18))
         (is (not (re-find #"\"node:" sh))))

       (testing "both shells wire all Wave 28B ln-shared orchestrators"
         (doseq [call ["ln-shared/hydrate-pointer-readthrough!"
                       "ln-shared/replicate-published-pointer!"
                       "ln-shared/handle-rotate-principal!"
                       "ln-shared/handle-provision-or-rotate-kem-keys!"]]
           (is (str/includes? nm call) (str "node_main.cljs missing " call))
           (is (str/includes? ln call) (str "shell/light_node.clj missing " call)))))))
