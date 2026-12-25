(ns bitecho.wave30b-env2-outbound-wiring-test
  "Wave 30B (Stage C Flip #1 Prerequisite Wiring — W1–W5, strictly default-OFF):
   RED-first generative & contract tests for:
   - W1: `identity->mldsa65-signer` (live `:live-mldsa65-atom` + graceful `nil` fallback for legacy Ed25519-only identities)
   - W2: `record-peer-env2-capability` (in-memory N-1 peer v2 cap tracking, zero pin persistence)
   - W3: Single-authority `hub-dispatch/handle-command` outbound Envelope v2 upgrade + Storage-RPC `build-outbound-env2-opts`
   - W4: `apply-config-pointer-env2-override` & `resolve-light-node-effective-env2-policy` (CLI explicit `--envelope-v2-emit=false` always wins over `:domains :envelope-v2`)
   - W5: `hub-ops/exec-status` `envelope_v2` counters (`env2_tx_count`, `env2_rx_count`, `env2_fallback_v1_count`, `env2_rejected_count`)"
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.args :as args]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.set :as set])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-pqc-test-identity
  []
  (let [ed (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public ed))
        sk (:private ed)
        dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))]
    {:pubkey-hex pk-hex
     :privkey-bytes sk
     :principal-id pid
     :mldsa65-pk-hex (basalt/bytes->hex (:public-key dsa-kp))
     :mldsa65-privkey-bytes (:private-key dsa-kp)
     :state (hub-pers/init-light-state {:pubkey pk-hex}
                                       {:subnet-id "devnet.bitecho.org"
                                        :subscribed-subnets #{"devnet.bitecho.org"}
                                        :epoch 344700})}))

(def ^:private gen-nonblank-id
  (gen/fmap #(str "p" (apply str %))
            (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789")) 2 10)))

;; =============================================================================
;; W1: Signer extraction & legacy Ed25519-only graceful nil fallback
;; =============================================================================

(defspec ^{:doc "W1: identity->mldsa65-signer extracts canonical :mldsa65 signer (honoring :live-mldsa65-atom) and returns nil cleanly for legacy Ed25519-only identities."}
  prop-identity-to-mldsa65-signer-and-legacy-fallback 15
  (prop/for-all [use-live-atom? gen/boolean
                 legacy-only? gen/boolean]
                (let [base (make-pqc-test-identity)
                      ident (cond
                              legacy-only?
                              (dissoc base :mldsa65-pk-hex :mldsa65-privkey-bytes :principal-id)

                              use-live-atom?
                              (let [rot (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
                                    rot-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key rot)))]
                                (assoc base :live-mldsa65-atom
                                       (atom {:mldsa65-pk-hex (basalt/bytes->hex (:public-key rot))
                                              :mldsa65-privkey-bytes (:private-key rot)
                                              :principal-id rot-pid})))

                              :else base)
                      signer (ln-shared/identity->mldsa65-signer ident)]
                  (if legacy-only?
                    (nil? signer)
                    (and (map? signer)
                         (= :mldsa65 (:signer-alg signer))
                         (some? (:signer-pk signer))
                         (some? (:signer-sk signer))
                         (string? (:principal-id signer))
                         (if use-live-atom?
                           (= (:principal-id @(:live-mldsa65-atom ident)) (:principal-id signer))
                           (= (:principal-id base) (:principal-id signer))))))))

;; =============================================================================
;; W2 + W4: Peer capability N-1 tracking & CLI > Config-Pointer > Default
;; =============================================================================

(defspec ^{:doc "W4: resolve-light-node-effective-env2-policy enforces strict precedence: explicit CLI --envelope-v2-emit=false ALWAYS wins over verified :domains :envelope-v2 pointer override; default is strictly OFF."}
  prop-config-pointer-env2-precedence-cli-false-always-wins 40
  (prop/for-all [cli-explicit? gen/boolean
                 cli-emit? gen/boolean
                 ptr-present? gen/boolean
                 ptr-emit? gen/boolean]
                (let [cli-opts (cond-> {:envelope-v2-read? true
                                        :envelope-v2-emit? (if cli-explicit? cli-emit? false)
                                        :envelope-v2-pin-enforce? false
                                        :envelope-v2-pin-persist? false}
                                 cli-explicit? (assoc :envelope-v2-explicit-cli-keys #{:envelope-v2-emit?}))
                      st0 {:subnet-id "devnet.bitecho.org"}
                      st1 (if ptr-present?
                            (ln-shared/apply-config-pointer-env2-override
                             st0
                             {:domains {:envelope-v2 {:envelope-v2-read? true
                                                      :envelope-v2-emit? ptr-emit?
                                                      :envelope-v2-pin-enforce? false
                                                      :envelope-v2-pin-persist? false}}})
                            st0)
                      pol (ln-shared/resolve-light-node-effective-env2-policy st1 cli-opts)
                      expected-emit? (cond
                                       cli-explicit? cli-emit?
                                       ptr-present? ptr-emit?
                                       :else false)]
                  (and (true? (:ok? pol))
                       (= expected-emit? (boolean (:envelope-v2-emit? pol)))
                       (true? (:envelope-v2-read? pol))
                       (false? (:envelope-v2-pin-enforce? pol))
                       (false? (:envelope-v2-pin-persist? pol))))))

(defspec ^{:doc "W2: record-peer-env2-capability records in-memory {:min-v 1 :max-v 2} when env2_read=true without touching pins, and leaves v1-only/unknown peers absent."}
  prop-peer-env2-capability-n1-safe 30
  (prop/for-all [peer-id gen-nonblank-id
                 supports-v2? gen/boolean]
                (let [st0 {:subnet-id "devnet.bitecho.org"}
                      st1 (ln-shared/record-peer-env2-capability st0 peer-id supports-v2?)
                      cap (get-in st1 [:env2-state :peer-caps peer-id])]
                  (and (nil? (get-in st1 [:env2-state :tier-a-pins]))
                       (nil? (get-in st1 [:env2-state :tier-b-pins]))
                       (if supports-v2?
                         (= {:min-v 1 :max-v 2} cap)
                         (nil? cap))))))

;; =============================================================================
;; W3 + W5: Single-authority hub-dispatch/handle-command upgrade & status counters
;; =============================================================================

(defspec ^{:doc "W3+W5: maybe-upgrade-command-envelopes & handle-command stay :v1 (env2_tx_count=0) by default, emit verifiable :v2 + increment env2_tx_count when opted in with signer + v2 peer, and degrade deterministically to :v1 + increment env2_fallback_v1_count when peer is v1-only, signer is absent, or event family is v1-only."}
  prop-handle-command-env2-emit-fallback-and-status-counters 12
  (prop/for-all [mode (gen/elements [:default-off :opt-in-v2 :opt-in-v1-peer :opt-in-no-signer :opt-in-v1-only-event])]
                (let [{:keys [pubkey-hex privkey-bytes state] :as ident} (make-pqc-test-identity)
                      signer (ln-shared/identity->mldsa65-signer ident)
                      rpc-env {:protocol-version 1
                               :wire-format "fressian-v1"
                               :subnet-id "devnet.bitecho.org"
                               :agent-pubkey pubkey-hex
                               :event {:type :rpc-req
                                       :req-id "w30b-cmd-1"
                                       :op :pointer-get
                                       :subnet-id "devnet.bitecho.org"
                                       :payload {:subnet-id "devnet.bitecho.org" :path "docs/a"}}}
                      opts (case mode
                             :default-off
                             {:envelope-v2-emit? false
                              :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
                              :mldsa65-signer signer
                              :peer-id "https://ns1.bitecho.org"
                              :peer-supports-v2? true}

                             (:opt-in-v2 :opt-in-v1-only-event)
                             {:envelope-v2-emit? true
                              :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
                              :mldsa65-signer signer
                              :peer-id "https://ns1.bitecho.org"
                              :peer-supports-v2? true
                              :net-uri env2/default-net-uri
                              :epoch 344700}

                             :opt-in-v1-peer
                             {:envelope-v2-emit? true
                              :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
                              :mldsa65-signer signer
                              :peer-id "https://old-peer.example"
                              :peer-supports-v2? false
                              :net-uri env2/default-net-uri
                              :epoch 344700}

                             :opt-in-no-signer
                             {:envelope-v2-emit? true
                              :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
                              :mldsa65-signer nil
                              :peer-id "https://ns1.bitecho.org"
                              :peer-supports-v2? true
                              :net-uri env2/default-net-uri
                              :epoch 344700})
                      res (if (= mode :opt-in-v1-only-event)
                            (hub-dispatch/maybe-upgrade-command-envelopes
                             state [(assoc rpc-env :event {:type :legacy-unsupported-event :subnet-id "devnet.bitecho.org"})]
                             privkey-bytes opts)
                            (hub-dispatch/maybe-upgrade-command-envelopes state [rpc-env] privkey-bytes opts))
                      env (first (:net-envelopes res))
                      st' (:state res)
                      status-resp (:response (hub-ops/exec-status st' 1798033500000 nil))
                      ev2-status (get status-resp "envelope_v2")]
                  (and (some? env)
                       (map? ev2-status)
                       (case mode
                         :default-off
                         (and (not= 2 (:v env))
                              (= 0 (get ev2-status "env2_tx_count"))
                              (= 0 (get ev2-status "env2_fallback_v1_count")))

                         :opt-in-v2
                         (let [wire (core-mesh/encode-agent-envelope-wire env)
                               dec-res (env2/decode-envelope-v2-wire wire)
                               ver-res (when (:ok? dec-res)
                                         (env2/verify-envelope-v2 (:envelope dec-res) {:expected-net env2/default-net-uri}))]
                           (and (= 2 (:v env))
                                (true? (:ok? dec-res))
                                (true? (:ok? ver-res))
                                (= 1 (get ev2-status "env2_tx_count"))
                                (= 0 (get ev2-status "env2_fallback_v1_count"))))

                         (:opt-in-v1-peer :opt-in-no-signer :opt-in-v1-only-event)
                         (and (not= 2 (:v env))
                              (= 0 (get ev2-status "env2_tx_count"))
                              (= 1 (get ev2-status "env2_fallback_v1_count"))))))))

;; =============================================================================
;; W3 + W5: build-outbound-env2-opts & Storage-RPC real v2 wire test
;; =============================================================================

(deftest build-outbound-env2-opts-and-storage-rpc-real-v2-test
  (testing "build-outbound-env2-opts defaults OFF and emits real signed v2 Storage-RPC frames + increments env2_tx_count when opted in with v2 relay"
    (let [{:keys [pubkey-hex privkey-bytes state] :as ident} (make-pqc-test-identity)
          relay "https://ns1.bitecho.org"
          sa (atom (ln-shared/record-peer-env2-capability state relay true))
          off-opts (ln-shared/build-outbound-env2-opts sa ident {:envelope-v2-emit? false} {:peer-id relay})
          on-opts (ln-shared/build-outbound-env2-opts sa ident {:envelope-v2-emit? true
                                                                :envelope-v2-explicit-cli-keys #{:envelope-v2-emit?}}
                                                      {:peer-id relay})
          req {:type :rpc-req :req-id "w30b-rpc-1" :op :pointer-get :payload {:subnet-id "bitecho.org/dev" :path "docs/x"}}
          b-off (ln-shared/build-signed-storage-rpc-envelope
                 req (merge {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes} off-opts))
          b-on (ln-shared/build-signed-storage-rpc-envelope
                req (merge {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes} on-opts))]
      (is (false? (:envelope-v2-emit? off-opts)))
      (is (true? (:envelope-v2-emit? on-opts)))
      (is (some? (:mldsa65-signer on-opts)))
      (is (= :v1 (:wire-version b-off)))
      (is (= :v2 (:wire-version b-on)))
      (let [dec-on (env2/decode-envelope-v2-wire (:wire-bytes b-on))]
        (is (true? (:ok? dec-on)))
        (is (= 2 (get-in dec-on [:envelope :v])))))))

(deftest serve-opts-pointer-flip-and-live-hydrate-caller-shape-test
  (testing "Axiom M1 regression 1: serve default non-explicit :envelope-v2-emit? false does NOT overwrite config-pointer emit=true"
    (let [{:keys [pubkey-hex privkey-bytes state] :as ident} (make-pqc-test-identity)
          relay "https://ns1.bitecho.org"
          st-with-ptr (-> state
                          (ln-shared/apply-config-pointer-env2-override
                           {:domains {:envelope-v2 {:envelope-v2-emit? true}}})
                          (ln-shared/record-peer-env2-capability relay true))
          sa (atom st-with-ptr)
          ;; Live serve opts parsed without --envelope-v2-emit flag carry default false & empty explicit set
          serve-opts (args/parse-light-node-args ["serve"] {})
          resolved (ln-shared/build-outbound-env2-opts sa ident serve-opts (assoc serve-opts :peer-id relay))
          req {:type :rpc-req :req-id "w30b-m1-serve-1" :op :pointer-get
               :payload {:subnet-id "bitecho.org/dev" :path "docs/m1"}}
          env (hub-dispatch/wrap-agent-event-with-opts
               core-mesh/wrap-agent-event req pubkey-hex privkey-bytes nil resolved)
          ;; Explicit CLI --envelope-v2-emit=false MUST still win over pointer
          explicit-false-opts (args/parse-light-node-args ["serve" "--envelope-v2-emit=false"] {})
          resolved-off (ln-shared/build-outbound-env2-opts
                        sa ident explicit-false-opts (assoc explicit-false-opts :peer-id relay))
          env-off (hub-dispatch/wrap-agent-event-with-opts
                   core-mesh/wrap-agent-event req pubkey-hex privkey-bytes nil resolved-off)]
      (is (false? (:envelope-v2-emit? serve-opts)))
      (is (empty? (:envelope-v2-explicit-cli-keys serve-opts)))
      (is (true? (:envelope-v2-emit? resolved)))
      (is (= :mldsa65 (get-in resolved [:mldsa65-signer :signer-alg])))
      (is (= 2 (:v env)))
      (is (false? (:envelope-v2-emit? resolved-off)))
      (is (not= 2 (:v env-off)))))

  (testing "Axiom M1 regression 2: live hydrate caller shape {:state-atom :identity :pubkey-hex :privkey-bytes} propagates pointer-flipped v2 opts into Storage-RPC + env2_tx_count"
    (let [{:keys [pubkey-hex privkey-bytes state] :as ident} (make-pqc-test-identity)
          relay "https://ns1.bitecho.org"
          st-with-ptr (-> state
                          (ln-shared/apply-config-pointer-env2-override
                           {:domains {:envelope-v2 {:envelope-v2-emit? true}}})
                          (ln-shared/record-peer-env2-capability relay true))
          sa (atom st-with-ptr)
          captured-wire (atom nil)
          live-caller-opts {:state-atom sa :identity ident
                            :pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}
          done-res (atom nil)]
      (ln-shared/fetch-and-hydrate-artifact-blob!
       nil sa relay "0000000000000000000000000000000000000000000000000000000000000000"
       live-caller-opts
       {:send-http-rpc! (fn [_endpoint wire-bytes _rpc-req cb]
                          (reset! captured-wire wire-bytes)
                          (cb {:ok? false :error :simulated-stop}))
        :legacy-get-blob! (fn [_ _ cb] (cb {:ok? false :error :simulated-stop}))}
       #(reset! done-res %))
      (let [dec-wire (env2/decode-envelope-v2-wire @captured-wire)]
        (is (true? (:ok? dec-wire)))
        (is (= 2 (get-in dec-wire [:envelope :v])))
        (is (= 1 (get-in (hub-ops/exec-status @sa 1000) [:response "envelope_v2" "env2_tx_count"])))))))

#?(:clj
   (deftest wave30b-static-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")
           defn-set (fn [src] (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[({]+)" src))))
           common (set/intersection (defn-set nm) (defn-set ln))]
       (testing "zero new atoms and common defn ceiling <= 7 strictly held"
         (is (<= (count common) 7))
         (is (<= (count (re-seq #"(?m)^\s*\(def(?:once)?\s+.*\(atom\b" sh)) 1))
         (is (<= (count (re-seq #"\(atom\b" sh)) 18))
         (is (not (re-find #"\"node:" sh))))
       (testing "both light-node shells wire Wave 30B outbound env2 opts without raw CLI merge overwrite"
         (is (str/includes? nm "ln-shared/build-outbound-env2-opts"))
         (is (str/includes? ln "ln-shared/build-outbound-env2-opts"))
         (is (str/includes? nm "ln-shared/apply-config-pointer-env2-override"))
         (is (not (str/includes? nm "(merge (ln-shared/build-outbound-env2-opts")))
         (is (not (str/includes? ln "(merge (ln-shared/build-outbound-env2-opts")))))))
