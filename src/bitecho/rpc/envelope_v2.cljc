(ns bitecho.rpc.envelope-v2
  "BIP-059 Phase A Wave S4b: Pre-Shaped Internal Call/Reply Converters & Design-Only
   Envelope v2 (`:v 2`) Closed 8-Family `type-table` + 12 Cross-Runtime Golden Vectors.
   - Phase A wire remains 100% v1 unchanged (zero wire break).
   - `v1-req->internal-call` / `internal-call->v1-req` and `v1-res->internal-reply` /
     `internal-reply->v1-res` perform lossless roundtrip conversion for `:rpc-req`,
     `:peer-rpc-req` (`BPR1:`), `:rpc-res`, and `:peer-rpc-res`.
   - Design-only Envelope v2 (`:v 2`) defines the closed 8-family `:t` `type-table`
     (`:rpc/call`, `:rpc/reply`, `:tx/intent`, `:record/put`, `:gossip/msg`,
      `:session/msg`, `:chain/consensus`, `:cas/chunk`) with fail-closed validation and
     mandatory `:dtls-attestation` wire-stripping on `:chain/consensus`.
   - `0` atoms, `0` wall-clock, `0` `pr-str`, `0` SCI/Edamame, `0` direct `:diagnostics` updates."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.registry :as registry]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Pre-Shaped Internal Call/Reply Lossless Converters (Live Phase A)
;; =============================================================================

(defn- diag-fx
  ([code detail] (diag-fx code :error detail))
  ([code severity detail]
   (merge {:fx/type :fx/diagnose
           :code code
           :severity severity}
          detail)))

(defn v1-req->internal-call
  "Losslessly converts a Phase-A v1 `:rpc-req` or `BPR1:` `:peer-rpc-req` frame into
   the pre-shaped internal `:rpc/call` body while preserving `:wire-kind` and extra fields."
  [req]
  (when (map? req)
    (let [wire-kind (or (:bitecho/type req) (:type req) :rpc-req)
          base-keys #{:bitecho/type :type :req-id :op :payload :ts-ms :dedup-id :grant :payment :voucher :meta}
          extras (apply dissoc req base-keys)]
      (cond-> {:t :rpc/call
               :id (:req-id req)
               :op (:op req)
               :payload (:payload req)
               :wire-kind wire-kind}
        (contains? req :ts-ms) (assoc :ts-ms (:ts-ms req))
        (contains? req :dedup-id) (assoc :idem-key (:dedup-id req))
        (contains? req :grant) (assoc :grant (:grant req))
        (contains? req :payment) (assoc :payment (:payment req))
        (contains? req :voucher) (assoc :voucher (:voucher req))
        (contains? req :meta) (assoc :meta (:meta req))
        (seq extras) (assoc :v1-extras extras)))))

(defn internal-call->v1-req
  "Losslessly converts an internal `:rpc/call` body back into its exact Phase-A v1
   `:rpc-req` or `:peer-rpc-req` dual-framed wire map (always stamping both `:bitecho/type`
   and `:type` per the BIP-057 Phase 3 dual-framing contract)."
  [ic]
  (when (and (map? ic) (= :rpc/call (:t ic)))
    (let [wk (or (:wire-kind ic) :rpc-req)
          base (cond-> {:bitecho/type wk
                        :type wk
                        :req-id (:id ic)
                        :op (:op ic)
                        :payload (:payload ic)}
                 (contains? ic :ts-ms) (assoc :ts-ms (:ts-ms ic))
                 (contains? ic :idem-key) (assoc :dedup-id (:idem-key ic))
                 (contains? ic :grant) (assoc :grant (:grant ic))
                 (contains? ic :payment) (assoc :payment (:payment ic))
                 (contains? ic :voucher) (assoc :voucher (:voucher ic))
                 (contains? ic :meta) (assoc :meta (:meta ic)))]
      (if (map? (:v1-extras ic))
        (merge (:v1-extras ic) base)
        base))))

(defn v1-res->internal-reply
  "Losslessly converts a Phase-A v1 `:rpc-res` or `BPR1:` `:peer-rpc-res` frame into
   the pre-shaped internal `:rpc/reply` body."
  [res]
  (when (map? res)
    (let [wire-kind (or (:bitecho/type res) (:type res) :rpc-res)
          base-keys #{:bitecho/type :type :req-id :op :ok? :data :error :settlement-receipt :diagnose}
          extras (apply dissoc res base-keys)]
      (cond-> {:t :rpc/reply
               :in-reply-to (:req-id res)
               :op (:op res)
               :ok? (boolean (:ok? res))
               :wire-kind wire-kind}
        (contains? res :data) (assoc :data (:data res))
        (contains? res :error) (assoc :error (:error res))
        (contains? res :settlement-receipt) (assoc :settlement-receipt (:settlement-receipt res))
        (contains? res :diagnose) (assoc :diagnose (:diagnose res))
        (seq extras) (assoc :v1-extras extras)))))

(defn internal-reply->v1-res
  "Losslessly converts an internal `:rpc/reply` body back into its exact Phase-A v1
   `:rpc-res` or `:peer-rpc-res` dual-framed wire map (always stamping both `:bitecho/type`
   and `:type` per the BIP-057 Phase 3 dual-framing contract)."
  [ir]
  (when (and (map? ir) (= :rpc/reply (:t ir)))
    (let [wk (or (:wire-kind ir) :rpc-res)
          base (cond-> {:bitecho/type wk
                        :type wk
                        :req-id (:in-reply-to ir)
                        :op (:op ir)
                        :ok? (boolean (:ok? ir))}
                 (contains? ir :data) (assoc :data (:data ir))
                 (contains? ir :error) (assoc :error (:error ir))
                 (contains? ir :settlement-receipt) (assoc :settlement-receipt (:settlement-receipt ir))
                 (contains? ir :diagnose) (assoc :diagnose (:diagnose ir)))]
      (if (map? (:v1-extras ir))
        (merge (:v1-extras ir) base)
        base))))

;; =============================================================================
;; 2. Design-Only Envelope v2 (`:v 2`) Closed 8-Family `type-table`
;; =============================================================================

(def envelope-v2-type-table
  "Closed 8-family Envelope v2 (`:v 2`) type registry (BIP-059 §4, design-only in Phase A).
   `:chain/consensus` marks `:dtls-attestation` as shell-local only (`:wire-strip-keys`)."
  {:rpc/call        {:required-keys [:id :op :payload]
                     :optional-keys [:ts-ms :idem-key :grant :payment :meta]
                     :wire-strip-keys #{}
                     :phase :b}
   :rpc/reply       {:required-keys [:in-reply-to :op :ok?]
                     :optional-keys [:data :error :settlement-receipt]
                     :wire-strip-keys #{}
                     :phase :b}
   :tx/intent       {:required-keys [:tx-id :sender :ops :nonce]
                     :optional-keys [:fee-ech :grant :sig]
                     :wire-strip-keys #{}
                     :phase :b}
   :record/put      {:required-keys [:subnet :path :seq :target-cid]
                     :optional-keys [:mode :prev-cid :authority :proof]
                     :wire-strip-keys #{}
                     :phase :b}
   :gossip/msg      {:required-keys [:subnet :msg-id :seq :body]
                     :optional-keys [:key-epoch :suite-id :sender :sig]
                     :wire-strip-keys #{}
                     :phase :b}
   :session/msg     {:required-keys [:session-id :counter :ciphertext]
                     :optional-keys [:kem-ct :sender :ratchet-pub]
                     :wire-strip-keys #{}
                     :phase :b}
   :chain/consensus {:required-keys [:epoch :view :kind :block-cid]
                     :optional-keys [:qc :voter :sig]
                     :wire-strip-keys #{:dtls-attestation}
                     :phase :b}
   :cas/chunk       {:required-keys [:cid :offset :bytes]
                     :optional-keys [:total-bytes :media-type]
                     :wire-strip-keys #{}
                     :phase :b}})

(defn strip-wire-only-fields
  "Removes shell-local non-wire fields (such as `:dtls-attestation`) before canonical
   Fressian encoding or signing so wire bytes and digests are strictly invariant."
  [env]
  (if-not (map? env)
    env
    (let [spec (get envelope-v2-type-table (:t env))
          strip-ks (or (:wire-strip-keys spec) #{:dtls-attestation})]
      (apply dissoc env (conj strip-ks :dtls-attestation)))))

(defn validate-envelope-v2
  "Fail-closed validator for design-only Envelope v2 (`:v 2`) frames.
   When `{:from-wire? true}` is supplied, rejects any wire-injected `:dtls-attestation`."
  ([env] (validate-envelope-v2 env {}))
  ([env {:keys [from-wire?]}]
   (cond
     (not (map? env))
     {:ok? false :error :env2-malformed :effects [(diag-fx :env2-malformed {})]}

     (not= 2 (:v env))
     {:ok? false :error :env2-unsupported-version
      :effects [(diag-fx :env2-unsupported-version {:version (:v env)})]}

     (not (contains? envelope-v2-type-table (:t env)))
     {:ok? false :error :env2-unknown-type
      :effects [(diag-fx :env2-unknown-type {:type (:t env)})]}

     (and (true? from-wire?) (contains? env :dtls-attestation))
     {:ok? false :error :env2-wire-dtls-attestation-forbidden
      :effects [(diag-fx :env2-wire-dtls-attestation-forbidden {:type (:t env)})]}

     :else
     (let [spec (get envelope-v2-type-table (:t env))
           missing (vec (remove #(contains? env %) (:required-keys spec)))]
       (if (seq missing)
         {:ok? false :error :env2-missing-required-fields
          :missing missing
          :effects [(diag-fx :env2-missing-required-fields {:type (:t env) :missing missing})]}
         {:ok? true
          :envelope (strip-wire-only-fields env)})))))

(defn canonical-envelope-v2-bytes
  "Encodes a validated Envelope v2 map into canonical Fressian bytes after stripping
   shell-local `:dtls-attestation` (`0` `pr-str`)."
  [env]
  (fressian/encode-canonical (registry/canonicalize-call-payload (strip-wire-only-fields env))))

(defn canonical-envelope-v2-sha256
  "Computes lowercase 64-hex SHA-256 over canonical Fressian bytes of `env`."
  [env]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 (canonical-envelope-v2-bytes env)))))

(defn sample-envelope-v2
  "Builds a valid deterministic Envelope v2 sample for any of the 8 closed `:t` families."
  ([family] (sample-envelope-v2 family {}))
  ([family {:keys [epoch] :or {epoch 100}}]
   (let [ep (if (schema/nat-int-val? epoch) (long epoch) 100)
         cid0 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
         cid1 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
     (case family
       :rpc/call {:v 2 :t :rpc/call :id "call-001" :op :chain-state :payload {:local-only? true} :ts-ms 1797900000000}
       :rpc/reply {:v 2 :t :rpc/reply :in-reply-to "call-001" :op :chain-state :ok? true :data {:epoch ep}}
       :tx/intent {:v 2 :t :tx/intent :tx-id cid0 :sender "echp1sender" :ops [{:op :transfer :amount 10}] :nonce 1}
       :record/put {:v 2 :t :record/put :subnet "bitecho.org/dev" :path "plans/test.edn" :seq 1 :target-cid cid0 :mode :put}
       :gossip/msg {:v 2 :t :gossip/msg :subnet "chat/simon-nexus-axiom" :msg-id cid0 :seq 1 :body {:text "hello"}}
       :session/msg {:v 2 :t :session/msg :session-id "sess-01" :counter 1 :ciphertext "01020304"}
       :chain/consensus {:v 2 :t :chain/consensus :epoch ep :view 1 :kind :vote :block-cid cid1}
       :cas/chunk {:v 2 :t :cas/chunk :cid cid0 :offset 0 :bytes "68656c6c6f" :total-bytes 5}
       nil))))

;; =============================================================================
;; 3. 12 Deterministic Cross-Runtime Golden Vectors (`GV-CALL-01..08`, `GV-ENV2-01..04`)
;; =============================================================================

(def golden-vectors
  "12 deterministic cross-runtime golden vectors verified byte-identically on JVM and CLJS:
   - `GV-CALL-01..08`: live v1 <-> internal Call/Reply lossless roundtrip + canonical SHA-256.
   - `GV-ENV2-01..04`: design-only Envelope v2 (`:v 2`) validation + canonical Fressian SHA-256."
  [{:id "GV-CALL-01"
    :kind :call-v1
    :desc "Free :rpc-req :chain-state call"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-01" :op :chain-state :payload {:local-only? true} :ts-ms 1797900000001}
    :expected-sha256 "516749cb24326f955eab986a9098041b12542c3890d58d66358767dd881310d8"}
   {:id "GV-CALL-02"
    :kind :call-v1
    :desc "Paid :rpc-req :blob-get-chunk with Spend-DAC voucher"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-02" :op :blob-get-chunk
           :payload {:cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :offset 0 :length 65536}
           :voucher {:dac-id "dac-01" :seq 1 :nonce "n-01"}
           :ts-ms 1797900000002}
    :expected-sha256 "f7303f7d983a9f02995dada6221d01dfaf03ee2a0b2171283c629cedc23e3086"}
   {:id "GV-CALL-03"
    :kind :call-v1
    :desc "Storage :rpc-req :blob-put payload"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-03" :op :blob-put
           :payload {:bytes-hex "6269746563686f" :media-type "application/octet-stream" :subnet "bitecho.org/dev"}
           :ts-ms 1797900000003}
    :expected-sha256 "ee87f72ba9f96b5753d55f243be9c2a380da8677eceaa12bbd21f3618929c780"}
   {:id "GV-CALL-04"
    :kind :call-v1
    :desc "Paid :rpc-req :datalog-query with gateway payment"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-04" :op :datalog-query
           :payload {:datalog {:where [["?e" ":pointer/path" "?p"]]}}
           :payment {:dac-id "dac-dl-1" :max-price-ech 25}
           :ts-ms 1797900000004}
    :expected-sha256 "986f8c3b7ccbe7875f66e8c6d33d2984b10d22f44d7eeeafb6ccc6fe9d1df8fe"}
   {:id "GV-CALL-05"
    :kind :call-v1
    :desc "BPR1: :peer-rpc-req :devops/status with dedup-id and grant"
    :wire {:bitecho/type :peer-rpc-req :type :peer-rpc-req :req-id "gv-05" :dedup-id "dev-05" :op :devops/status
           :payload {:unit "bitecho-infra"}
           :grant {:grant/id "g-05" :grant/kind :devops}
           :ts-ms 1797900000005}
    :expected-sha256 "4c9a86ad782769ed40e85113e2a43671b5bfc787ec2e196e30d5383257b13d8a"}
   {:id "GV-CALL-06"
    :kind :reply-v1
    :desc "Paid :rpc-res ok with settlement receipt"
    :wire {:bitecho/type :rpc-res :type :rpc-res :req-id "gv-04" :op :datalog-query :ok? true
           :data {:count 1 :rows [["p1"]]}
           :settlement-receipt {:receipt-id "rcpt-04" :actual-charge-ech 10 :burn-ech 10}}
    :expected-sha256 "6b3aa10392a5fb225cb52e5d54683dc957dd1e65a6733f6c52f2fd466640bdc7"}
   {:id "GV-CALL-07"
    :kind :reply-v1
    :desc "Fail-closed :rpc-res error reply"
    :wire {:bitecho/type :rpc-res :type :rpc-res :req-id "gv-07" :op :blob-put :ok? false
           :error :storage-voucher-insufficient}
    :expected-sha256 "25cd1f1755af74d1893391a88e11944981a99b13f8179fe5ccfd391ebaf4f6c8"}
   {:id "GV-CALL-08"
    :kind :reply-v1
    :desc "BPR1: :peer-rpc-res :plugin.echo/run reply"
    :wire {:bitecho/type :peer-rpc-res :type :peer-rpc-res :req-id "gv-08" :op :plugin.echo/run :ok? true
           :data {:echo "hello-world"}}
    :expected-sha256 "56930d0b550b7434e901fd0c414a71a1a2e46c7881cf9e023ebd3759cea333ce"}
   {:id "GV-ENV2-01"
    :kind :env2
    :desc "Design-only Envelope v2 :rpc/call"
    :envelope (sample-envelope-v2 :rpc/call {:epoch 331000})
    :expected-sha256 "1621fc4a9fea43554b263020cade3c7e09fc2f9e5a5ef32234fd875536250a58"}
   {:id "GV-ENV2-02"
    :kind :env2
    :desc "Design-only Envelope v2 :record/put"
    :envelope (sample-envelope-v2 :record/put {:epoch 331000})
    :expected-sha256 "5899679fc279184691418492c0b5f74e4d3a7e98b422ee2d7bd51da345a39ebd"}
   {:id "GV-ENV2-03"
    :kind :env2
    :desc "Design-only Envelope v2 :chain/consensus (with :dtls-attestation strip invariance)"
    :envelope (sample-envelope-v2 :chain/consensus {:epoch 331000})
    :expected-sha256 "01406405949f5fc2abff768f85da9e7b392f9c5b995bcd1d36158d5e5523ef8c"}
   {:id "GV-ENV2-04"
    :kind :env2
    :desc "Design-only Envelope v2 :cas/chunk"
    :envelope (sample-envelope-v2 :cas/chunk {:epoch 331000})
    :expected-sha256 "1c1e4297ad91164bb49b33cde4bfa6d2fa78fa5c1a6653cd5eaa3a5f9fa099bf"}])

(defn verify-golden-vector
  "Verifies a single golden vector: lossless roundtrip + validation + canonical SHA-256 match."
  [{:keys [id kind wire envelope expected-sha256]}]
  (case kind
    :call-v1
    (let [ic (v1-req->internal-call wire)
          back (internal-call->v1-req ic)
          sha (registry/canonical-payload-sha256 ic)]
      {:ok? (and (= wire back) (or (nil? expected-sha256) (= expected-sha256 sha)))
       :id id
       :roundtrip-ok? (= wire back)
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    :reply-v1
    (let [ir (v1-res->internal-reply wire)
          back (internal-reply->v1-res ir)
          sha (registry/canonical-payload-sha256 ir)]
      {:ok? (and (= wire back) (or (nil? expected-sha256) (= expected-sha256 sha)))
       :id id
       :roundtrip-ok? (= wire back)
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    :env2
    (let [v (validate-envelope-v2 envelope)
          sha (canonical-envelope-v2-sha256 envelope)
          sha-stripped (canonical-envelope-v2-sha256 (assoc envelope :dtls-attestation {:peer-fp "00:11"}))]
      {:ok? (and (:ok? v)
                 (= sha sha-stripped)
                 (or (nil? expected-sha256) (= expected-sha256 sha)))
       :id id
       :valid? (:ok? v)
       :strip-invariant? (= sha sha-stripped)
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    {:ok? false :id id :error :unknown-golden-vector-kind}))
