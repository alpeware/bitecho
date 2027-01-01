(ns bitecho.test-envelope-helpers
  "Shared test-only Envelope v2 (`:v 2`) signer & wrapper helpers for Gate G-A (Wave 49b).
   Memoizes deterministic ML-DSA-65 keypairs per seed/privkey so generative `test.check`
   suites stay fast while exercising real ML-DSA-65 signed `:v 2` envelopes end-to-end."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.witness :as witness]
            [bitecho.core.admit :as admit]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.schema :as schema]
            [bitecho.storage.app-release :as app-rel]))

(defonce ^:private signer-cache (atom {}))

(defn signer-for-key
  "Returns a memoized deterministic ML-DSA-65 signer map for `key-or-seed` (byte-array or string)."
  [key-or-seed]
  (let [seed-bs (cond
                  (fressian/bytes? key-or-seed) (crypto/sha256 key-or-seed)
                  (string? key-or-seed) (crypto/sha256 (fressian/utf8->bytes key-or-seed))
                  :else (crypto/sha256 (fressian/utf8->bytes (str (or key-or-seed "default-test-mldsa65")))))
        cache-k (basalt/bytes->hex seed-bs)]
    (or (get @signer-cache cache-k)
        (let [kp (pqc/mldsa65-keygen-deterministic seed-bs)
              pk (:public-key kp)
              sk (:private-key kp)
              pid (:principal-id (principal/derive-principal-id :mldsa65 pk))
              signer {:signer-alg :mldsa65
                      :signer-pk pk
                      :signer-sk sk
                      :mldsa65-pk-hex (basalt/bytes->hex pk)
                      :mldsa65-privkey-bytes sk
                      :principal-id pid}]
          (swap! signer-cache assoc cache-k signer)
          signer))))

(defn v2-cmd-opts
  "Returns `handle-command` opts enabling real ML-DSA-65 `:v 2` envelope emission."
  ([priv-or-seed] (v2-cmd-opts priv-or-seed nil))
  ([priv-or-seed extra]
   (merge {:envelope-v2-emit? true
           :mldsa65-signer (signer-for-key priv-or-seed)}
          extra)))

(defn wrap-v2
  "Wraps `event` in a real ML-DSA-65 signed Envelope v2 (`:v 2`) using a deterministic signer
   derived from `privkey-bytes` (or `pubkey-hex`)."
  ([event pubkey-hex privkey-bytes]
   (wrap-v2 event pubkey-hex privkey-bytes nil nil))
  ([event pubkey-hex privkey-bytes dac]
   (wrap-v2 event pubkey-hex privkey-bytes dac nil))
  ([event pubkey-hex privkey-bytes dac opts]
   (let [signer (or (:mldsa65-signer opts)
                    (:signer opts)
                    (signer-for-key (or privkey-bytes pubkey-hex)))]
     (core-mesh/wrap-agent-event event pubkey-hex privkey-bytes dac
                                 (assoc (or opts {}) :mldsa65-signer signer)))))

(defn upgrade-env
  "Upgrades an internal `:v 1` agent envelope `{:agent-pubkey ... :event ...}` (or raw event map)
   into a real signed `:v 2` Envelope, preserving any outer `:subnet-id` and metadata hints."
  ([env] (upgrade-env env nil))
  ([env key-or-seed]
   (if (and (map? env) (= 2 (:v env)))
     env
     (let [inner (if (and (map? env) (map? (:event env)))
                   (cond-> (:event env)
                     (and (some? (:subnet-id env)) (nil? (:subnet-id (:event env))))
                     (assoc :subnet-id (:subnet-id env)))
                   env)
           pk (when (map? env) (or (:agent-pubkey env) (:sender env)))
           dac (when (map? env) (:dac env))
           v2 (wrap-v2 inner pk key-or-seed dac nil)]
       (if (and (map? v2) (meta env))
         (with-meta v2 (meta env))
         v2)))))

(defn rot-reg-for
  "Builds a test `:rotation-registry` linking each identity's Ed25519 hex pubkey
   to its deterministic ML-DSA-65 `:v 2` `:principal-id` (`echp1...`)."
  [& ids]
  (reduce (fn [acc id]
            (let [pk (or (:pubkey-hex id) (:pubkey id) (:pub-hex id) (:pub id)
                         (get-in id [:identity :pubkey-hex]) (get-in id [:identity :pubkey]))
                  sk (or (:privkey-bytes id) (:private-key id) (:private id) (:priv id)
                         (get-in id [:identity :privkey-bytes]))]
              (if (and (string? pk) sk)
                (let [norm (principal/normalize-principal pk {:allow-v0? true})
                      canon-pk (or (:principal-id norm) pk)
                      pid (:principal-id (signer-for-key sk))]
                  (-> acc
                      (assoc-in [:prev->new canon-pk] {:v1-id pid})
                      (assoc-in [:new->prev pid] {:prev-id canon-pk})))
                acc)))
          {:prev->new {} :new->prev {}}
          ids))

(defn kp->pk-hex
  "Returns lowercase hex string for a keypair's `:public` / `:public-key`."
  [kp]
  (let [pub (or (:public kp) (:public-key kp))]
    (if (string? pub)
      (schema/normalize-hex pub)
      (fressian/bytes->hex pub))))

(defn kp->sk
  "Returns a keypair's `:private` / `:private-key`."
  [kp]
  (or (:private kp) (:private-key kp)))

(defn make-spki-identity
  "Generates a deterministic Ed25519 test identity map `{:pubkey-hex <88-char-spki> :privkey <bytes>}`."
  [seed-str]
  (let [kp (crypto/generate-keypair seed-str)
        pub-hex (schema/normalize-pubkey-spki-hex (fressian/bytes->hex (:public kp)))]
    {:pubkey-hex pub-hex
     :privkey (:private kp)}))

#?(:clj
   (defn make-tmp-dir!
     "Creates a temporary directory for JVM tests."
     (^java.io.File [] (make-tmp-dir! "bitecho-test-"))
     (^java.io.File [prefix]
      (.toFile (java.nio.file.Files/createTempDirectory
                (str prefix)
                (into-array java.nio.file.attribute.FileAttribute []))))))

#?(:clj
   (defn delete-dir-recursively!
     "Recursively deletes a temporary test directory (ignoring missing/locked files)."
     [^java.io.File dir]
     (when (and dir (.exists dir))
       (doseq [^java.io.File f (reverse (file-seq dir))]
         (try (.delete f) (catch Exception _ nil))))))

(defn make-filled-bytes
  "Creates a platform byte array of length `n` filled with `fill-byte`."
  [n fill-byte]
  #?(:clj (let [arr (byte-array n)]
            (when (pos? n)
              (java.util.Arrays/fill arr (unchecked-byte fill-byte)))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (.fill arr (bit-and fill-byte 0xff))
             arr)))

(defn make-kp-pub-priv
  "Generates a deterministic Ed25519 test map `{:pub <hex> :priv <bytes>}`."
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:pub (fressian/bytes->hex (:public kp))
     :priv (:private kp)}))

(defn gen-kp-hex
  "Generates a fresh Ed25519 test map `{:pubkey-hex <hex> :privkey-bytes <bytes>}`."
  []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (fressian/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn det-bytes-32
  "Deterministic 32-byte SHA-256 digest of string `label`."
  [label]
  (crypto/sha256 (fressian/utf8->bytes (str label))))

(defn kp-from-seed
  "Deterministic Ed25519 keypair + derived SPKI/raw64/ech1/pid map from integer byte seed `b`."
  ([b] (kp-from-seed b 17))
  ([b stride]
   (let [seed (fressian/to-byte-array (mapv #(mod (+ b (* % stride)) 256) (range 32)))
         kp (crypto/generate-keypair seed)
         spki-hex (fressian/bytes->hex (:public kp))
         raw64-hex (subs spki-hex 24)
         ech1 (bech32m/pubkey->bech32m spki-hex "ech")
         pid (principal/canonical-principal-id (:principal-id (principal/derive-principal-id :ed25519 spki-hex)))]
     {:public (:public kp)
      :private (:private kp)
      :pub-hex spki-hex
      :spki-hex spki-hex
      :raw64-hex raw64-hex
      :ech1 ech1
      :pid pid})))

(defn make-kem-member
  "Deterministic hybrid Ed25519 + X25519 + ML-KEM-768 test member map from `seed`."
  [seed]
  (let [kp (crypto/generate-keypair (str "ed-" seed))
        pub-hex (fressian/bytes->hex (:public kp))
        ed {:alg :ed25519 :public (:public kp) :private (:private kp) :pub-hex pub-hex}
        xkp (sealed/x25519-keypair-from-seed (det-bytes-32 (str "x-" seed)))
        d (det-bytes-32 (str "md-" seed))
        z (det-bytes-32 (str "mz-" seed))
        mkp (pqc/mlkem768-keygen-deterministic (fressian/concat-bytes d z))]
    {:member-id pub-hex
     :ed ed
     :x25519-pub (:public xkp)
     :x25519-priv (:private xkp)
     :mlkem768-ek (:public-key mkp)
     :mlkem768-dk (:private-key mkp)}))

(defn make-ed-id
  "Deterministic Ed25519 identity map with `:pubkey-hex`, `:pubkey`, `:privkey-bytes`, `:public-key`, `:private-key`, `:ed-pid`."
  [seed]
  (let [kp (crypto/generate-keypair seed)
        pk-hex (fressian/bytes->hex (:public kp))]
    {:pubkey-hex pk-hex
     :pubkey pk-hex
     :privkey-bytes (:private kp)
     :public-key (:public kp)
     :private-key (:private kp)
     :ed-pid (:principal-id (principal/derive-principal-id :ed25519 pk-hex))}))

(defn make-rotated-identity
  "Creates an Ed25519 + ML-DSA-65 identity and signed §2.4 rotation-continuity record using `dsa-prov`."
  [dsa-prov epoch]
  (let [ed-kp (crypto/generate-keypair)
        ed-pub-hex (fressian/bytes->hex (:public ed-kp))
        mldsa-kp (pqc/mldsa65-keygen dsa-prov)
        mldsa-pk-hex (fressian/bytes->hex (:public-key mldsa-kp))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key mldsa-kp)))
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id ed-pub-hex
                           :prev-signer {:signer-alg :ed25519
                                         :signer-pk (:public ed-kp)
                                         :signer-sk (:private ed-kp)}
                           :new-principal-id pid
                           :new-signer {:signer-alg :mldsa65
                                        :signer-pk (:public-key mldsa-kp)
                                        :signer-sk (:private-key mldsa-kp)}
                           :epoch epoch}
                          dsa-prov))]
    {:ed-kp ed-kp
     :ed-pub-hex ed-pub-hex
     :mldsa-kp mldsa-kp
     :mldsa-pk-hex mldsa-pk-hex
     :principal-id pid
     :rotation-record rot-rec}))

(defn make-relay-identity
  "Deterministic Ed25519 + ML-DSA-65 relay test identity map from `seed-str`."
  [seed-str]
  (let [kp (crypto/generate-keypair (det-bytes-32 seed-str))
        pub-hex (fressian/bytes->hex (:public-key kp))
        signer (signer-for-key (:private-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :principal-id (:principal-id signer)
     :mldsa65-signer signer
     :privkey-bytes (:private-key kp)}))

(defn make-signed-broadcast-gossip
  "Builds a `:v 2` signed broadcast gossip envelope for relay/isolation tests."
  [sender-id subnet-id burn-amt text]
  (let [st0 (-> (hub-pers/init-light-state (:identity sender-id)
                                           {:subnet-id subnet-id
                                            :epoch 10
                                            :economy-enabled? false})
                (assoc :account {:balance 10000 :spendable 10000 :seq 0}))
        [_ fx] (hub-msg/prepare-broadcast st0
                                          {"subnet_id" subnet-id
                                           "text" text
                                           "burn" burn-amt}
                                          (:privkey-bytes sender-id))
        env0 (first (hub-common/fx-envelopes fx))
        inner (assoc (fressian/decode-wire (get-in env0 [:event :message :payload]))
                     :sender (:principal-id sender-id)
                     :from (:principal-id sender-id))
        env1 (assoc-in env0 [:event :message :payload] (fressian/encode-canonical inner))]
    (upgrade-env env1 (:privkey-bytes sender-id))))

(defn make-signed-qc
  "Builds a signed validator Quorum Certificate for archival/datalog hydration tests."
  ([val-kps epoch] (make-signed-qc "devnet.bitecho.org" val-kps epoch))
  ([net-uri val-kps epoch]
   (let [qc-hash (crypto/sha256-hex (str "qc-" epoch))
         tuple (cap-dl/chain-state-qc-signing-tuple net-uri epoch)]
     {:source :validator
      :verified? true
      :epoch epoch
      :qc-hash qc-hash
      :signatures (mapv (fn [kp]
                          {:pubkey (:pub-hex kp)
                           :sig-alg (:alg kp)
                           :sig (witness/sign-canonical-witness kp tuple)})
                        val-kps)})))

(defn make-peer-node
  "Builds a pure-Ed25519 peer node `{:state :pk :sk}` for BIP-053 E2EE peer-RPC tests."
  [seed-byte epoch]
  (let [kp (crypto/pure-ed25519-keypair (make-filled-bytes 32 seed-byte))
        pk (fressian/bytes->hex (:public kp))
        sk (:private kp)
        st (assoc (hub-pers/init-light-state {:pubkey-hex pk} {:epoch epoch :economy-enabled? false})
                  :finalized-epoch epoch
                  :epoch epoch)]
    {:state st :pk pk :sk sk}))

(defn sign-pqc-config-pointer
  "Signs a deploy config-pointer map `ptr` with a 2-of-N ML-DSA-65 multisig `auth` map."
  ([auth ptr] (sign-pqc-config-pointer auth ptr false))
  ([{:keys [prov s1 s2 ms-desc ms-pid]} ptr merge-full?]
   (let [full-ptr (assoc ptr :author-pubkey ms-pid)
         canon (app-rel/canonical-config-pointer-map full-ptr)
         pbytes (crypto/canonical-signing-bytes (app-rel/canonical-config-pointer-signing-payload canon))
         sign-m (fn [s]
                  (:proof (principal/sign-principal-proof
                           {:signer-alg :mldsa65
                            :signer-pk (or (:signer-pk s) (:pk s))
                            :signer-sk (or (:signer-sk s) (:sk s))
                            :context :pointer}
                           pbytes prov)))
         pf {:principal-id ms-pid
             :signer-alg :multisig-mldsa65
             :multisig-descriptor ms-desc
             :member-proofs [(sign-m s1) (sign-m s2)]
             :context :pointer}]
     (if merge-full?
       (merge full-ptr canon {:principal-proof pf})
       (assoc canon :principal-proof pf)))))

(defn make-ed-kp
  "Deterministic Ed25519 keypair `{:alg :ed25519 :public :private :pub-hex}` from `seed`."
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:alg :ed25519
     :public (:public kp)
     :private (:private kp)
     :pub-hex (fressian/bytes->hex (:public kp))}))

(defn admit-wire
  "Test helper: invokes canonical `admit/admit :wire` with `env2/wire-stages`."
  ([raw-bytes] (admit-wire nil raw-bytes {}))
  ([raw-bytes ctx] (dissoc (second (admit/admit :wire nil {:raw-bytes raw-bytes :ctx ctx} env2/wire-stages)) :ingress-state))
  ([ingress-state raw-bytes ctx] (second (admit/admit :wire ingress-state {:raw-bytes raw-bytes :ctx ctx} env2/wire-stages))))

(defn admit-call
  "Test helper: invokes canonical `admit/admit :call` with `pipeline/call-stages`."
  ([state req] (admit-call state req {}))
  ([state req ctx] ((juxt first peek) (admit/admit :call state {:req req :ctx ctx} pipeline/call-stages))))

(defn admit-witness
  "Test helper: invokes canonical `admit/admit :witness-pointer` with `witness/witness-pointer-stages`."
  [ptr opts]
  (second (admit/admit :witness-pointer {} {:ptr ptr :opts opts} witness/witness-pointer-stages)))

(defn admit-keybox
  "Test helper: invokes canonical `admit/admit :keybox-fetch` with `sb/keybox-fetch-stages`."
  ([keyring subnet-id key-epoch outer-verified? now-ms]
   (admit-keybox keyring subnet-id key-epoch outer-verified? now-ms nil))
  ([keyring subnet-id key-epoch outer-verified? now-ms opts]
   (second (admit/admit :keybox-fetch keyring
                        {:subnet-id subnet-id :key-epoch key-epoch
                         :outer-verified? outer-verified? :now-ms now-ms :opts opts}
                        sb/keybox-fetch-stages))))

(defn admit-dl-pipeline
  "Test helper: admits a native `:datalog-query` call on `rpc/pipeline` and acks its `:reserve` WAL write."
  [gw-st req]
  (let [[s1 fx1] (admit-call gw-st (assoc req :service-id gw/native-datalog-service-id :op :datalog-query) {})
        cached (first (filter #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %)) fx1))
        wal-fx (first (filter #(and (= :fx/persist (:fx/type %)) (= :barrier (:op %))) fx1))
        diag-fx (first (filter #(= :fx/diagnose (:fx/type %)) fx1))]
    (cond
      cached {:ok? true :cached? true :gateway s1 :result (:result cached) :settlement-receipt (:settlement-receipt cached) :effects fx1}
      wal-fx (let [[s2 fx2] (pipeline/complete-wal-write s1 {:lease-id (:lease-id wal-fx) :kind :reserve :ok? true})
                   ex (first (filter #(= :fx/host (:fx/type %)) fx2))]
               {:ok? (some? ex) :cached? false :gateway s2 :lease-id (:lease-id ex)
                :lease-generation (:lease-generation ex) :service-generation (:service-generation ex)
                :effects (into fx1 fx2)})
      :else {:ok? false :gateway s1 :error (or (:code diag-fx) :rpc-payment-rejected) :effects fx1})))

(defn complete-dl-pipeline
  "Test helper: completes a native `:datalog-query` call on `rpc/pipeline` and acks its `:commit` WAL write."
  [gw-st req]
  (let [[s1 fx1] (pipeline/complete-execution gw-st req)
        wal-fx (first (filter #(and (= :fx/persist (:fx/type %)) (= :commit (get-in % [:record :kind]))) fx1))
        send1 (first (filter #(= :fx/send (:fx/type %)) fx1))
        diag1 (first (filter #(= :fx/diagnose (:fx/type %)) fx1))]
    (if wal-fx
      (let [[s2 fx2] (pipeline/complete-wal-write s1 {:lease-id (:lease-id req) :kind :commit :ok? true})
            send2 (first (filter #(= :fx/send (:fx/type %)) fx2))]
        {:ok? (boolean (:ok? send2)) :gateway s2 :result (:result send2) :settlement-receipt (:settlement-receipt send2)
         :effects (into fx1 fx2)})
      {:ok? (boolean (:ok? send1)) :gateway s1 :error (or (:error send1) (:code diag1) :datalog-query-failed) :effects fx1})))

(defn make-witness-fixture
  "Shared witness committee test fixture for datalog_mode_b_test & telemetry_hydration_test."
  [{:keys [val-prefix cand-prefix gen-cid subnet-id norm-sub created expires ecid-fn op-fn]}]
  (let [v-kps (mapv #(make-ed-kp (str val-prefix %)) [1 2 3])
        [v1 v2 _] v-kps
        val-pks (mapv :pub-hex v-kps)
        net-uri "devnet.bitecho.org"
        ns (or norm-sub subnet-id)
        batch (mapv (fn [idx]
                      (let [seed (str cand-prefix idx)
                            kp (make-ed-kp seed)
                            ecid (ecid-fn idx)
                            op-s (op-fn idx seed)
                            base {:schema "bitecho.witness-candidate/v1" :entity/type :witness/candidate
                                  :network-uri net-uri :pubkey (:pub-hex kp) :sig-alg :ed25519
                                  :operator-id (str "op-" op-s) :controller-prefix (str "ctrl-" op-s)
                                  :bond-proof {:asset :ECHO :amount 10000 :escrow-cid ecid :locked-until-epoch expires}
                                  :disjoint-from-commercial-operators #{:carrier :relay :indexer}
                                  :commercial-affiliation :none :registered-epoch created}
                            esc {:escrow-id ecid :payer (:pub-hex kp) :receiver witness/canonical-witness-slash-sink
                                 :amount 10000 :deliverable-hash (witness/slash-puzzle-cid)
                                 :puzzle-hash (witness/slash-puzzle-cid) :created-epoch created
                                 :expires-epoch expires :status :locked}]
                        {:kp kp :cand (assoc base :sig (witness/sign-canonical-witness kp (witness/candidate-signing-tuple base))) :esc esc}))
                    (range 5))
        qc1 (make-signed-qc net-uri [v1 v2] 313200)
        e1 (witness/derive-elected-witness-committee (mapv :cand batch)
                                                     {:network-uri net-uri :subnet-id ns :final-qc qc1 :genesis-cid gen-cid :desired-k 5})
        d1 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1" :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election :network-uri net-uri :network-genesis-cid gen-cid :subnet-id ns
             :committee-epoch 1 :prev-descriptor-cid nil :epoch-finalized 313200 :qc-hash (:qc-hash qc1)
             :candidate-pool-cid (:candidate-pool-cid e1) :not-before-epoch 313203 :epoch-effective 313206
             :valid-from-epoch 313206 :valid-until-epoch 313334 :min-key-epoch 1 :quorum-threshold 4
             :committee (:committee e1) :ejected-members [] :election-seed (:election-seed e1) :equivocation-proof nil}
            [v1 v2])]
    {:v-kps v-kps :val-pks val-pks :gen-cid gen-cid :net-uri net-uri :subnet-id subnet-id :norm-sub ns
     :escrows (into {} (map (fn [{:keys [esc]}] [(:escrow-id esc) esc]) batch))
     :kps-by-pub (into {} (map (fn [{:keys [kp]}] [(:pub-hex kp) kp]) batch))
     :pool1 (mapv :cand batch) :qc1 qc1 :d1 d1}))
