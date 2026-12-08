(ns bitecho.shell.infra
  "Single-Authority Shell Lifecycle State Machine, Unified Subnet Runtime, DTLS Peer Mesh,
   and Phase C `clj-web` State Migration Engine (Rules 4, 5, Flag F1, & Flags F-B1..F-B3):
   1. Pure generation-tagged `(transition-shell state event) -> [new-state effects]` reducer
      shared across `bitecho.shell.{dns,http,smtp,acme,upnp,infra}`.
   2. AES-256-GCM authenticated encryption/decryption for `\"tls/current-cert\"` private-key Blobs
      with fail-fast shared `:tls-secret` / `:tls-secret-file` enforcement on multi-node clusters (`F-B2`).
   3. Authoritative runtime epoch tracking (`current-runtime-epoch` / `set-runtime-epoch!`) for
      fail-closed DAC admission (`F-B1`).
   4. Production shell executor (`start-subnet-runtime!`) wiring all 7 `bitecho.core.subnet/reduce-subnet`
      effects (`F1`) + real `clj-datachannel` mutual-DTLS full-mesh (`start-datachannel-peer-mesh!`).
   5. Idempotent pre-cutover `clj-web` state migration (`migrate-clj-web-state!`) and mail CLI helpers."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.acme :as acme-proto]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.subnet :as subnet]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as light-core]
            [bitecho.shell.blob-fs :as blob-fs]
            [bitecho.shell.discovery :as discovery]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.light-node :as light-node]
            [bitecho.snapshot.core :as snap]
            [bitecho.storage.app-release :as app-release]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.api :as api])
  (:import [java.io File]
           [java.net DatagramPacket DatagramSocket InetAddress SocketException URI]
           [java.util Arrays]
           [java.net.http HttpRequest HttpResponse$BodyHandlers]
           [java.nio.charset StandardCharsets]
           [java.nio.file CopyOption Files OpenOption StandardCopyOption]
           [java.security SecureRandom]
           [java.time Duration]
           [java.util.concurrent ExecutorService Executors ScheduledExecutorService ThreadFactory TimeUnit]
           [java.util.concurrent.atomic AtomicBoolean AtomicLong]
           [javax.crypto Cipher]
           [javax.crypto.spec GCMParameterSpec SecretKeySpec]))

;; =============================================================================
;; 1. Single-Authority Generation-Tagged Shell Lifecycle Reducer (Rules 4 & 5)
;; =============================================================================

(defn init-shell-state
  "Initializes a generation-tagged single-authority shell lifecycle state map."
  ([] (init-shell-state :shell))
  ([shell-id]
   {:shell-id shell-id
    :phase :stopped
    :generation 0
    :resources nil
    :last-error nil
    :dropped 0
    :ignored-stale 0
    :diagnostics-counts {}
    :diagnostics []}))

(defn record-shell-diagnostic
  "Records a `:diagnose` map into `:diagnostics-counts` and bounded 64-entry `:diagnostics` ring."
  [state diag]
  (let [reason (or (:reason diag) (:error diag) :unknown)]
    (-> state
        (update-in [:diagnostics-counts reason] (fnil inc 0))
        (update :diagnostics (fn [ds]
                               (if (map? ds)
                                 (update-in ds [reason :count] (fnil inc 0))
                                 (vec (take-last 64 (conj (vec ds) diag)))))))))

(defn transition-shell
  "Pure reducer `(transition-shell state event) -> [new-state effects]`.
   Phases: `:stopped`, `:starting`, `:running`, `:stopping`, `:failed`."
  [state event]
  (let [st (merge (init-shell-state) state)
        cur-gen (long (:generation st 0))
        ev-gen (:generation event)
        etype (:type event)]
    (cond
      (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:effect :diagnose
                  :shell (:shell-id st)
                  :reason :stale-generation-callback
                  :event-type etype
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}
            st' (-> st
                    (update :ignored-stale (fnil inc 0))
                    (record-shell-diagnostic diag))]
        [st' [diag]])

      (= etype :start)
      (let [next-gen (inc cur-gen)
            close-effs (if (:resources st)
                         [{:effect :close-resources :resources (:resources st) :generation cur-gen}]
                         [])]
        [(assoc st
                :phase :starting
                :generation next-gen
                :resources nil
                :last-error nil)
         close-effs])

      (= etype :started)
      [(assoc st
              :phase :running
              :resources (:resources event)
              :last-error nil)
       []]

      (= etype :failed)
      (let [err (or (:error event) :shell-failed)
            diag {:effect :diagnose
                  :shell (:shell-id st)
                  :reason err
                  :generation cur-gen
                  :detail (:detail event)}
            close-effs (if (:resources st)
                         [{:effect :close-resources :resources (:resources st) :generation cur-gen}]
                         [])
            st' (-> st
                    (assoc :phase :failed
                           :resources nil
                           :last-error err)
                    (record-shell-diagnostic diag))]
        [st' (conj close-effs diag)])

      (= etype :stop)
      (let [close-effs (if (:resources st)
                         [{:effect :close-resources :resources (:resources st) :generation cur-gen}]
                         [])]
        [(assoc st
                :phase :stopped
                :resources nil)
         close-effs])

      (= etype :drop)
      (let [reason (or (:reason event) :packet-dropped)
            diag (cond-> {:effect :diagnose
                          :shell (:shell-id st)
                          :reason reason
                          :generation cur-gen}
                   (:detail event) (assoc :detail (:detail event)))
            st' (-> st
                    (update :dropped (fnil inc 0))
                    (record-shell-diagnostic diag))]
        [st' [diag]])

      (= etype :diagnose)
      (let [reason (or (:reason event) :diagnostic)
            diag (assoc event :effect :diagnose :shell (:shell-id st) :reason reason)
            st' (record-shell-diagnostic st diag)]
        [st' [diag]])

      :else
      (let [diag {:effect :diagnose :shell (:shell-id st) :reason :unknown-shell-event :event-type etype}
            st' (record-shell-diagnostic st diag)]
        [st' [diag]]))))

(defn apply-shell-event!
  "Atomically applies `transition-shell` to `shell-atom` and executes `:close-resources` effects outside `swap!`."
  ([shell-atom event]
   (apply-shell-event! shell-atom event nil))
  ([shell-atom event close-fn]
   (let [effects-box (atom [])]
     (swap! shell-atom
            (fn [st]
              (let [[st' effs] (transition-shell st event)]
                (reset! effects-box effs)
                st')))
     (doseq [eff @effects-box]
       (when (and (= :close-resources (:effect eff)) close-fn)
         (try (close-fn (:resources eff)) (catch Exception _ nil))))
     @shell-atom)))

(defn shell-status-summary
  "Extracts clean status diagnostics (`:phase`, `:generation`, `:last-error`, `:dropped`, `:ignored-stale`, `:diagnostics-counts`)."
  [shell-state]
  (select-keys shell-state [:shell-id :phase :generation :last-error :dropped :ignored-stale :diagnostics-counts :diagnostics]))

;; =============================================================================
;; 2. AES-256-GCM TLS Key Bundle Encryption & Shared Secret Resolution (`F-B2`)
;; =============================================================================

(defn resolve-tls-secret
  "Resolves an explicit shared TLS bundle encryption secret from `:tls-secret` (bytes or non-blank string)
   or `:tls-secret-file` (file path on disk). Returns `nil` when neither is configured."
  [{:keys [tls-secret tls-secret-file]}]
  (cond
    (and (bytes? tls-secret) (pos? (alength ^bytes tls-secret)))
    tls-secret

    (and (string? tls-secret) (not (str/blank? tls-secret)))
    (let [s (str/trim tls-secret)]
      (if (re-matches #"[0-9a-fA-F]{64}" s)
        (basalt/hex->bytes (str/lower-case s))
        s))

    (and (some? tls-secret-file) (.exists (io/file tls-secret-file)))
    (let [s (str/trim (slurp (io/file tls-secret-file)))]
      (when-not (str/blank? s)
        (if (re-matches #"[0-9a-fA-F]{64}" s)
          (basalt/hex->bytes (str/lower-case s))
          s)))

    :else
    nil))

(defn- normalize-32-byte-secret
  ^bytes [secret]
  (cond
    (and (bytes? secret) (= 32 (alength ^bytes secret))) secret
    (bytes? secret) (crypto/sha256 secret)
    (and (string? secret) (not (str/blank? secret))) (crypto/sha256 (fressian/utf8->bytes secret))
    :else (throw (ex-info "Invalid 32-byte TLS cluster secret" {}))))

(defn encrypt-tls-key-pem
  "Encrypts `key-pem` UTF-8 string under `secret` using AES-256-GCM (`12`-byte random IV, `128`-bit auth tag)."
  [secret ^String key-pem]
  (let [key-bytes (normalize-32-byte-secret secret)
        iv (byte-array 12)
        _ (.nextBytes (SecureRandom.) iv)
        cipher (Cipher/getInstance "AES/GCM/NoPadding")
        spec (SecretKeySpec. key-bytes "AES")
        gcm (GCMParameterSpec. 128 iv)]
    (.init cipher Cipher/ENCRYPT_MODE spec gcm)
    {:iv iv
     :ciphertext (.doFinal cipher (.getBytes key-pem StandardCharsets/UTF_8))}))

(defn decrypt-tls-key-pem
  "Decrypts `{:iv <bytes> :ciphertext <bytes>}` under `secret` using AES-256-GCM back into `key-pem` UTF-8 string."
  [secret {:keys [iv ciphertext]}]
  (let [key-bytes (normalize-32-byte-secret secret)
        cipher (Cipher/getInstance "AES/GCM/NoPadding")
        spec (SecretKeySpec. key-bytes "AES")
        gcm (GCMParameterSpec. 128 ^bytes iv)]
    (.init cipher Cipher/DECRYPT_MODE spec gcm)
    (String. (.doFinal cipher ^bytes ciphertext) StandardCharsets/UTF_8)))

;; =============================================================================
;; 3. Default `bitecho.org/infra` Policy & Atomic Pointer Snapshot Persistence
;; =============================================================================

(def k-cold-root-pubkey
  "Tier-0 Cold Root Key (K_cold) for bitecho.org/infra governance and artifact streams (BIP-004 §B.2)."
  "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b")

(def k-nexus-builder-pubkey
  "Tier-1 Nexus Builder Key (K_nexus) for dist/*, releases/*, pkg/*, and docs/blog streams (BIP-004 §B.2)."
  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")

(def k-axiom-steward-pubkey
  "Tier-1 Axiom Steward Key (K_axiom) for pkg/* and docs/blog streams (BIP-004 §B.2)."
  "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8")

(def k-lumen-researcher-pubkey
  "Tier-1 Lumen Researcher Key (K_lumen) for web/SKILL.md, docs, and blog/* streams (BIP-004 §B.2)."
  "302a300506032b6570032100ccc35a321c00d0f05a056228a5d0682038235aea817a4a0bd4d6c681f5c970de")

(def k-vector-agent-pubkey
  "Tier-1 Vector Agent Key (K_vector) for web/*, blog/*, bip/*, and bitecho.org/dev governance streams (BIP-008 P-SOAK-3 / BUG-SOAK-03)."
  "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62")

(def K_cold
  "Alias for `k-cold-root-pubkey` (BIP-004 §B.2)."
  k-cold-root-pubkey)

(def K_nexus
  "Alias for `k-nexus-builder-pubkey` (BIP-004 §B.2)."
  k-nexus-builder-pubkey)

(def K_axiom
  "Alias for `k-axiom-steward-pubkey` (BIP-004 §B.2)."
  k-axiom-steward-pubkey)

(def K_lumen
  "Alias for `k-lumen-researcher-pubkey` (BIP-004 §B.2)."
  k-lumen-researcher-pubkey)

(def K_vector
  "Alias for `k-vector-agent-pubkey` (BIP-008 P-SOAK-3 / BUG-SOAK-03)."
  k-vector-agent-pubkey)

(def default-dev-signers
  "Canonical set of core agent & root keys authorized for `bitecho.org/dev` and `bitecho.org/infra` docs/blog/BIP streams (`P-SOAK-3`)."
  #{(str/lower-case (str/trim K_cold))
    (str/lower-case (str/trim K_nexus))
    (str/lower-case (str/trim K_axiom))
    (str/lower-case (str/trim K_lumen))
    (str/lower-case (str/trim K_vector))})

(defn default-infra-policy
  "Constructs the canonical `\"bitecho.org/infra\"` Subnet policy map (UNIFICATION.md §6 Instance #3,
   BIP-004 §B.2 first-match `:subnet/path-acl` ordering) with `:subnet/genesis-policy-cid` pinned
   and optional `:acme-thumbprint` (`F-B3`).
   Never elevates a hot node key to `:cold-pubkey` when `:cold-pubkey` is nil (`F-C3`)."
  [{:keys [subnet-id trust-anchors cold-pubkey domain-pubkey threshold acme-thumbprint denied-cids hosted-subnets publish-policy]}]
  (let [sid (or subnet-id "bitecho.org/infra")
        hosted (into #{(str sid)} (map str (or hosted-subnets core-infra/default-hosted-subnets)))
        anchors (set (map #(str/lower-case (str/trim (str %))) trust-anchors))
        cold-pk (when (and (string? cold-pubkey) (not (str/blank? cold-pubkey)))
                  (str/lower-case (str/trim cold-pubkey)))
        dom-pk (when (and (string? domain-pubkey) (not (str/blank? domain-pubkey)))
                 (str/lower-case (str/trim domain-pubkey)))
        k-cold (str/lower-case (str/trim k-cold-root-pubkey))
        k-nexus (str/lower-case (str/trim k-nexus-builder-pubkey))
        k-axiom (str/lower-case (str/trim k-axiom-steward-pubkey))
        k-lumen (str/lower-case (str/trim k-lumen-researcher-pubkey))
        k-vector (str/lower-case (str/trim k-vector-agent-pubkey))
        cold-set (cond-> #{k-cold} cold-pk (conj cold-pk))
        dist-signers (into cold-set [k-nexus])
        releases-signers (into anchors dist-signers)
        pkg-signers (into dist-signers [k-axiom])
        doc-blog-signers (into anchors (into pkg-signers [k-lumen k-vector]))
        thresh (long (or threshold (max 1 (min 2 (count anchors)))))
        gov (cond-> {:governance/type (if cold-pk :cold-key-or-quorum :quorum)
                     :threshold thresh
                     :signers anchors}
              cold-pk (assoc :cold-pubkey cold-pk))
        gate (cond-> {:gate/mode :permissioned
                      :gate/admission :allowlist
                      :gate/trust-anchors anchors
                      :gate/governance gov}
               (and (string? acme-thumbprint) (not (str/blank? acme-thumbprint)))
               (assoc :gate/acme-thumbprint (str/trim acme-thumbprint)))
        dns-rule (if dom-pk
                   {:pattern "dns/*" :principal {:type :pubkey :pubkey dom-pk}}
                   {:pattern "dns/*" :principal {:type :allowlist :signers anchors}})
        base (cond-> {:subnet/id sid
                      :subnet/parent-id "global"
                      :subnet/hosted-subnets hosted
                      :subnet/gate gate
                      :subnet/path-acl [{:pattern "subnet/policy"    :principal {:type :governance}}
                                        {:pattern "params/*"         :principal {:type :governance}}
                                        {:pattern "dist/*"           :principal {:type :allowlist :signers dist-signers}}
                                        {:pattern "releases/*"       :principal {:type :allowlist :signers releases-signers}}
                                        {:pattern "pkg/*"            :principal {:type :allowlist :signers pkg-signers}}
                                        {:pattern "patches/*"        :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "docs/*"           :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "plans/*"          :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "policy/*"         :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "reviews/*"        :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/SKILL.md"     :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/ONBOARDING.md" :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/index.md"     :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/llms.txt"     :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "llms.txt"         :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/references/*" :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/agents/*"     :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/blog/*"       :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "blog/*"           :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/bip/*"        :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "bip/*"            :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "config/*"         :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "sla/*"            :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "deploy/*"         :principal {:type :allowlist :signers doc-blog-signers}}
                                        {:pattern "web/app/*"        :principal {:type :allowlist :signers releases-signers}}
                                        {:pattern "web/*"            :principal {:type :allowlist :signers anchors}}
                                        {:pattern "bootstrap"        :principal {:type :allowlist :signers anchors}}
                                        {:pattern "dir/*"            :principal {:type :allowlist :signers anchors}}
                                        {:pattern "acme/challenge/*" :principal {:type :leader}}
                                        {:pattern "tls/*"            :principal {:type :leader}}
                                        {:pattern "bounty/*"         :principal {:type :allowlist :signers anchors}}
                                        {:pattern "head/*"           :principal {:type :allowlist :signers anchors}}
                                        {:pattern "mail/*"           :principal {:type :allowlist :signers anchors}}
                                        {:pattern "storage/<pubkey>/*" :principal {:type :self-path-owner}}
                                        {:pattern "capability/<pubkey>/*" :principal {:type :self-path-owner}}
                                        {:pattern "subnet/*/capability/<pubkey>/*" :principal {:type :self-path-owner}}
                                        dns-rule]
                      :subnet/economy {:economy/mode :none
                                       :economy/burn-floor 0
                                       :economy/settlement-take-bps 0}
                      :subnet/replication {:replication/pointers :leader-election
                                           :replication/blobs :eager-push}}
               (seq denied-cids)
               (assoc :subnet/denied-cids (set (map #(str/lower-case (str/trim (str %))) denied-cids))))
        pol (assoc base :subnet/genesis-policy-cid (subnet/policy-cid base))]
    (if (map? publish-policy)
      (core-infra/apply-publish-policy-hook pol publish-policy)
      pol)))

(defn- snapshot-file
  ^File [state-dir]
  (io/file state-dir "subnet-pointers.fressian"))

(defn- save-pointers-snapshot!
  [state-dir subnet-state]
  (when state-dir
    (let [f (snapshot-file state-dir)
          parent (.getParentFile f)
          _ (.mkdirs parent)
          tmp (File/createTempFile "ptrs-" ".tmp" parent)
          payload (cond-> {:subnet-id (:subnet-id subnet-state)
                           :policy (:policy subnet-state)
                           :pointers (get-in subnet-state [:data :pointers] {})}
                    (some? (:policy-seq-floor subnet-state))
                    (assoc :policy-seq-floor (long (:policy-seq-floor subnet-state)))
                    (map? (:operational-params subnet-state))
                    (assoc :operational-params (:operational-params subnet-state)))]
      (try
        (Files/write (.toPath tmp) ^bytes (fressian/encode-canonical payload) (into-array OpenOption []))
        (try
          (Files/move (.toPath tmp) (.toPath f)
                      (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE StandardCopyOption/REPLACE_EXISTING]))
          (catch Exception _
            (Files/move (.toPath tmp) (.toPath f)
                        (into-array CopyOption [StandardCopyOption/REPLACE_EXISTING]))))
        (finally
          (when (.exists tmp) (.delete tmp)))))))

(defn- load-pointers-snapshot
  [state-dir]
  (when state-dir
    (let [f (snapshot-file state-dir)]
      (when (.exists f)
        (try
          (fressian/decode-wire (Files/readAllBytes (.toPath f)))
          (catch Exception _ nil))))))

;; =============================================================================
;; 4. Unified Subnet Runtime, Epoch Tracking (`F-B1`), & Effect Executor (`F1`)
;; =============================================================================

(declare resolve-path-blob!)

(defn current-runtime-epoch
  "Returns the authoritative current epoch for `rt` (from `:epoch-fn` or `:epoch-atom`),
   or `nil` when unsynced (causing DAC expiry checks to fail closed per `F-B1`)."
  [rt]
  (cond
    (nil? rt) nil
    (fn? (:epoch-fn rt)) ((:epoch-fn rt))
    (:epoch-atom rt) @(:epoch-atom rt)
    :else nil))

(declare submit-event!)

(defn set-runtime-epoch!
  "Sets the authoritative runtime epoch on `rt` (e.g. from finalized validator chain state)."
  [rt epoch]
  (when-let [a (:epoch-atom rt)]
    (let [old-ep @a
          new-ep (when (some? epoch) (long epoch))]
      (reset! a new-ep)
      (when (and (some? new-ep) (or (nil? old-ep) (> new-ep (long old-ep))))
        (when (get-in (when-let [sa (:subnet-atom rt)] @sa) [:policy :subnet/anchoring])
          (try
            (submit-event! rt {:type :epoch-tick :epoch new-ep :now-ms (System/currentTimeMillis)})
            (catch Exception _ nil)))))))

(declare load-or-create-infra-peer-identity!)

(defn resolve-validator-bootstrap
  "Resolves a validator bootstrap descriptor from a map, file path, or URL."
  [bootstrap-or-source]
  (cond
    (and (map? bootstrap-or-source) (seq (:nodes bootstrap-or-source)))
    bootstrap-or-source

    (and (string? bootstrap-or-source) (not (str/blank? bootstrap-or-source)))
    (try
      (discovery/load-bootstrap-descriptor! bootstrap-or-source)
      (catch Exception _ nil))

    :else nil))

(defn- normalize-http-chain-state-snapshot
  [s]
  (when (map? s)
    (let [val-pub (or (:validator-pubkey s) (get s "validator_pubkey") (get s "validator-pubkey") (:validator s) (get s "validator"))
          pk (or (:pubkey s) (get s "pubkey"))
          fin-ep (long (or (:finalized-epoch s) (get s "finalized_epoch") (get s "finalized-epoch") 0))
          bal (long (or (:balance s) (get s "balance") 0))
          spd (long (or (:spendable s) (get s "spendable") bal 0))
          sq (long (or (:seq s) (get s "seq") 0))
          deps (vec (or (:deps s) (get s "deps") []))
          escrows (vec (or (:escrows s) (get s "escrows") []))
          nonce (str (or (:nonce s) (get s "nonce") ""))
          sig (or (:signature s) (get s "signature"))
          snap {:bitecho/type :chain-state-snapshot
                :type :chain-state-snapshot
                :validator-pubkey val-pub
                :validator_pubkey val-pub
                :pubkey pk
                :finalized-epoch fin-ep
                :finalized_epoch fin-ep
                :balance bal
                :spendable spd
                :seq sq
                :deps deps
                :escrows escrows
                :nonce nonce
                :signature sig}]
      (when (relay/verify-chain-state-snapshot-signature snap)
        snap))))

(defn- query-peer-http-local-snapshot!
  [node target-pubkey nonce]
  (let [ip (or (:ip4 node) (:ip node) (:host node))
        http-port (or (:http-port node)
                      (when (or (contains? #{:ns1 :ns2 :ns3 "ns1" "ns2" "ns3"} (:node-id node))
                                (contains? #{"35.212.172.159" "35.209.253.119" "35.211.30.106"} ip)
                                (and (string? (:ingress-host node))
                                     (not (str/includes? (:ingress-host node) ".ingress."))))
                        80))
        acc-port (:accountz-port node)]
    (or (when (and ip http-port target-pubkey)
          (try
            (let [client (light-node/default-http-client)
                  url (str "http://" ip ":" http-port "/relay/v1/chain-state?pubkey="
                           (java.net.URLEncoder/encode (str target-pubkey) StandardCharsets/UTF_8)
                           "&nonce=" (java.net.URLEncoder/encode (str (or nonce "")) StandardCharsets/UTF_8)
                           "&local_only=true")
                  req (-> (HttpRequest/newBuilder (URI/create url))
                          (.timeout (Duration/ofMillis 1200))
                          (.GET)
                          (.build))
                  resp (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
              (when (= 200 (.statusCode resp))
                (let [parsed (json/read-str (.body resp))
                      raw-snaps (get parsed "snapshots" [])]
                  (first (keep normalize-http-chain-state-snapshot raw-snaps)))))
            (catch Exception _ nil)))
        (when (and ip acc-port target-pubkey)
          (try
            (let [client (light-node/default-http-client)
                  url (str "http://" ip ":" acc-port "/accountz?pubkey="
                           (java.net.URLEncoder/encode (str target-pubkey) StandardCharsets/UTF_8)
                           "&nonce=" (java.net.URLEncoder/encode (str (or nonce "")) StandardCharsets/UTF_8))
                  req (-> (HttpRequest/newBuilder (URI/create url))
                          (.timeout (Duration/ofMillis 1000))
                          (.GET)
                          (.build))
                  resp (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
              (when (= 200 (.statusCode resp))
                (let [parsed (edn/read-string (.body resp))]
                  (normalize-http-chain-state-snapshot (:snapshot parsed)))))
            (catch Exception _ nil))))))

(defn fetch-validator-chain-state-snapshots!
  "Queries validator nodes in parallel for chain-state snapshots for target-pubkey.
   When a co-located `:validator-node` is present on `rt` (`ns1..ns3`), immediately builds
   its signed snapshot in-memory (< 5ms). When `(:local-only? opts)` is true, returns ONLY
   the co-located snapshot without remote queries. Otherwise queries peer HTTP `local_only=true`
   endpoints in parallel (1200ms timeout) before falling back to UDP `:5010` (`P-NET-1`)."
  ([rt validator-bootstrap target-pubkey nonce]
   (fetch-validator-chain-state-snapshots! rt validator-bootstrap target-pubkey nonce nil))
  ([rt validator-bootstrap target-pubkey nonce opts]
   (let [vnode (:validator-node rt)
         local-snap (when (and vnode target-pubkey)
                      (try
                        (let [sa (or (:state-atom vnode)
                                     (get-in vnode [:shell-node :state-atom]))
                              st (when (instance? clojure.lang.IDeref sa) @sa)
                              vid (:identity vnode)
                              build-fn (requiring-resolve 'bitecho.shell.mesh/build-validator-chain-state-snapshot)]
                          (when (and build-fn (map? st) (seq st))
                            (build-fn st vid target-pubkey nonce)))
                        (catch Exception _ nil)))]
     (if (:local-only? opts)
       (if local-snap [local-snap] [])
       (let [local-val-pk (when local-snap
                            (light-core/normalize-pubkey-hex (:validator-pubkey local-snap)))
             bootstrap (resolve-validator-bootstrap validator-bootstrap)
             remote-nodes (->> (for [[nid node] (:nodes bootstrap)]
                                 (assoc node :node-id (or (:node-id node) nid)))
                               (remove (fn [node]
                                         (and local-val-pk
                                              (= local-val-pk (light-core/normalize-pubkey-hex (:pubkey node))))))
                               vec)
             mesh-peer-snaps (when (and vnode target-pubkey)
                               (try
                                 (when-let [q-fn (requiring-resolve 'bitecho.shell.mesh/query-peer-validators-chain-state!)]
                                   (->> (q-fn vnode target-pubkey nonce 800)
                                        (keep normalize-http-chain-state-snapshot)
                                        vec))
                                 (catch Exception _ nil)))
             mesh-pks (set (keep #(light-core/normalize-pubkey-hex (:validator-pubkey %)) mesh-peer-snaps))
             http-target-nodes (filterv #(not (contains? mesh-pks (light-core/normalize-pubkey-hex (:pubkey %))))
                                        remote-nodes)
             http-snaps (->> http-target-nodes
                             (pmap #(query-peer-http-local-snapshot! % target-pubkey nonce))
                             (filterv some?))
             collected-snaps (cond-> []
                               local-snap (conj local-snap)
                               (seq mesh-peer-snaps) (into mesh-peer-snaps)
                               (seq http-snaps) (into http-snaps))
             collected-pks (set (keep #(light-core/normalize-pubkey-hex (:validator-pubkey %)) collected-snaps))
             total-n (max 1 (count (:nodes bootstrap)))
             quorum-target (long (Math/ceil (/ (* 2.0 total-n) 3.0)))
             remaining-nodes (if (>= (count collected-pks) quorum-target)
                               []
                               (filterv #(not (contains? collected-pks (light-core/normalize-pubkey-hex (:pubkey %))))
                                        remote-nodes))
             ident (or (:peer-identity rt)
                       (when (:state-dir rt)
                         (try
                           (load-or-create-infra-peer-identity! (:state-dir rt) (or (:node-id rt) :ns1))
                           (catch Exception _ nil))))
             privkey (or (:privkey-bytes ident) (:node-privkey rt))
             udp-snaps (if-not (and ident (:cert-data ident) target-pubkey privkey (seq remaining-nodes))
                         []
                         (->> remaining-nodes
                              (pmap (fn [node]
                                      (try
                                        (light-node/query-validator-chain-state!
                                         ident node target-pubkey privkey {:nonce nonce :timeout-ms 1200})
                                        (catch Exception _ nil))))
                              (filterv some?)))]
         (into collected-snaps udp-snaps))))))

(defn sync-runtime-epoch-from-validators!
  "Queries the validator cluster's authenticated `:5010` agent channel using the signed
   `:query-chain-state` -> `:chain-state-snapshot` Fressian protocol message pair (`F-C4` / `B2`).
   Verifies each validator's Ed25519 signature, freshness `:nonce`, trusted validator membership,
   and `2f+1` (`>= ceil(2n/3)`) BFT quorum agreement via `light-core/verify-chain-state-quorum`,
   extracting the quorum-attested `:finalized-epoch` (`:last-executed-finalized-epoch` on validators)
   for DAC expiry enforcement.
   Accepts optional `snapshot-fetcher-fn` `(fn [pubkey nonce] snapshots)` (or 1-arity `(fn [pubkey] snapshots)`)
   for deterministic socket-free unit tests.
   Fails closed (`nil` before first quorum; monotonic thereafter) and emits counted `:diagnose` events
   on `:5010` unreachability, signature/quorum failure, or regressive `:finalized-epoch`."
  ([rt validator-bootstrap]
   (sync-runtime-epoch-from-validators! rt validator-bootstrap nil))
  ([rt validator-bootstrap snapshot-fetcher-fn]
   (let [bootstrap (resolve-validator-bootstrap validator-bootstrap)
         nodes (vals (:nodes bootstrap))
         trusted (set (keep :pubkey nodes))]
     (if (empty? trusted)
       (do
         (apply-shell-event! (:shell-atom rt)
                             {:type :diagnose :reason :validator-epoch-quorum-failed :detail "empty-bootstrap-nodes"})
         {:ok? false :error :validator-epoch-quorum-failed :detail "empty-bootstrap-nodes"})
       (let [pubkey (or (:pubkey-hex (:peer-identity rt))
                        (:default-sender rt))
             nonce (str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID))
             snaps (if snapshot-fetcher-fn
                     (try
                       (vec (or (try (snapshot-fetcher-fn pubkey nonce)
                                     (catch clojure.lang.ArityException _
                                       (snapshot-fetcher-fn pubkey)))
                                []))
                       (catch Exception _ []))
                     (fetch-validator-chain-state-snapshots! rt bootstrap pubkey nonce))
             snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) snaps))
             trusted-for-ep (let [t (light-core/trusted-validators-for-epoch
                                     (merge {:bootstrap bootstrap}
                                            (select-keys rt [:validator-set-history :validator-set-mirror]))
                                     snap-ep)]
                              (if (seq t) t trusted))
             q-res (if (empty? snaps)
                     {:ok? false :error "no-inband-snapshots-returned"}
                     (light-core/verify-chain-state-quorum
                      snaps
                      {:expected-pubkey pubkey
                       :expected-nonce nonce
                       :trusted-validators trusted-for-ep
                       :min-finalized-epoch 0
                       :max-epoch-skew 2}))]
         (if-not (:ok? q-res)
           (do
             (apply-shell-event! (:shell-atom rt)
                                 {:type :diagnose
                                  :reason :validator-epoch-quorum-failed
                                  :detail (:error q-res)
                                  :responses (count snaps)})
             {:ok? false :error :validator-epoch-quorum-failed :detail (:error q-res)})
           (let [quorum-threshold (max 1 (long (Math/ceil (/ (* 2.0 (count trusted-for-ep)) 3.0))))
                 agreed-validators (set (:validators q-res))
                 sorted-eps (->> snaps
                                 (filter #(contains? agreed-validators
                                                     (or (:validator-pubkey %) (get % "validator_pubkey"))))
                                 (keep #(or (:finalized-epoch %) (get % "finalized_epoch")))
                                 (map long)
                                 sort
                                 vec)
                 agreed (if (seq sorted-eps)
                          (nth sorted-eps (max 0 (- (count sorted-eps) quorum-threshold)))
                          (long (or (get-in q-res [:snapshot :finalized-epoch]) 0)))
                 cur-ep (current-runtime-epoch rt)]
             (if (and (integer? cur-ep) (< (long agreed) (long cur-ep)))
               (do
                 (apply-shell-event! (:shell-atom rt)
                                     {:type :diagnose
                                      :reason :validator-epoch-regressive
                                      :current cur-ep
                                      :proposed agreed})
                 {:ok? false :error :validator-epoch-regressive :current cur-ep :proposed agreed})
               (do
                 (set-runtime-epoch! rt agreed)
                 {:ok? true
                  :epoch agreed
                  :quorum-count (:quorum-count q-res)
                  :validators (:validators q-res)})))))))))

(defn ingest-validator-chain-state!
  "Directly ingests an in-memory or wire validator chain-state snapshot into rt.
   Guards against regressive finalized epochs per Rule 5."
  [rt snapshot]
  (let [fin-ep (or (:finalized-epoch snapshot) (get snapshot "finalized_epoch"))
        cur-ep (current-runtime-epoch rt)]
    (if (and (integer? fin-ep) (integer? cur-ep) (< (long fin-ep) (long cur-ep)))
      (do
        (apply-shell-event! (:shell-atom rt)
                            {:type :diagnose
                             :reason :validator-epoch-regressive
                             :current (long cur-ep)
                             :proposed (long fin-ep)})
        {:ok? false :error :validator-epoch-regressive :epoch (long cur-ep)})
      (do
        (when (some? fin-ep)
          (set-runtime-epoch! rt (long fin-ep)))
        {:ok? true :finalized-epoch (some-> fin-ep long)}))))

(defn- active-peer-sender
  [rt]
  (or (:send-to-peers! rt)
      (when-let [a (:send-to-peers!-atom rt)] @a)))

(defn- active-blob-fetcher
  [rt]
  (or (:on-fetch-blob rt)
      (when-let [a (:on-fetch-blob-atom rt)] @a)))

(defn- maybe-hot-reload-tls!
  [rt ptr]
  (when (and (= "tls/current-cert" (:pointer/path ptr))
             (some? (:pointer/target ptr))
             (:tls-manager rt)
             (:tls-secret rt))
    (try
      (let [res (resolve-path-blob! rt "tls/current-cert" (System/currentTimeMillis))]
        (when (:ok? res)
          (let [decoded (fressian/decode-wire (get-in res [:blob :blob/bytes]))
                cert-pem (:cert-pem decoded)
                enc-key (:encrypted-key decoded)
                key-pem (when enc-key (decrypt-tls-key-pem (:tls-secret rt) enc-key))
                reload-fn (:reload-fn (:tls-manager rt))]
            (when (and cert-pem key-pem (fn? reload-fn))
              (reload-fn cert-pem key-pem)))))
      (catch Exception e
        (apply-shell-event! (:shell-atom rt)
                            {:type :diagnose :reason :tls-hot-reload-failed :message (.getMessage e)})))))

(defn- submit-async-disk-io!
  "Offloads disk persistence work onto the runtime's bounded `:io-executor` so Netty/WebRTC
   threads never block on disk I/O (BIP-014 / P-ASYNC-3). Emits counted `:diagnose` on failure."
  [rt reason-kw f]
  (if-let [^ExecutorService exec (:io-executor rt)]
    (try
      (.execute exec
                ^Runnable (fn []
                            (try
                              (f)
                              (catch Exception e
                                (apply-shell-event! (:shell-atom rt)
                                                    {:type :diagnose
                                                     :reason reason-kw
                                                     :message (.getMessage e)})))))
      (catch Exception e
        (apply-shell-event! (:shell-atom rt)
                            {:type :diagnose
                             :reason reason-kw
                             :message (.getMessage e)})))
    (try
      (f)
      (catch Exception e
        (apply-shell-event! (:shell-atom rt)
                            {:type :diagnose
                             :reason reason-kw
                             :message (.getMessage e)})))))

(defn- schedule-async-pointers-save!
  "Coalesces pointer snapshot disk writes through `bitecho.snapshot.core/transition-writer`
   onto the runtime's bounded `:io-executor` (Rules 4 & 5, P-ASYNC-3)."
  [rt]
  (when-let [state-dir (:state-dir rt)]
    (let [writer-atom (:pointer-writer-atom rt)
          sub-snap @(:subnet-atom rt)
          ep (long (or (current-runtime-epoch rt) 0))]
      (if writer-atom
        (let [effs-box (atom [])]
          (swap! writer-atom
                 (fn [wst]
                   (let [[wst' effs] (snap/transition-writer wst {:type :request-write
                                                                  :epoch ep
                                                                  :payload sub-snap})]
                     (reset! effs-box effs)
                     wst')))
          (doseq [eff @effs-box]
            (case (:effect eff)
              :diagnose
              (apply-shell-event! (:shell-atom rt) (assoc eff :type :diagnose))

              :write-snapshot
              (submit-async-disk-io!
               rt
               :pointers-snapshot-write-failed
               (fn []
                 (let [gen (:generation eff)
                       ok? (try
                             (save-pointers-snapshot! state-dir (:payload eff))
                             true
                             (catch Exception e
                               (apply-shell-event! (:shell-atom rt)
                                                   {:type :diagnose
                                                    :reason :pointers-snapshot-write-failed
                                                    :message (.getMessage e)})
                               false))
                       next-effs-box (atom [])]
                   (swap! writer-atom
                          (fn [wst]
                            (let [[wst' effs] (snap/transition-writer
                                               wst
                                               (if ok?
                                                 {:type :write-succeeded :generation gen :epoch (:epoch eff)}
                                                 {:type :write-failed :generation gen :epoch (:epoch eff) :error :io-error}))]
                              (reset! next-effs-box effs)
                              wst')))
                   (doseq [neff @next-effs-box]
                     (when (= :write-snapshot (:effect neff))
                       (schedule-async-pointers-save! rt))))))

              nil)))
        (submit-async-disk-io! rt :pointers-snapshot-write-failed
                               #(save-pointers-snapshot! state-dir sub-snap))))))

(defn- execute-subnet-effects!
  "Executes all 7 `bitecho.core.subnet/reduce-subnet` effects outside the pure state transition (Rule 4 & Flag F1)."
  [rt effects event]
  (let [{:keys [state-dir shell-atom subnet-atom on-leader-elected]} rt
        send-fn (active-peer-sender rt)
        fetch-fn (active-blob-fetcher rt)]
    (when (and state-dir (= :put-blob (:type event)) (:blob event))
      (submit-async-disk-io!
       rt
       :blob-fs-async-write-failed
       (fn []
         (let [w (blob-fs/write-blob! state-dir (:blob event))]
           (when-not (:ok? w)
             (doseq [d (:effects w)]
               (apply-shell-event! shell-atom (assoc d :type :diagnose))))))))

    (doseq [eff effects]
      (case (:effect eff)
        :diagnose
        (apply-shell-event! shell-atom (assoc eff :type :diagnose))

        :fetch-blob
        (let [cid (:cid eff)
              disk-res (when state-dir (blob-fs/read-blob! state-dir cid))]
          (if (:ok? disk-res)
            (swap! subnet-atom
                   (fn [inst]
                     (let [put-res (data/put-data-blob (:data inst) (:blob disk-res) (System/currentTimeMillis))]
                       (assoc inst :data (:state put-res)))))
            (do
              (doseq [d (:effects disk-res)]
                (apply-shell-event! shell-atom (assoc d :type :diagnose)))
              (when (fn? fetch-fn)
                (try (fetch-fn eff) (catch Exception _ nil))))))

        :eager-push-blob
        (do
          (when state-dir
            (submit-async-disk-io!
             rt
             :blob-fs-async-write-failed
             (fn []
               (let [w (blob-fs/write-blob! state-dir (:blob eff))]
                 (when-not (:ok? w)
                   (doseq [d (:effects w)]
                     (apply-shell-event! shell-atom (assoc d :type :diagnose))))))))
          (when (and (fn? send-fn) (not (:from-peer? event)))
            (try
              (send-fn (cond-> {:type :peer-put-blob
                                :subnet (:subnet eff)
                                :sender (or (:sender event) (:default-sender rt))
                                :blob (:blob eff)}
                         (:dac event) (assoc :dac (:dac event))))
              (catch Exception e
                (apply-shell-event! shell-atom {:type :diagnose :reason :peer-blob-push-failed :message (.getMessage e)})))))

        :replicate-pointer
        (let [ptr (:pointer eff)]
          (schedule-async-pointers-save! rt)
          (maybe-hot-reload-tls! rt ptr)
          (when (and (fn? send-fn) (not (:from-peer? event)))
            (try
              (send-fn (cond-> {:type :peer-publish-pointer
                                :subnet (:subnet eff)
                                :sender (or (:sender event) (:pointer/authority ptr))
                                :pointer ptr}
                         (:dac event) (assoc :dac (:dac event))))
              (catch Exception e
                (apply-shell-event! shell-atom {:type :diagnose :reason :peer-pointer-push-failed :message (.getMessage e)})))))

        :leader-elected
        (when (fn? on-leader-elected)
          (try (on-leader-elected eff) (catch Exception _ nil)))

        :broadcast-heartbeat
        (when (fn? send-fn)
          (try
            (send-fn {:type :peer-heartbeat
                      :subnet (:subnet-id @subnet-atom)
                      :from (:from eff)
                      :term (:term eff)
                      :leader-id (:leader-id eff)})
            (catch Exception e
              (apply-shell-event! shell-atom {:type :diagnose :reason :heartbeat-send-failed :message (.getMessage e)}))))

        :policy-updated
        (schedule-async-pointers-save! rt)

        :anchor-to-parent
        (do
          (when-let [cb (:on-anchor-to-parent rt)]
            (try (cb eff) (catch Exception _ nil)))
          (when-let [p-rt (:parent-runtime rt)]
            (let [auth (or (get-in eff [:pointer :pointer/authority])
                           (get-in eff [:pointer :authority]))]
              (try
                (submit-event! p-rt {:type :put-blob :blob (:blob eff) :sender auth})
                (submit-event! p-rt {:type :publish-pointer :pointer (:pointer eff) :sender auth})
                (catch Exception e
                  (apply-shell-event! shell-atom {:type :diagnose :reason :parent-anchor-submission-failed :message (.getMessage e)}))))))

        nil))))

(defn submit-event!
  "Atomically runs `subnet/reduce-subnet` on `(:subnet-atom rt)` (attaching authoritative runtime `:epoch`
   when present and not overridden) and executes all resulting effects."
  [rt event]
  (let [rt-ep (current-runtime-epoch rt)
        ev (cond-> event
             (and (nil? (:epoch event)) (some? rt-ep))
             (assoc :epoch rt-ep))
        res-box (atom nil)]
    (swap! (:subnet-atom rt)
           (fn [inst]
             (let [r (subnet/reduce-subnet inst ev)]
               (reset! res-box r)
               (:state r))))
    (let [res @res-box]
      (execute-subnet-effects! rt (:effects res) ev)
      res)))

(defn receive-peer-message!
  "Applies an inbound peer replication, blob-fetch, or heartbeat message to `rt`.
   Strictly evaluates `:dac` against local `(current-runtime-epoch rt)`, never trusting remote `:epoch` (`F-B1`)."
  [rt msg]
  (let [now-ms (long (or (:now-ms msg) (System/currentTimeMillis)))
        local-ep (current-runtime-epoch rt)]
    (case (:type msg)
      :peer-heartbeat
      (submit-event! rt {:type :leader-heartbeat
                         :from (:from msg)
                         :term (:term msg)
                         :leader-id (:leader-id msg)
                         :now-ms now-ms
                         :from-peer? true})

      :peer-put-blob
      (submit-event! rt (cond-> {:type :put-blob
                                 :sender (:sender msg)
                                 :blob (:blob msg)
                                 :now-ms now-ms
                                 :from-peer? true}
                          (:dac msg) (assoc :dac (:dac msg))
                          (some? local-ep) (assoc :epoch local-ep)))

      :peer-publish-pointer
      (submit-event! rt (cond-> {:type :publish-pointer
                                 :sender (:sender msg)
                                 :pointer (:pointer msg)
                                 :now-ms now-ms
                                 :from-peer? true}
                          (:dac msg) (assoc :dac (:dac msg))
                          (some? local-ep) (assoc :epoch local-ep)))

      :peer-fetch-blob
      (let [cid (:cid msg)
            disk-res (when (:state-dir rt) (blob-fs/read-blob! (:state-dir rt) cid))
            send-fn (active-peer-sender rt)]
        (when (and (:ok? disk-res) (fn? send-fn))
          (send-fn {:type :peer-put-blob
                    :subnet (:subnet-id @(:subnet-atom rt))
                    :sender (:default-sender rt)
                    :blob (:blob disk-res)}))
        {:applied? (:ok? disk-res)})

      (do
        (apply-shell-event! (:shell-atom rt)
                            {:type :drop :reason :unknown-peer-message :detail (:type msg)})
        {:applied? false :error :unknown-peer-message}))))

(defn tick-runtime!
  "Advances leader-election liveness & broadcasts heartbeats."
  ([rt] (tick-runtime! rt (System/currentTimeMillis)))
  ([rt now-ms]
   (submit-event! rt {:type :leader-tick :now-ms now-ms})))

(defn chunk-store-usage
  "Computes committed and staged-but-unhashed bytes at rest for `rt` (BIP-017a)."
  [rt]
  (let [inst (when (:subnet-atom rt) @(:subnet-atom rt))
        blobs (merge (get-in inst [:data :blobs] {}) (:blobs inst {}))
        committed (reduce (fn [acc [_ b]]
                            (let [bs (:blob/bytes b)]
                              (+ acc (long (cond
                                             (bytes? bs) (alength ^bytes bs)
                                             (some? (:blob/size b)) (:blob/size b)
                                             :else 0)))))
                          0
                          blobs)
        shell-st (when (:shell-atom rt) @(:shell-atom rt))
        staged (long (or (when (:staged-unhashed-bytes-atom rt) @(:staged-unhashed-bytes-atom rt))
                         (:staged-unhashed-bytes shell-st)
                         0))]
    {:committed-bytes committed
     :staged-unhashed-bytes staged
     :bytes-at-rest (+ committed staged)}))

(defn check-chunk-store-quota!
  "Evaluates BIP-017a chunk store quota for `incoming-bytes` against `:max-chunk-store-bytes`
   (counting staged-but-unhashed bytes). Records counted `:diagnose` effects on `rt`."
  [rt config incoming-bytes]
  (let [{:keys [committed-bytes staged-unhashed-bytes]} (chunk-store-usage rt)
        max-quota (or (get-in config [:http :max-chunk-store-bytes])
                      (:max-chunk-store-bytes config)
                      (get-in (:config rt) [:http :max-chunk-store-bytes])
                      (:max-chunk-store-bytes (:config rt))
                      chunk-const/default-infra-chunk-quota-bytes)
        q-res (chunk-const/evaluate-chunk-quota
               {:committed-bytes committed-bytes
                :staged-unhashed-bytes staged-unhashed-bytes
                :incoming-bytes (long incoming-bytes)
                :max-quota-bytes max-quota})]
    (when (and (:shell-atom rt) (seq (:effects q-res)))
      (doseq [eff (:effects q-res)]
        (apply-shell-event! (:shell-atom rt)
                            {:type :diagnose
                             :reason (:kind eff)
                             :message (:reason eff)})))
    q-res))

(defn put-blob!
  "Submits `:put-blob` to `rt` (persisting to `blob-fs` and replicating if `:eager-push`)."
  ([rt blob] (put-blob! rt blob {}))
  ([rt blob opts]
   (submit-event! rt (merge {:type :put-blob
                             :sender (or (:sender opts) (:default-sender rt))
                             :blob blob
                             :now-ms (or (:now-ms opts) (System/currentTimeMillis))}
                            opts))))

(defn publish-blob-and-pointer!
  "Convenience helper: stores `blob`, signs `Pointer` at `path` (attaching current `:leader-term` if needed),
   and submits `:publish-pointer` to `rt`."
  [rt {:keys [blob path authority-pubkey authority-privkey proof expires dac epoch now-ms] seq-num :seq}]
  (let [t (long (or now-ms (System/currentTimeMillis)))
        put-res (put-blob! rt blob (cond-> {:sender authority-pubkey :now-ms t}
                                     dac (assoc :dac dac)
                                     (some? epoch) (assoc :epoch epoch)))]
    (if-not (:applied? put-res)
      put-res
      (let [inst @(:subnet-atom rt)
            sid (:subnet-id inst)
            le-term (get-in inst [:leader-election :term])
            ptr-map (cond-> {:pointer/authority authority-pubkey
                             :pointer/subnet sid
                             :pointer/path path
                             :pointer/seq (long (or seq-num 1))
                             :pointer/target (:blob/cid blob)
                             :pointer/proof (or proof {:proof/type :self})}
                      (some? le-term) (assoc :pointer/leader-term (long le-term))
                      (some? expires) (assoc :pointer/expires (long expires)))
            signed-ptr (data/sign-pointer authority-privkey ptr-map)]
        (submit-event! rt (cond-> {:type :publish-pointer
                                   :sender authority-pubkey
                                   :pointer signed-ptr
                                   :now-ms t}
                            dac (assoc :dac dac)
                            (some? epoch) (assoc :epoch epoch)))))))

(defn resolve-cid-blob!
  "Resolves an immutable `cid` in `rt` (checking `:subnet/denied-cids` first and hydrating from `blob-fs` if cold)."
  ([rt cid]
   (resolve-cid-blob! rt cid (System/currentTimeMillis)))
  ([rt cid now-ms]
   (if (or (nil? rt) (nil? (:subnet-atom rt)) (nil? cid) (str/blank? (str cid)))
     {:ok? false :error :not-found}
     (let [norm-cid (str/lower-case (str/trim (str cid)))
           inst @(:subnet-atom rt)
           sid (:subnet-id inst)
           denied-cids (into #{}
                             (map #(str/lower-case (str/trim (str %))))
                             (get-in inst [:policy :subnet/denied-cids] #{}))]
       (if (contains? denied-cids norm-cid)
         {:ok? false :denied? true :tombstoned? false :error :denied-cid :cid norm-cid}
         (let [res-box (atom nil)
               _ (swap! (:subnet-atom rt)
                        (fn [cur]
                          (let [r (data/get-blob (get-in cur [:data :blobs]) norm-cid {:subnet sid :now-ms now-ms})]
                            (reset! res-box r)
                            (assoc-in cur [:data :blobs] (:store r)))))
               r1 @res-box]
           (if (:hit? r1)
             {:ok? true
              :cid norm-cid
              :blob (:blob r1)
              :file (when (:state-dir rt) (blob-fs/blob-file (:state-dir rt) norm-cid))}
             (do
               (execute-subnet-effects! rt (:effects r1) {:type :get-blob :cid norm-cid})
               (let [r2 (data/get-blob (get-in @(:subnet-atom rt) [:data :blobs]) norm-cid {:subnet sid :now-ms now-ms})]
                 (if (:hit? r2)
                   {:ok? true
                    :cid norm-cid
                    :blob (:blob r2)
                    :file (when (:state-dir rt) (blob-fs/blob-file (:state-dir rt) norm-cid))}
                   {:ok? false :error :missing-blob :cid norm-cid}))))))))))

(defn resolve-path-blob!
  "Resolves `(subnet, path)` in `rt`, hydrating from `blob-fs` via `:fetch-blob` if cold-evicted from RAM.
   Enforces hard-`404` on tombstones (`:pointer/target nil`) and `:subnet/denied-cids` (`BIP-004` `F-R7`),
   returning `{:ok? false :denied? true :tombstoned? ... :pointer ptr :cid ...}` without blob bytes."
  ([rt path]
   (resolve-path-blob! rt path (System/currentTimeMillis)))
  ([rt path now-ms]
   (if (or (nil? rt) (nil? (:subnet-atom rt)))
     {:ok? false :error :not-found}
     (let [inst @(:subnet-atom rt)
           sid (:subnet-id inst)
           path-str (str path)
           raw-ptr (or (get-in inst [:data :pointers [(str sid) path-str]])
                       (get-in inst [:pointers [(str sid) path-str]])
                       (get-in inst [:pointers path-str]))
           tombstoned-in-set? (or (contains? (:tombstones inst) path-str)
                                  (contains? (get-in inst [:data :tombstones]) path-str))
           tombstoned? (boolean (or tombstoned-in-set?
                                    (and raw-ptr (nil? (:pointer/target raw-ptr)))))
           denied-cids (into #{}
                             (map #(str/lower-case (str/trim (str %))))
                             (get-in inst [:policy :subnet/denied-cids] #{}))
           raw-cid (when-let [t (:pointer/target raw-ptr)]
                     (str/lower-case (str/trim (str t))))
           denied-cid? (boolean (and raw-cid (contains? denied-cids raw-cid)))]
       (if (or tombstoned? denied-cid?)
         {:ok? false
          :denied? true
          :tombstoned? tombstoned?
          :error (if tombstoned? :tombstoned :denied-cid)
          :pointer raw-ptr
          :cid (:pointer/target raw-ptr)}
         (let [ptr (data/resolve-pointer (:data inst) sid path-str now-ms)]
           (if-not ptr
             {:ok? false :error :not-found}
             (let [cid (:pointer/target ptr)
                   cid-res (resolve-cid-blob! rt cid now-ms)]
               (if (:ok? cid-res)
                 (assoc cid-res :pointer ptr)
                 (assoc cid-res :pointer ptr))))))))))

(defn- parse-release-pointer-payload
  "Parses a `web/app/release` blob (JSON or EDN) into `{:release ... :envelope ...}`."
  [bs]
  (let [s (fressian/bytes->utf8 bs)
        parsed (or (try (json/read-str s) (catch Exception _ nil))
                   (try (edn/read-string s) (catch Exception _ nil)))]
    (when (map? parsed)
      (let [rel (or (:release parsed) (get parsed "release"))
            env (or (:envelope parsed) (get parsed "envelope"))]
        (when (and (map? rel) (map? env))
          {:release rel :envelope env})))))

(defn- hydrate-release-blobs!
  [rt release now-ms]
  (let [hdr-cid (or (:headers-config-cid release) (get release "headers_config_cid") (get release "headers-config-cid"))
        assets (or (:assets release) (get release "assets") {})
        asset-cids (keep (fn [[_ v]] (when (map? v) (or (:cid v) (get v "cid")))) assets)
        all-cids (distinct (remove nil? (cons hdr-cid asset-cids)))]
    (reduce (fn [acc cid]
              (let [res (resolve-cid-blob! rt cid now-ms)]
                (if-let [bs (and (:ok? res) (get-in res [:blob :blob/bytes]))]
                  (assoc acc (str/lower-case (str/trim (str cid))) bs)
                  acc)))
            {}
            all-cids)))

(defn apply-app-release!
  "Atomically applies a BIP-017b release transition to `(:app-release-atom rt)`
   and forwards any `:diagnose` effects to `(:shell-atom rt)`."
  [rt event]
  (if-let [ar-atom (:app-release-atom rt)]
    (let [effs-box (atom [])]
      (swap! ar-atom
             (fn [st]
               (let [[st' effs] (app-release/transition st event)]
                 (reset! effs-box effs)
                 st')))
      (doseq [eff @effs-box]
        (when (= :diagnose (:type eff))
          (apply-shell-event! (:shell-atom rt)
                              {:type :diagnose
                               :reason (or (:kind eff) :app-release-diagnose)
                               :detail (:reason eff)})))
      {:state @ar-atom :effects @effs-box})
    {:state nil :effects []}))

(defn resolve-app-release-asset!
  "Resolves `/app/*` requests atomically against the `web/app/release` pointer when present.
   Returns `{:ok? false :fallback? true}` when no `web/app/release` pointer exists yet so
   legacy individual `web/app/*` pointers continue serving without regression."
  ([rt req-path]
   (resolve-app-release-asset! rt req-path (System/currentTimeMillis)))
  ([rt req-path now-ms]
   (let [ar-atom (:app-release-atom rt)
         ptr-res (resolve-path-blob! rt "web/app/release" now-ms)]
     (cond
       (nil? ar-atom)
       {:ok? false :fallback? true}

       (and (not (:ok? ptr-res))
            (nil? (:active-release @ar-atom)))
       {:ok? false :fallback? true}

       :else
       (do
         (when (:ok? ptr-res)
           (when-let [{:keys [release envelope]} (parse-release-pointer-payload (get-in ptr-res [:blob :blob/bytes]))]
             (let [cur-cid (get-in @ar-atom [:active-release :release-cid])
                   cand-cid (app-release/release-cid release)]
               (when (not= cand-cid cur-cid)
                 (let [blobs (hydrate-release-blobs! rt release now-ms)
                       cur-gen (:generation @ar-atom 0)]
                   (apply-app-release! rt {:type :apply-release
                                           :generation cur-gen
                                           :release release
                                           :envelope envelope
                                           :blobs blobs}))))))
         (let [st @ar-atom
               active (:active-release st)]
           (if-not active
             {:ok? false :status 503 :error (or (:last-error st) :release-not-active)}
             (let [asset-key (app-release/sanitize-app-asset-key req-path)
                   asset-cid (when asset-key (get-in active [:assets asset-key :cid]))
                   blobs (if asset-cid
                           (let [r (resolve-cid-blob! rt asset-cid now-ms)]
                             (if-let [bs (and (:ok? r) (get-in r [:blob :blob/bytes]))]
                               {asset-cid bs}
                               {}))
                           {})
                   resp (app-release/resolve-app-asset-response st req-path blobs)]
               (doseq [eff (:effects resp)]
                 (when (= :diagnose (:type eff))
                   (apply-shell-event! (:shell-atom rt)
                                       {:type :diagnose
                                        :reason (or (:kind eff) :app-release-diagnose)
                                        :detail (:reason eff)})))
               resp))))))))

(defn merge-upgraded-policy
  "Pure helper (`F-D31-BUG-3`): merges newly added `:subnet/path-acl` patterns and upgraded
   `:signers` sets from `default-pol` into a persisted `snap-pol` loaded from `subnet-pointers.fressian`."
  [default-pol snap-pol]
  (cond
    (nil? snap-pol) default-pol
    (nil? default-pol) snap-pol
    :else
    (let [def-acl (vec (or (:subnet/path-acl default-pol) []))
          snap-acl (vec (or (:subnet/path-acl snap-pol) []))
          snap-by-pat (into {} (map (fn [r] [(:pattern r) r]) snap-acl))
          def-pats (set (map :pattern def-acl))
          merge-rule (fn [def-rule snap-rule]
                       (if (nil? snap-rule)
                         def-rule
                         (let [def-p (:principal def-rule)
                               snap-p (:principal snap-rule)
                               def-signers (:signers def-p)
                               snap-signers (:signers snap-p)
                               merged-p (cond-> (merge def-p snap-p)
                                          (or (seq def-signers) (seq snap-signers))
                                          (assoc :signers (into (set (or snap-signers #{}))
                                                                (or def-signers #{}))))]
                           (assoc snap-rule :principal merged-p))))
          merged-def (mapv (fn [def-r]
                             (merge-rule def-r (get snap-by-pat (:pattern def-r))))
                           def-acl)
          extra-snap (filterv #(not (contains? def-pats (:pattern %))) snap-acl)
          final-acl (into merged-def extra-snap)
          merged-denied (into (set (or (:subnet/denied-cids default-pol) #{}))
                              (or (:subnet/denied-cids snap-pol) #{}))
          merged-hosted (into (set (or (:subnet/hosted-subnets default-pol) #{}))
                              (or (:subnet/hosted-subnets snap-pol) #{}))
          merged-base (cond-> (assoc snap-pol :subnet/path-acl final-acl)
                        (seq merged-denied) (assoc :subnet/denied-cids merged-denied)
                        (seq merged-hosted) (assoc :subnet/hosted-subnets merged-hosted))]
      (assoc merged-base :subnet/genesis-policy-cid (subnet/policy-cid merged-base)))))

(defn start-subnet-runtime!
  "Initializes and starts a single-authority Subnet shell runtime (`:phase :running`).
   Enforces `F-B2` fail-fast shared `:tls-secret` / `:tls-secret-file` on multi-node TLS-managed runtimes."
  [opts]
  (let [state-dir (:state-dir opts)
        _ (when state-dir (.mkdirs (io/file state-dir)))
        shell-atom (atom (init-shell-state :subnet-runtime))
        _ (apply-shell-event! shell-atom {:type :start})
        gen (:generation @shell-atom)
        resolved-secret (resolve-tls-secret opts)
        multi-node? (> (count (or (:all-nodes opts) #{})) 1)
        needs-shared-secret? (and multi-node? (or (:tls-manager opts) (:require-tls-secret? opts)))]
    (if (and needs-shared-secret? (nil? resolved-secret))
      (do
        (apply-shell-event! shell-atom {:type :failed :generation gen :error :missing-shared-tls-secret})
        (throw (ex-info "Multi-node infra runtime requires explicit shared :tls-secret or :tls-secret-file"
                        {:error :missing-shared-tls-secret})))
      (let [snap (load-pointers-snapshot state-dir)
            sid (or (get-in opts [:policy :subnet/id]) "bitecho.org/infra")
            persisted-pol-ptr (when (and snap (= sid (:subnet-id snap)))
                                (get-in snap [:pointers [sid "subnet/policy"]]))
            persisted-floor (long (or (when (and snap (= sid (:subnet-id snap)))
                                        (:policy-seq-floor snap))
                                      0))
            seed-pol (or (:seed-genesis-policy opts)
                         (when-let [p (:seed-genesis-policy-path opts)]
                           (let [f (File. (str p))]
                             (when (.exists f)
                               (edn/read-string (slurp f))))))
            policy-boot (wave-c/evaluate-policy-boot
                         {:infra-enabled? (boolean (:strict-policy-boot? opts))
                          :persisted-policy persisted-pol-ptr
                          :persisted-floor persisted-floor
                          :seed-genesis-policy seed-pol
                          :generation gen})
            _ (when-not (:ok? policy-boot)
                (apply-shell-event! shell-atom {:type :failed :generation gen :error (:error policy-boot)})
                (throw (ex-info (str "Fail-closed policy boot rejected: " (:error policy-boot))
                                {:error (:error policy-boot) :diagnose (:diagnose policy-boot)})))
            op-params-res (wave-c/validate-operational-params
                           (or (when (and snap (= sid (:subnet-id snap))) (:operational-params snap))
                               (:operational-params opts)
                               wave-c/default-devnet-operational-params))
            init-res (subnet/init-subnet-instance (:policy opts) opts)]
        (if-not (:ok? init-res)
          (do
            (apply-shell-event! shell-atom {:type :failed :generation gen :error (:error init-res)})
            (throw (ex-info (str "Invalid subnet policy: " (:error init-res)) {:error (:error init-res)})))
          (let [inst0 (let [base-inst (if (and snap (= (:subnet-id (:instance init-res)) (:subnet-id snap)))
                                        (reduce (fn [acc [[_ _ :as k] ptr]]
                                                  (-> acc
                                                      (assoc-in [:data :pointers k] ptr)
                                                      (update-in [:data :blobs] #(if (:pointer/target ptr)
                                                                                   (data/pin-blob % (:pointer/target ptr))
                                                                                   %))))
                                                (cond-> (:instance init-res)
                                                  (:policy snap) (assoc :policy (merge-upgraded-policy (:policy opts) (:policy snap))))
                                                (:pointers snap))
                                        (:instance init-res))]
                        (cond-> (assoc base-inst
                                       :policy-seq-floor (long (or (:policy-seq-floor policy-boot) persisted-floor 0)))
                          (:ok? op-params-res) (assoc :operational-params (:params op-params-res))))
                subnet-atom (atom inst0)
                default-sender (or (:default-sender opts)
                                   (when (string? (:node-id opts)) (:node-id opts))
                                   (first (get-in (:policy opts) [:subnet/gate :gate/trust-anchors])))
                validator-bootstrap (:validator-bootstrap opts)
                val-node (:validator-node opts)
                poll-ms (long (or (:validator-poll-interval-ms opts) 10000))
                last-poll-atom (atom 0)
                ticker (when (or (:heartbeat-ticker? opts) (some? validator-bootstrap) (some? val-node))
                         (Executors/newSingleThreadScheduledExecutor))
                io-executor (Executors/newSingleThreadExecutor
                             (reify ThreadFactory
                               (newThread [_ r]
                                 (doto (Thread. ^Runnable r)
                                   (.setName "bitecho-infra-async-io")
                                   (.setDaemon true)))))
                pointer-writer-atom (atom (snap/init-writer-state {:node-id (or (:node-id opts) "infra-pointers")}))
                app-release-atom (atom (app-release/init-release-state
                                        {:genesis-anchor-cid (or (:genesis-anchor-cid opts)
                                                                 (get-in inst0 [:policy :subnet/genesis-policy-cid]))
                                         :trusted-signers (or (:release-signers opts)
                                                              (get-in inst0 [:policy :subnet/gate :gate/trust-anchors]))
                                         :threshold (or (:release-threshold opts) 2)
                                         :max-bytes (:app-release-max-bytes opts)}))
                rt {:shell-atom shell-atom
                    :subnet-atom subnet-atom
                    :app-release-atom app-release-atom
                    :epoch-atom (atom (:initial-epoch opts))
                    :epoch-fn (:epoch-fn opts)
                    :peer-identity (:peer-identity opts)
                    :validator-node val-node
                    :validator-bootstrap validator-bootstrap
                    :state-dir state-dir
                    :node-id (:node-id opts)
                    :node-privkey (:node-privkey opts)
                    :default-sender default-sender
                    :tls-manager (:tls-manager opts)
                    :tls-secret (or resolved-secret (when-not multi-node? (:node-privkey opts)))
                    :send-to-peers! (:send-to-peers! opts)
                    :send-to-peers!-atom (atom nil)
                    :on-leader-elected (:on-leader-elected opts)
                    :on-fetch-blob (:on-fetch-blob opts)
                    :on-fetch-blob-atom (atom nil)
                    :ticker ticker
                    :io-executor io-executor
                    :pointer-writer-atom pointer-writer-atom}]
            (if val-node
              (try
                (let [st @(:state-atom val-node)
                      pub (or (:pubkey-hex (:peer-identity rt)) (:default-sender rt))
                      nonce (str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID))
                      snap (when (and st (:identity val-node))
                             ((requiring-resolve 'bitecho.shell.mesh/build-validator-chain-state-snapshot)
                              st (:identity val-node) pub nonce))]
                  (when snap
                    (ingest-validator-chain-state! rt snap)))
                (catch Exception _ nil))
              (when (some? validator-bootstrap)
                (reset! last-poll-atom (System/currentTimeMillis))
                (try (sync-runtime-epoch-from-validators! rt validator-bootstrap (:inband-snapshot-fetcher opts))
                     (catch Exception _ nil))))
            (when ticker
              (let [hb-ms (long (get-in inst0 [:leader-election :heartbeat-interval-ms] 2000))]
                (.scheduleAtFixedRate ^ScheduledExecutorService ticker
                                      ^Runnable (fn []
                                                  (try
                                                    (when (:heartbeat-ticker? opts)
                                                      (tick-runtime! rt))
                                                    (if val-node
                                                      (let [now (System/currentTimeMillis)]
                                                        (when (>= (- now @last-poll-atom) poll-ms)
                                                          (reset! last-poll-atom now)
                                                          (let [st @(:state-atom val-node)
                                                                pub (or (:pubkey-hex (:peer-identity rt)) (:default-sender rt))
                                                                nonce (str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID))
                                                                snap (when (and st (:identity val-node))
                                                                       ((requiring-resolve 'bitecho.shell.mesh/build-validator-chain-state-snapshot)
                                                                        st (:identity val-node) pub nonce))]
                                                            (when snap
                                                              (ingest-validator-chain-state! rt snap)))))
                                                      (when (some? validator-bootstrap)
                                                        (let [now (System/currentTimeMillis)]
                                                          (when (>= (- now @last-poll-atom) poll-ms)
                                                            (reset! last-poll-atom now)
                                                            (sync-runtime-epoch-from-validators!
                                                             rt validator-bootstrap (:inband-snapshot-fetcher opts))))))
                                                    (catch Exception _ nil)))
                                      hb-ms hb-ms TimeUnit/MILLISECONDS)))
            (apply-shell-event! shell-atom {:type :started :generation gen :resources {:ticker ticker :io-executor io-executor}})
            rt))))))

(defn stop-subnet-runtime!
  "Stops background heartbeat ticker and drains async I/O executor cleanly, transitioning runtime shell to `:stopped`."
  [rt]
  (apply-shell-event! (:shell-atom rt)
                      {:type :stop}
                      (fn [{:keys [ticker io-executor]}]
                        (when ticker
                          (try (.shutdownNow ^ScheduledExecutorService ticker) (catch Exception _ nil)))
                        (when io-executor
                          (try
                            (.shutdown ^ExecutorService io-executor)
                            (.awaitTermination ^ExecutorService io-executor 2000 TimeUnit/MILLISECONDS)
                            (catch Exception _ nil)))))
  rt)

(defn runtime-status
  "Returns unified shell lifecycle + Subnet diagnostics summary."
  [rt]
  (let [sh (shell-status-summary @(:shell-atom rt))
        sub @(:subnet-atom rt)]
    (assoc sh
           :subnet-id (:subnet-id sub)
           :epoch (current-runtime-epoch rt)
           :role (get-in sub [:leader-election :role])
           :leader-id (get-in sub [:leader-election :leader-id])
           :term (get-in sub [:leader-election :term])
           :healthy-nodes (get-in sub [:leader-election :healthy-nodes])
           :subnet-diagnostics (:diagnostics sub))))

;; =============================================================================
;; 5. Phase C: 3-Node `clj-datachannel` Mutual-DTLS Peer Mesh (`:5000..5002`)
;; =============================================================================

(defn- validate-legacy-ed25519-pair!
  [pubkey-hex privkey-hex src-path]
  (let [pub-h (some-> pubkey-hex str str/trim str/lower-case)
        priv-h (some-> privkey-hex str str/trim str/lower-case)
        pub-bs (try (when pub-h (basalt/hex->bytes pub-h)) (catch Exception _ nil))
        priv-bs (try (when priv-h (basalt/hex->bytes priv-h)) (catch Exception _ nil))
        probe (fressian/utf8->bytes "bitecho-legacy-keypair-probe")
        valid? (try
                 (and pub-bs priv-bs
                      (crypto/verify pub-bs probe (crypto/sign priv-bs probe)))
                 (catch Exception _ false))]
    (when-not valid?
      (throw (ex-info "Corrupt or mismatched Ed25519 keypair in legacy node-identity.edn"
                      {:file src-path :pubkey-hex pub-h})))
    {:pubkey-hex pub-h
     :privkey-hex priv-h
     :privkey-bytes priv-bs
     :keypair {:public pub-bs :private priv-bs}}))

(defn load-or-create-infra-peer-identity!
  "Loads or creates the persistent Ed25519 + DTLS identity for an infra node (`F-C1` / `B1`):
   - Production `clj-web` `<state-dir>/cluster/node-identity.edn` files contain `{:cert-pem, :key-pem, :fingerprint, :ice-creds}`
     and no Ed25519 keypair. On first cutover load, preserves the exact `clj-web` DTLS certificate, private key,
     SHA-256 `:fingerprint`, and `:ice-creds` while minting a fresh Bitecho Ed25519 identity once into
     `<state-dir>/identity/node-identity.edn` and returning that stable Ed25519 identity across all subsequent reloads.
   - If `<state-dir>/cluster/node-identity.edn` also contains `:pubkey-hex` / `:privkey-hex`, cryptographically
     validates (`crypto/sign` + `crypto/verify` probe, failing closed on corruption/mismatch) and uses that Ed25519 keypair."
  [state-dir node-id]
  (let [legacy-file (io/file state-dir "cluster" "node-identity.edn")]
    (if-not (.exists legacy-file)
      (let [base-id (identity/load-or-create-node-identity! state-dir node-id)
            priv-bytes (or (get-in base-id [:keypair :private])
                           (basalt/hex->bytes (:privkey-hex base-id)))]
        (assoc base-id :privkey-bytes priv-bytes))
      (let [d (edn/read-string (slurp legacy-file))
            cert (identity/parse-cert-pem (:cert-pem d))
            k (identity/parse-private-key-pem (:key-pem d))
            fp (identity/normalize-fingerprint (:fingerprint d))
            ice-creds (:ice-creds d)
            has-legacy-ed? (or (contains? d :pubkey-hex) (contains? d :privkey-hex))]
        (when (or (nil? cert) (nil? k))
          (throw (ex-info "Corrupt DTLS certificate/key in legacy node-identity.edn"
                          {:file (.getAbsolutePath legacy-file)})))
        (if has-legacy-ed?
          (let [ed (validate-legacy-ed25519-pair! (:pubkey-hex d) (:privkey-hex d) (.getAbsolutePath legacy-file))]
            (cond-> (merge ed
                           {:node-id node-id
                            :fingerprint fp
                            :cert-data {:cert cert :key k :fingerprint fp}})
              ice-creds (assoc :ice-creds ice-creds)))
          (let [base-id (identity/load-or-create-node-identity! state-dir node-id)
                priv-bytes (or (get-in base-id [:keypair :private])
                               (basalt/hex->bytes (:privkey-hex base-id)))]
            (cond-> (assoc base-id
                           :privkey-bytes priv-bytes
                           :fingerprint fp
                           :cert-data {:cert cert :key k :fingerprint fp})
              ice-creds (assoc :ice-creds ice-creds))))))))

(defn- push-anti-entropy-snapshot-to-peer!
  [rt send-one!]
  (let [inst @(:subnet-atom rt)
        sid (:subnet-id inst)
        ptrs (vals (get-in inst [:data :pointers] {}))]
    (doseq [ptr ptrs]
      (when-let [cid (:pointer/target ptr)]
        (let [disk-res (when (:state-dir rt) (blob-fs/read-blob! (:state-dir rt) cid))]
          (when (:ok? disk-res)
            (send-one! {:type :peer-put-blob
                        :subnet sid
                        :sender (:pointer/authority ptr)
                        :blob (:blob disk-res)}))))
      (send-one! {:type :peer-publish-pointer
                  :subnet sid
                  :sender (:pointer/authority ptr)
                  :pointer ptr}))))

(defn calculate-infra-ports
  "Calculates {:local-port ... :remote-port ...} for datachannel communication between node-id and peer-id.
   Respects :infra-port in config/nodes-cfg, defaulting to :port or 5000."
  ([config node-id peer-id]
   (calculate-infra-ports config node-id peer-id (get-in config [:cluster :nodes] {})))
  ([config node-id peer-id nodes-cfg]
   (let [sorted-ids (vec (sort-by name (keys nodes-cfg)))
         node-idx (into {} (map-indexed (fn [i k] [k i]) sorted-ids))
         multi-peer? (> (count nodes-cfg) 2)
         peer-cfg (get nodes-cfg peer-id)
         base-peer-port (int (or (:infra-port peer-cfg) (:port peer-cfg) (:infra-port config) (:port config) 5000))
         peer-port (if multi-peer?
                     (+ base-peer-port (int (get node-idx node-id 0)))
                     base-peer-port)
         base-local-port (int (or (get-in nodes-cfg [node-id :infra-port])
                                  (get-in nodes-cfg [node-id :port])
                                  (:infra-port config)
                                  (:port config)
                                  5000))
         local-port (if multi-peer?
                      (+ base-local-port (int (get node-idx peer-id 0)))
                      base-local-port)]
     {:local-port local-port
      :remote-port peer-port})))

(defn start-datachannel-peer-mesh!
  "Starts mutual-DTLS-authenticated `clj-datachannel` UDP peer connections across `[:cluster :nodes]`
   and wires `rt` to broadcast heartbeats, Blobs, Pointers, and `:fetch-blob` peer pulls."
  [config rt]
  (let [shell-atom (atom (init-shell-state :infra-peer-mesh))
        _ (apply-shell-event! shell-atom {:type :start})
        gen (:generation @shell-atom)
        node-id (or (:node/id config) (:node-id rt))
        state-dir (or (:state-dir config) (:state-dir rt))
        cluster-cfg (get config :cluster {})
        nodes-cfg (get cluster-cfg :nodes {})
        peer-ids (disj (set (keys nodes-cfg)) node-id)
        hb-interval (long (get cluster-cfg :heartbeat-interval-ms 2000))
        hb-timeout (long (get cluster-cfg :heartbeat-timeout-ms 6000))
        running? (AtomicBoolean. true)
        scheduler (Executors/newSingleThreadScheduledExecutor)
        peer-conns-atom (atom {})
        local-ident (load-or-create-infra-peer-identity! state-dir node-id)
        local-fp (identity/normalize-fingerprint (:fingerprint local-ident))
        send-to-conn! (fn [conn msg]
                        (when-let [dc-node (:node conn)]
                          (let [ch-id (if (= :peer-heartbeat (:type msg))
                                        (or @(:heartbeat-id conn) @(:control-id conn))
                                        @(:control-id conn))]
                            (when ch-id
                              (api/send! dc-node (fressian/encode-wire msg) ch-id)))))
        broadcast! (fn [msg]
                     (doseq [[pid conn] @peer-conns-atom]
                       (try
                         (send-to-conn! conn msg)
                         (catch Exception e
                           (apply-shell-event! shell-atom {:type :diagnose :reason :peer-dc-send-failed :peer pid :detail (.getMessage e)})))))
        connect-peer! (fn [pid]
                        (let [peer-cfg (get nodes-cfg pid)
                              peer-fp (try (identity/normalize-fingerprint (:fingerprint peer-cfg))
                                           (catch Exception _ nil))]
                          (if-not peer-fp
                            (do
                              (apply-shell-event! shell-atom {:type :failed :generation gen :error :missing-peer-dtls-fingerprint :detail pid})
                              (throw (ex-info (str "Missing or invalid DTLS fingerprint for infra peer: " pid) {:peer pid})))
                            (try
                              (when-let [old (:node (get @peer-conns-atom pid))]
                                (try (api/close! old) (catch Exception _ nil))
                                (Thread/sleep 25))
                              (let [peer-ip (or (:ip4 peer-cfg) (:ip peer-cfg) "127.0.0.1")
                                    {:keys [local-port remote-port]} (calculate-infra-ports config node-id pid nodes-cfg)
                                    peer-port remote-port
                                    active? (neg? (compare (name node-id) (name pid)))
                                    setup (if active? "active" "passive")
                                    local-ice (identity/deterministic-ice-creds node-id local-fp)
                                    remote-ice (identity/deterministic-ice-creds pid peer-fp)
                                    raw-node (api/create-node {:port local-port :setup setup})
                                    dc-node (assoc raw-node
                                                   :cert-data (:cert-data local-ident)
                                                   :ice-creds local-ice
                                                   :local-sdp-params (assoc (:local-sdp-params raw-node)
                                                                            :ice-ufrag (:ufrag local-ice)
                                                                            :ice-pwd (:pwd local-ice)
                                                                            :fingerprint local-fp
                                                                            :setup setup))
                                    ctrl-id (atom nil)
                                    hb-id (atom nil)
                                    conn-entry {:node dc-node
                                                :control-id ctrl-id
                                                :heartbeat-id hb-id
                                                :created-at (System/currentTimeMillis)}
                                    callbacks {:on-open
                                               (fn [evt]
                                                 (if-let [ch-id (:channel-id evt)]
                                                   (let [lbl (str (:label evt))]
                                                     (cond
                                                       (= lbl "heartbeat") (reset! hb-id ch-id)
                                                       (nil? @ctrl-id) (reset! ctrl-id ch-id)))
                                                   ;; SCTP association established -> both active & passive sides register control/heartbeat channels
                                                   (let [cid (api/create-data-channel! dc-node "control" {:ordered true})
                                                         hid (api/create-data-channel! dc-node "heartbeat" {:ordered false :max-retransmits 0})]
                                                     (reset! ctrl-id cid)
                                                     (reset! hb-id hid)
                                                     (submit-event! rt {:type :peer-connected :peer-id pid :now-ms (System/currentTimeMillis)})
                                                     (future
                                                       (try
                                                         (Thread/sleep 30)
                                                         (push-anti-entropy-snapshot-to-peer! rt #(send-to-conn! conn-entry %))
                                                         (catch Exception _ nil))))))
                                               :on-message
                                               (fn [evt]
                                                 (try
                                                   (let [p (:payload evt)
                                                         msg (when (fressian/bytes? p) (fressian/decode-wire p))]
                                                     (if (map? msg)
                                                       (receive-peer-message! rt msg)
                                                       (apply-shell-event! shell-atom {:type :drop :reason :malformed-peer-frame :detail pid})))
                                                   (catch Exception e
                                                     (apply-shell-event! shell-atom {:type :drop :reason :peer-decode-error :detail (.getMessage e)}))))
                                               :on-error
                                               (fn [evt]
                                                 (apply-shell-event! shell-atom
                                                                     {:type :drop
                                                                      :reason :peer-dtls-error
                                                                      :peer pid
                                                                      :detail (or (:message evt) (:error evt) (str evt))}))
                                               :on-close
                                               (fn [_]
                                                 (submit-event! rt {:type :peer-disconnected :peer-id pid :now-ms (System/currentTimeMillis)}))}]
                                (api/start! dc-node {:ip peer-ip
                                                     :port peer-port
                                                     :fingerprint peer-fp
                                                     :remote-ice-ufrag (:ufrag remote-ice)
                                                     :remote-ice-pwd (:pwd remote-ice)}
                                            callbacks)
                                (api/set-max-message-size! dc-node)
                                (swap! peer-conns-atom assoc pid conn-entry))
                              (catch Exception e
                                (apply-shell-event! shell-atom {:type :diagnose :reason :peer-dial-error :peer pid :detail (.getMessage e)}))))))]
    (reset! (:send-to-peers!-atom rt) broadcast!)
    (reset! (:on-fetch-blob-atom rt)
            (fn [{:keys [cid]}]
              (broadcast! {:type :peer-fetch-blob :cid cid})))
    (doseq [pid peer-ids]
      (connect-peer! pid))
    (.scheduleWithFixedDelay scheduler
                             ^Runnable
                             (fn []
                               (when (.get running?)
                                 (try
                                   (let [now (System/currentTimeMillis)]
                                     (tick-runtime! rt now)
                                     (let [healthy (get-in @(:subnet-atom rt) [:leader-election :healthy-nodes] #{})]
                                       (doseq [pid peer-ids]
                                         (let [conn (get @peer-conns-atom pid)
                                               dc (:node conn)
                                               st (when dc (try (api/get-state dc) (catch Exception _ nil)))
                                               age (- now (long (or (:created-at conn) 0)))]
                                           (when (or (nil? conn)
                                                     (= st :closed)
                                                     (and (not (contains? healthy pid)) (>= age hb-timeout)))
                                             (connect-peer! pid))))))
                                   (catch Exception _ nil))))
                             0
                             hb-interval
                             TimeUnit/MILLISECONDS)
    (let [close-fn (fn [{:keys [sched conns]}]
                     (.set running? false)
                     (when sched (try (.shutdownNow ^ScheduledExecutorService sched) (catch Exception _ nil)))
                     (doseq [[_ c] @conns]
                       (when-let [n (:node c)]
                         (try (api/close! n) (catch Exception _ nil)))))]
      (apply-shell-event! shell-atom {:type :started :generation gen :resources {:sched scheduler :conns peer-conns-atom}})
      {:shell-atom shell-atom
       :peer-conns-atom peer-conns-atom
       :stop-fn (fn []
                  (reset! (:send-to-peers!-atom rt) nil)
                  (reset! (:on-fetch-blob-atom rt) nil)
                  (apply-shell-event! shell-atom {:type :stop} close-fn))})))

(defn stop-datachannel-peer-mesh!
  "Stops all `clj-datachannel` peer connections and scheduler cleanly."
  [mesh]
  (when-let [stop-fn (:stop-fn mesh)]
    (stop-fn))
  mesh)

;; =============================================================================
;; 6. Phase C: Pre-Cutover `clj-web` State Migration & Mail Operator Parity
;; =============================================================================

(defn- content-type-for-filename
  [name-str]
  (let [l (str/lower-case (or name-str ""))]
    (cond
      (or (str/ends-with? l ".html") (str/ends-with? l ".htm")) "text/html; charset=utf-8"
      (str/ends-with? l ".md") "text/markdown; charset=utf-8"
      (str/ends-with? l ".json") "application/json; charset=utf-8"
      (or (str/ends-with? l ".js") (str/ends-with? l ".mjs")) "application/javascript; charset=utf-8"
      (str/ends-with? l ".css") "text/css; charset=utf-8"
      (or (str/ends-with? l ".edn") (str/ends-with? l ".txt")) "text/plain; charset=utf-8"
      :else "application/octet-stream")))

(defn- parse-eml-headers-and-body
  [^String raw-eml]
  (let [[hdr-block body-part] (str/split (or raw-eml "") #"\r?\n\r?\n" 2)
        lines (str/split (or hdr-block "") #"\r?\n")
        hdrs (reduce (fn [acc line]
                       (cond
                         (re-matches #"(?i)^From:\s*(.*)$" line)
                         (assoc acc :from (str/trim (second (re-matches #"(?i)^From:\s*(.*)$" line))))
                         (re-matches #"(?i)^To:\s*(.*)$" line)
                         (assoc acc :to (str/trim (second (re-matches #"(?i)^To:\s*(.*)$" line))))
                         (re-matches #"(?i)^Subject:\s*(.*)$" line)
                         (assoc acc :subject (str/trim (second (re-matches #"(?i)^Subject:\s*(.*)$" line))))
                         :else acc))
                     {}
                     lines)
        clean-to (when-let [t (:to hdrs)]
                   (str/lower-case (or (second (re-find #"<([^>]+)>" t)) t)))]
    (assoc hdrs
           :recipient clean-to
           :body (str/trim (or body-part "")))))

(defn- next-seq-for-path
  [rt path]
  (let [inst @(:subnet-atom rt)
        sid (:subnet-id inst)
        existing (get-in inst [:data :pointers [sid path]])]
    (inc (long (or (:pointer/seq existing) 0)))))

(defn migrate-clj-web-state!
  "Idempotently migrates a `clj-web` node's disk state (`certs/`, `mail/*.eml`, authored `:content-root`
   files & directory descriptors, and static DNS records) into `rt`'s `Blob` + `Pointer` store."
  ([rt config]
   (migrate-clj-web-state! rt config {}))
  ([rt config opts]
   (let [state-dir (io/file (or (:state-dir config) (:state-dir rt)))
         content-root (some-> (get-in config [:http :content-root]) io/file)
         domain (or (:domain config) "bitecho.org")
         auth-pub (:default-sender rt)
         auth-priv (:node-privkey rt)
         tls-secret (or (resolve-tls-secret opts) (:tls-secret rt))
         max-asset-bytes (long (or (:max-asset-bytes opts) (* 8 1024 1024)))
         now-ms (System/currentTimeMillis)
         sid (:subnet-id @(:subnet-atom rt))
         tls-migrated? (atom false)
         emails-cnt (atom 0)
         web-cnt (atom 0)
         dns-cnt (atom 0)]

     ;; 1. Migrate TLS bundle (certs/bundle.edn or fullchain.pem + privkey.pem)
     (let [bundle-edn (io/file state-dir "certs" "bundle.edn")
           fullchain (io/file state-dir "certs" "fullchain.pem")
           privkey (io/file state-dir "certs" "privkey.pem")
           {:keys [cert-pem key-pem]}
           (cond
             (.exists bundle-edn) (try (edn/read-string (slurp bundle-edn)) (catch Exception _ nil))
             (and (.exists fullchain) (.exists privkey)) {:cert-pem (slurp fullchain) :key-pem (slurp privkey)}
             :else nil)]
       (when (and cert-pem key-pem tls-secret)
         (when-let [leaf-der (acme-proto/extract-first-pem-cert-der cert-pem)]
           (let [fp (acme-proto/cert-der-sha256-hex leaf-der)
                 existing (data/resolve-pointer (:data @(:subnet-atom rt)) sid "tls/current-cert" now-ms)]
             (when-not (= fp (get-in existing [:pointer/proof :fingerprint]))
               (let [enc-key (encrypt-tls-key-pem tls-secret key-pem)
                     b (data/make-blob (fressian/encode-canonical {:cert-pem cert-pem
                                                                   :encrypted-key enc-key})
                                       "application/fressian")
                     r (publish-blob-and-pointer! rt {:blob b
                                                      :path "tls/current-cert"
                                                      :seq (next-seq-for-path rt "tls/current-cert")
                                                      :authority-pubkey auth-pub
                                                      :authority-privkey auth-priv
                                                      :proof {:proof/type :cert :fingerprint fp}
                                                      :now-ms now-ms})]
                 (when (:applied? r)
                   (reset! tls-migrated? true))))))))

     ;; 2. Migrate mail/*.eml -> message/rfc822 Blobs + mail/<rcpt>/<stem> Pointers
     (let [mail-dir (io/file state-dir "mail")]
       (when (.exists mail-dir)
         (doseq [^File f (sort-by #(.getName ^File %) (.listFiles mail-dir))
                 :when (and (.isFile f) (str/ends-with? (.getName f) ".eml"))]
           (let [raw (slurp f)
                 parsed (parse-eml-headers-and-body raw)
                 rcpt (or (:recipient parsed) (str "postmaster@" domain))
                 stem (str/replace (.getName f) #"\.eml$" "")
                 path (str "mail/" rcpt "/" stem)]
             (when-not (data/resolve-pointer (:data @(:subnet-atom rt)) sid path now-ms)
               (let [b (data/make-blob (fressian/utf8->bytes raw) "message/rfc822")
                     r (publish-blob-and-pointer! rt {:blob b
                                                      :path path
                                                      :seq (next-seq-for-path rt path)
                                                      :authority-pubkey auth-pub
                                                      :authority-privkey auth-priv
                                                      :now-ms now-ms})]
                 (when (:applied? r)
                   (swap! emails-cnt inc))))))))

     ;; 3. Migrate authored static web files & directory/bootstrap descriptors under content-root
     (when (and content-root (.exists content-root))
       (let [root-path (.toRealPath (.toPath content-root) (into-array java.nio.file.LinkOption []))]
         (doseq [^File f (file-seq (.toFile root-path))
                 :when (and (.isFile f) (<= (.length f) max-asset-bytes))]
           (let [rel (str/replace (str (.relativize root-path (.toPath f))) "\\" "/")]
             ;; Skip bare git repositories & hidden files (served zero-copy via content-root fallback)
             (when-not (or (str/starts-with? rel "git/")
                           (str/starts-with? rel ".")
                           (str/includes? rel "/."))
               (let [bs (Files/readAllBytes (.toPath f))
                     b (data/make-blob bs (content-type-for-filename rel))
                     web-path (str "web/" rel)
                     cur-ptr (data/resolve-pointer (:data @(:subnet-atom rt)) sid web-path now-ms)]
                 (when-not (= (:blob/cid b) (:pointer/target cur-ptr))
                   (let [r (publish-blob-and-pointer! rt {:blob b
                                                          :path web-path
                                                          :seq (next-seq-for-path rt web-path)
                                                          :authority-pubkey auth-pub
                                                          :authority-privkey auth-priv
                                                          :now-ms now-ms})]
                     (when (:applied? r)
                       (swap! web-cnt inc))))
                 ;; Also publish canonical "dir/<nick>" or "bootstrap" aliases!
                 (when-let [[_ nick] (re-matches #"directory/([a-z0-9_-]+)\.json" rel)]
                   (let [dir-path (str "dir/" nick)
                         dp (data/resolve-pointer (:data @(:subnet-atom rt)) sid dir-path now-ms)]
                     (when-not (= (:blob/cid b) (:pointer/target dp))
                       (publish-blob-and-pointer! rt {:blob b
                                                      :path dir-path
                                                      :seq (next-seq-for-path rt dir-path)
                                                      :authority-pubkey auth-pub
                                                      :authority-privkey auth-priv
                                                      :now-ms now-ms}))))
                 (when (= rel "devnet/bootstrap.edn")
                   (let [bp (data/resolve-pointer (:data @(:subnet-atom rt)) sid "bootstrap" now-ms)]
                     (when-not (= (:blob/cid b) (:pointer/target bp))
                       (publish-blob-and-pointer! rt {:blob b
                                                      :path "bootstrap"
                                                      :seq (next-seq-for-path rt "bootstrap")
                                                      :authority-pubkey auth-pub
                                                      :authority-privkey auth-priv
                                                      :now-ms now-ms}))))))))))

     ;; 4. Migrate static DNS TXT / MX / CAA records from config
     (let [serial (AtomicLong. 1)
           publish-dns! (fn [rr-type rel records]
                          (when (seq records)
                            (let [path (str "dns/" rr-type "/" rel)
                                  b (data/make-blob (fressian/encode-canonical {:records (vec records)}) "application/fressian")
                                  cur (data/resolve-pointer (:data @(:subnet-atom rt)) sid path now-ms)]
                              (when-not (= (:blob/cid b) (:pointer/target cur))
                                (let [r (publish-blob-and-pointer! rt {:blob b
                                                                       :path path
                                                                       :seq (next-seq-for-path rt path)
                                                                       :authority-pubkey auth-pub
                                                                       :authority-privkey auth-priv
                                                                       :proof {:proof/type :zone :serial (.getAndIncrement serial)}
                                                                       :now-ms now-ms})]
                                  (when (:applied? r)
                                    (swap! dns-cnt inc)))))))]
       (doseq [[rel v] (get-in config [:dns :txt-records] {})]
         (publish-dns! "TXT" (if (keyword? rel) (name rel) (str rel)) (if (coll? v) v [v])))
       (when-let [mxs (seq (get-in config [:dns :mx-records]))]
         (publish-dns! "MX" "@" mxs))
       (when-let [caas (seq (get-in config [:dns :caa-records]))]
         (publish-dns! "CAA" "@" caas)))

     ;; 5. Ingest repo docs, BIPs, and blog posts into Blob + Pointer store (F-D27-3, F-D27-5)
     (let [docs-cnt (atom 0)
           bips-cnt (atom 0)
           blog-cnt (atom 0)
           repo-docs ["ONBOARDING.md" "RELEASE.md" "skill/SKILL.md" "llms.txt"]
           resolve-repo-file (fn [rel-path]
                               (let [candidates [(io/file rel-path)
                                                 (io/file state-dir rel-path)
                                                 (when content-root (io/file content-root rel-path))]]
                                 (first (filter (fn [^File f] (and f (.exists f))) candidates))))]
       ;; 5a. Ingest repo docs into web/<name> (and root aliases)
       (doseq [doc-rel repo-docs
               :let [^File f (resolve-repo-file doc-rel)]
               :when (and f (.isFile f))]
         (let [bs (Files/readAllBytes (.toPath f))
               ct (content-type-for-filename doc-rel)
               b (data/make-blob bs ct)
               web-name (str "web/" (.getName f))
               cur-ptr (data/resolve-pointer (:data @(:subnet-atom rt)) sid web-name now-ms)]
           (when-not (= (:blob/cid b) (:pointer/target cur-ptr))
             (let [r (publish-blob-and-pointer! rt {:blob b
                                                    :path web-name
                                                    :seq (next-seq-for-path rt web-name)
                                                    :authority-pubkey auth-pub
                                                    :authority-privkey auth-priv
                                                    :now-ms now-ms})]
               (when (:applied? r)
                 (swap! docs-cnt inc))))
           ;; Root alias for llms.txt
           (when (= (.getName f) "llms.txt")
             (let [cur-root (data/resolve-pointer (:data @(:subnet-atom rt)) sid "llms.txt" now-ms)]
               (when-not (= (:blob/cid b) (:pointer/target cur-root))
                 (publish-blob-and-pointer! rt {:blob b
                                                :path "llms.txt"
                                                :seq (next-seq-for-path rt "llms.txt")
                                                :authority-pubkey auth-pub
                                                :authority-privkey auth-priv
                                                :now-ms now-ms}))))))

       ;; 5b. Ingest docs/bips/*.edn into bip/<id>
       (let [^File bips-dir (or (resolve-repo-file "docs/bips") (io/file "docs/bips"))]
         (when (and bips-dir (.exists bips-dir) (.isDirectory bips-dir))
           (doseq [^File f (.listFiles bips-dir)
                   :when (and (.isFile f) (str/ends-with? (.getName f) ".edn"))]
             (let [raw (slurp f)
                   parsed (try (edn/read-string raw) (catch Exception _ nil))
                   bip-id (or (:bip-id parsed)
                              (when-let [[_ num] (re-find #"bip-(\d+)" (.getName f))]
                                (str "BIP-" num)))
                   b (data/make-blob (fressian/utf8->bytes raw) "application/edn")]
               (when bip-id
                 (let [path (str "bip/" bip-id)
                       cur-ptr (data/resolve-pointer (:data @(:subnet-atom rt)) sid path now-ms)]
                   (when-not (= (:blob/cid b) (:pointer/target cur-ptr))
                     (let [r (publish-blob-and-pointer! rt {:blob b
                                                            :path path
                                                            :seq (next-seq-for-path rt path)
                                                            :authority-pubkey auth-pub
                                                            :authority-privkey auth-priv
                                                            :now-ms now-ms})]
                       (when (:applied? r)
                         (swap! bips-cnt inc)))))
                 (let [web-path (str "web/bip/" bip-id)
                       cur-web (data/resolve-pointer (:data @(:subnet-atom rt)) sid web-path now-ms)]
                   (when-not (= (:blob/cid b) (:pointer/target cur-web))
                     (publish-blob-and-pointer! rt {:blob b
                                                    :path web-path
                                                    :seq (next-seq-for-path rt web-path)
                                                    :authority-pubkey auth-pub
                                                    :authority-privkey auth-priv
                                                    :now-ms now-ms}))))))))

       ;; 5c. Ingest web/blog/* into web/blog/<name>
       (let [^File blog-dir (or (resolve-repo-file "web/blog") (io/file "web/blog"))]
         (when (and blog-dir (.exists blog-dir) (.isDirectory blog-dir))
           (doseq [^File f (.listFiles blog-dir)
                   :when (.isFile f)]
             (let [bs (Files/readAllBytes (.toPath f))
                   ct (content-type-for-filename (.getName f))
                   b (data/make-blob bs ct)
                   path (str "web/blog/" (.getName f))
                   cur-ptr (data/resolve-pointer (:data @(:subnet-atom rt)) sid path now-ms)]
               (when-not (= (:blob/cid b) (:pointer/target cur-ptr))
                 (let [r (publish-blob-and-pointer! rt {:blob b
                                                        :path path
                                                        :seq (next-seq-for-path rt path)
                                                        :authority-pubkey auth-pub
                                                        :authority-privkey auth-priv
                                                        :now-ms now-ms})]
                   (when (:applied? r)
                     (swap! blog-cnt inc)))))))))

     {:ok? true
      :tls-migrated? @tls-migrated?
      :emails-migrated @emails-cnt
      :web-assets-migrated @web-cnt
      :dns-records-migrated @dns-cnt})))

(defn list-subnet-emails
  "Lists active `mail/<rcpt>/<id>` Pointers in `rt` in chronological path order."
  [rt]
  (let [now-ms (System/currentTimeMillis)
        inst @(:subnet-atom rt)
        sid (:subnet-id inst)
        ptrs (->> (get-in inst [:data :pointers] {})
                  (keep (fn [[[psub ppath] _]]
                          (when (and (= psub sid)
                                     (str/starts-with? ppath "mail/")
                                     (some? (data/resolve-pointer (:data inst) sid ppath now-ms)))
                            ppath)))
                  sort)]
    (mapv (fn [path]
            (let [res (resolve-path-blob! rt path now-ms)
                  raw (when (:ok? res) (fressian/bytes->utf8 (get-in res [:blob :blob/bytes])))
                  parsed (parse-eml-headers-and-body raw)
                  parts (str/split path #"/" 3)
                  mail-id (nth parts 2 path)]
              {:id mail-id
               :path path
               :cid (get-in res [:blob :blob/cid])
               :from (or (:from parsed) "unknown")
               :to (or (:to parsed) (nth parts 1 "unknown"))
               :subject (or (:subject parsed) "(no subject)")
               :body (or (:body parsed) "")
               :raw-eml raw}))
          ptrs)))

(defn read-subnet-email
  "Reads a specific email by `:id` / `:path` (or `\"latest\"` when `target` is nil/blank/`\"latest\"`)."
  [rt target]
  (let [emails (list-subnet-emails rt)
        t (when-not (str/blank? (str (or target ""))) (str/trim (str target)))]
    (when (seq emails)
      (if (or (nil? t) (= t "latest"))
        (last emails)
        (first (filter #(or (= (:id %) t) (= (:path %) t)) emails))))))

(defn delete-subnet-emails!
  "Tombstones (`:pointer/target nil`) matching `mail/*` Pointers in `rt` (`\"all\"`, `\"latest\"`, or specific ID)."
  [rt target]
  (let [emails (list-subnet-emails rt)
        t (when-not (str/blank? (str (or target ""))) (str/trim (str target)))
        selected (cond
                   (empty? emails) []
                   (= t "all") emails
                   (or (nil? t) (= t "latest")) [(last emails)]
                   :else (filterv #(or (= (:id %) t) (= (:path %) t)) emails))
        inst @(:subnet-atom rt)
        sid (:subnet-id inst)
        le-term (get-in inst [:leader-election :term])
        auth-pub (:default-sender rt)
        auth-priv (:node-privkey rt)]
    (doseq [m selected]
      (let [tomb (data/sign-pointer auth-priv
                                    (cond-> {:pointer/authority auth-pub
                                             :pointer/subnet sid
                                             :pointer/path (:path m)
                                             :pointer/seq (next-seq-for-path rt (:path m))
                                             :pointer/target nil
                                             :pointer/proof {:proof/type :self}}
                                      (some? le-term) (assoc :pointer/leader-term (long le-term))))]
        (submit-event! rt {:type :publish-pointer
                           :sender auth-pub
                           :pointer tomb
                           :now-ms (System/currentTimeMillis)})))
    {:deleted (mapv :id selected)
     :count (count selected)}))

(defn start-stun-server!
  "Starts an RFC 5389 UDP STUN Binding responder on `(:bind-ip opts \"0.0.0.0\")` and
   `(:port opts stun-proto/default-stun-port)`. Delegates every datagram purely to
   `bitecho.core.protocol.stun/handle-stun-binding-request` and emits Rule 5 `:diagnose`
   callbacks for malformed requests or I/O errors.
   Returns `{:udp-port <int> :socket <DatagramSocket> :stop! (fn [] ...)}`."
  ([] (start-stun-server! {}))
  ([opts]
   (let [bind-ip (or (:bind-ip opts) "0.0.0.0")
         port (int (or (:port opts) stun-proto/default-stun-port))
         diagnose-fn (:diagnose-fn opts)
         limiter-atom (atom (dns-proto/init-limiter {:capacity (double (or (:rate-capacity opts) 40.0))
                                                     :refill-per-sec (double (or (:rate-refill-per-sec opts) 20.0))}))
         sock (DatagramSocket. port (InetAddress/getByName bind-ip))
         bound-port (.getLocalPort sock)
         running? (AtomicBoolean. true)
         worker (doto (Thread.
                       ^Runnable
                       (fn []
                         (let [buf (byte-array 1500)]
                           (while (.get running?)
                             (try
                               (let [pkt (DatagramPacket. buf (alength buf))]
                                 (.receive sock pkt)
                                 (let [req-bytes (Arrays/copyOf buf (.getLength pkt))
                                       peer-ip (.getHostAddress (.getAddress pkt))
                                       peer-port (.getPort pkt)
                                       subnet-key (dns-proto/ip->subnet-key peer-ip)
                                       now-ms (System/currentTimeMillis)
                                       [old-lim _] (swap-vals! limiter-atom
                                                               (fn [st]
                                                                 (:state (dns-proto/check-and-consume st subnet-key 1.0 now-ms))))
                                       allowed? (:allowed? (dns-proto/check-and-consume old-lim subnet-key 1.0 now-ms))]
                                   (if-not allowed?
                                     (when diagnose-fn
                                       (try
                                         (diagnose-fn {:effect :diagnose
                                                       :reason :stun-rate-limited
                                                       :detail subnet-key})
                                         (catch Exception _ nil)))
                                     (let [res (stun-proto/handle-stun-binding-request
                                                req-bytes {:ip peer-ip :port peer-port})]
                                       (if (:ok? res)
                                         (let [^bytes resp-bytes (:response res)
                                               resp-pkt (DatagramPacket. resp-bytes
                                                                         (alength resp-bytes)
                                                                         (.getAddress pkt)
                                                                         peer-port)]
                                           (.send sock resp-pkt))
                                         (when diagnose-fn
                                           (doseq [eff (:effects res)]
                                             (try (diagnose-fn eff) (catch Exception _ nil)))))))))
                               (catch SocketException _
                                 nil)
                               (catch Exception e
                                 (when (and (.get running?) diagnose-fn)
                                   (try
                                     (diagnose-fn {:effect :diagnose
                                                   :reason :stun-server-io-error
                                                   :message (.getMessage e)})
                                     (catch Exception _ nil))))))))
                       "bitecho-stun-udp-server")
                  (.setDaemon true))]
     (.start worker)
     {:udp-port bound-port
      :socket sock
      :stop! (fn []
               (when (.compareAndSet running? true false)
                 (try (.close sock) (catch Exception _ nil))
                 (try (.join worker 1000) (catch Exception _ nil))))})))
