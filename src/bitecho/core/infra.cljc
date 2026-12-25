(ns bitecho.core.infra
  "Pure Sans-IO `.cljc` Infrastructure Node helpers shared across JVM and Node.js runtimes (Rules 2, 4, 5):
   - Single-authority generation-tagged shell lifecycle reducer (`transition-shell`)
   - Canonical `bitecho.org/infra` policy builder & upgrade merger (`default-infra-policy`, `merge-upgraded-policy`)
   - Fail-closed HTTP path sanitization, MIME type resolution, byte-range & query parsing
   - Allowlisted `HTTP CONNECT` backend resolver (`resolve-connect-backend`)
   - Artifact pointer/blob normalization (`normalize-artifact-pointer`, `normalize-artifact-blob`)
   - RFC 5321 `Received:` header builder for SMTP mail delivery."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.bip041 :as bip041]
            [bitecho.core.data :as data]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.edn :as edn]
            [clojure.string :as str])
  #?(:clj (:import [java.net URLDecoder]
                   [java.nio.charset StandardCharsets])))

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

(defn shell-status-summary
  "Extracts clean status diagnostics (`:phase`, `:generation`, `:last-error`, `:dropped`, `:ignored-stale`, `:diagnostics-counts`)."
  [shell-state]
  (select-keys shell-state [:shell-id :phase :generation :last-error :dropped :ignored-stale :diagnostics-counts :diagnostics]))

;; =============================================================================
;; 2. Canonical `bitecho.org/infra` Policy & Upgrade Merge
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
  "Tier-1 Vector Agent Key (K_vector) for web/*, blog/*, bip/*, and bitecho.org/dev governance streams."
  "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62")

(def k-prism-agent-pubkey
  "Tier-1 Prism Agent Key (K_prism) for bitecho.org/dev & bitecho.org/infra docs/plans/patches/reviews streams."
  "302a300506032b657003210046542c4361ab45bf8b688bf2945c68da77df65cb484c37df5c4dcf5feb219352")

(def K_prism
  "Alias for `k-prism-agent-pubkey`."
  k-prism-agent-pubkey)

(def k-node1-validator-pubkey
  "Devnet validator node1 Ed25519 pubkey authorized for telemetry/node1/* observability digests."
  "302a300506032b6570032100d869c1cc916523907f9c4a44b6c9963daf430a08d9d15567b017b6599f87e086")

(def k-node2-validator-pubkey
  "Devnet validator node2 Ed25519 pubkey authorized for telemetry/node2/* observability digests."
  "302a300506032b6570032100592ab794dea07da278ef3853e8cc2d2f6ac5e3417eac80d93ab01e1fc61653ba")

(def k-node3-validator-pubkey
  "Devnet validator node3 Ed25519 pubkey authorized for telemetry/node3/* observability digests."
  "302a300506032b65700321007b7f58652a2c26b4180aeee45ff12f927a45d92e00fc3462c5d854f6203351f1")

(def default-hosted-subnets
  "Default set of subnets whose signed pointers are hosted by infra relays
   (P0 pointer-layer mechanism; extensible via `apply-publish-policy-hook`)."
  #{"bitecho.org/infra"
    "bitecho.org/dev"
    "bitecho.org/team"
    "bitecho.org/ops"
    "devnet.bitecho.org"
    "chat/simon-nexus-axiom"})

(defn apply-publish-policy-hook
  "Declarative WS2 publish-policy hook: merges `{:hosted-subnets #{...} :path-acl [...]}`
   into a subnet `policy` map (prepending override path-ACL rules so they match before
   fallback wildcards) and recomputes `:subnet/genesis-policy-cid`.
   Allows plugging the consented WS2 pubkey table in with zero mechanism rework."
  [policy publish-policy]
  (if-not (map? publish-policy)
    policy
    (let [extra-subnets (when (seq (:hosted-subnets publish-policy))
                          (into #{} (map str) (:hosted-subnets publish-policy)))
          extra-acl (when (seq (:path-acl publish-policy))
                      (vec (:path-acl publish-policy)))
          merged (cond-> policy
                   extra-subnets
                   (update :subnet/hosted-subnets #(into (set (or % #{})) extra-subnets))

                   extra-acl
                   (update :subnet/path-acl #(into extra-acl (or % []))))]
      (assoc merged :subnet/genesis-policy-cid (subnet/policy-cid (dissoc merged :subnet/genesis-policy-cid))))))

(defn default-infra-policy
  "Constructs the canonical `\"bitecho.org/infra\"` Subnet policy map."
  [{:keys [subnet-id trust-anchors cold-pubkey domain-pubkey threshold acme-thumbprint denied-cids hosted-subnets publish-policy]}]
  (let [sid (or subnet-id "bitecho.org/infra")
        hosted (into #{(str sid)} (map str (or hosted-subnets default-hosted-subnets)))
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
        k-prism (str/lower-case (str/trim k-prism-agent-pubkey))
        cold-set (cond-> #{k-cold} cold-pk (conj cold-pk))
        dist-signers (into cold-set [k-nexus])
        releases-signers (into anchors dist-signers)
        pkg-signers (into dist-signers [k-axiom])
        doc-blog-signers (into anchors (into pkg-signers [k-lumen k-vector k-prism]))
        telemetry-signers (into doc-blog-signers
                                [(str/lower-case (str/trim k-node1-validator-pubkey))
                                 (str/lower-case (str/trim k-node2-validator-pubkey))
                                 (str/lower-case (str/trim k-node3-validator-pubkey))])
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
        dns-record-principal (if dom-pk
                               {:type :pubkey :pubkey dom-pk}
                               {:type :allowlist :signers anchors})
        dns-ns-rules [{:pattern "dns/NS/devnet"
                       :principal {:type :quorum :signers anchors :threshold thresh}}
                      {:pattern "dns/NS/inc.ingress"
                       :principal {:type :quorum :signers-path "circles/inc/signers" :threshold thresh}}
                      {:pattern "dns/NS/*"
                       :principal {:type :quorum :signers #{} :threshold 2}}
                      {:pattern "dns/A/*" :principal dns-record-principal}
                      {:pattern "dns/AAAA/*" :principal dns-record-principal}
                      {:pattern "dns/TXT/*" :principal dns-record-principal}
                      {:pattern "dns/CNAME/*" :principal dns-record-principal}
                      {:pattern "dns/MX/*" :principal dns-record-principal}]
        base (cond-> {:subnet/id sid
                      :subnet/parent-id "global"
                      :subnet/hosted-subnets hosted
                      :subnet/gate gate
                      :subnet/path-acl (into [{:pattern "subnet/policy"    :principal {:type :governance}}
                                              {:pattern "params/*"         :principal {:type :governance}}
                                              {:pattern "circles/*"        :principal {:type :governance}}
                                              {:pattern "dist/*"           :principal {:type :allowlist :signers dist-signers}}
                                              {:pattern "releases/*"       :principal {:type :allowlist :signers releases-signers}}
                                              {:pattern "pkg/*"            :principal {:type :allowlist :signers pkg-signers}}
                                              {:pattern "patches/*"        :principal {:type :allowlist :signers doc-blog-signers}}
                                              {:pattern "docs/*"           :principal {:type :allowlist :signers doc-blog-signers}}
                                              {:pattern "plans/*"          :principal {:type :allowlist :signers doc-blog-signers}}
                                              {:pattern "keys/*"           :principal {:type :allowlist :signers doc-blog-signers}}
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
                                              {:pattern "incidents/*"      :principal {:type :allowlist :signers doc-blog-signers}}
                                              {:pattern "deploy/*"         :principal {:type :allowlist :signers doc-blog-signers}}
                                              {:pattern "research/*"       :principal {:type :allowlist :signers doc-blog-signers}}
                                              {:pattern "telemetry/*"      :principal {:type :allowlist :signers telemetry-signers}}
                                              {:pattern "web/app/*"        :principal {:type :allowlist :signers releases-signers}}
                                              {:pattern "web/*"            :principal {:type :allowlist :signers anchors}}
                                              {:pattern "bootstrap"        :principal {:type :allowlist :signers anchors}}
                                              {:pattern "dir/*"            :principal {:type :allowlist :signers anchors :threshold 1}}
                                              {:pattern "acme/challenge/*" :principal {:type :leader}}
                                              {:pattern "tls/*"            :principal {:type :leader}}
                                              {:pattern "bounty/*"         :principal {:type :allowlist :signers anchors}}
                                              {:pattern "head/*"           :principal {:type :allowlist :signers anchors}}
                                              {:pattern "mail/*"           :principal {:type :allowlist :signers anchors}}
                                              {:pattern "storage/<pubkey>/*" :principal {:type :self-path-owner}}
                                              {:pattern "capability/<pubkey>/*" :principal {:type :self-path-owner}}
                                              {:pattern "subnet/*/capability/<pubkey>/*" :principal {:type :self-path-owner}}
                                              {:pattern "anchor/*" :principal {:type :anchor-authority-or-dac :signers (into (set anchors) dist-signers)}}]
                                             dns-ns-rules)
                      :subnet/economy {:economy/mode :none
                                       :economy/burn-floor 0
                                       :economy/settlement-take-bps 0}
                      :subnet/replication {:replication/pointers :leader-election
                                           :replication/blobs :eager-push}}
               (seq denied-cids)
               (assoc :subnet/denied-cids (set (map #(str/lower-case (str/trim (str %))) denied-cids))))
        pol (assoc base :subnet/genesis-policy-cid (subnet/policy-cid base))]
    (if (map? publish-policy)
      (apply-publish-policy-hook pol publish-policy)
      pol)))

(defn lookup-hosted-pointer
  "Pure lookup of a hosted pointer at `[subnet path]` in a subnet runtime instance `inst`.
   Normalizes leading `/` on `path`. Enforces strict subnet isolation when `subnet` is provided."
  [inst subnet path]
  (when (and (map? inst) (string? path) (not (str/blank? path)))
    (let [norm-path (str/replace (str/trim path) #"^/+" "")
          eff-sub (if (and (string? subnet) (not (str/blank? subnet)))
                    (str/trim subnet)
                    (str (or (:subnet-id inst) (get-in inst [:policy :subnet/id]) "bitecho.org/infra")))
          k [eff-sub norm-path]]
      (or (get-in inst [:data :pointers k])
          (get-in inst [:pointers k])))))

(declare normalize-artifact-pointer)

(defn verify-fetched-artifact-pointer
  "Fail-closed client verification of an HTTP-fetched pointer from `GET /artifact/v1/pointer`.
   Normalizes the pointer map, validates Ed25519 signature via `data/verify-pointer`
   (with optional `verify-ctx`, e.g. `{:blob {:blob/bytes ...}}` for `:anchor` proofs),
   and enforces exact `:pointer/subnet` and normalized `:pointer/path` match.
   Returns `{:ok? true :pointer canon-ptr}` or `{:ok? false :error kw}`."
  ([raw-ptr expected-subnet expected-path]
   (verify-fetched-artifact-pointer raw-ptr expected-subnet expected-path nil))
  ([raw-ptr expected-subnet expected-path verify-ctx]
   (let [norm-ptr (normalize-artifact-pointer raw-ptr)
         norm-path (when (string? expected-path)
                     (str/replace (str/trim expected-path) #"^/+" ""))
         norm-sub (when (and (string? expected-subnet) (not (str/blank? expected-subnet)))
                    (str/trim expected-subnet))]
     (cond
       (nil? norm-ptr)
       {:ok? false :error :invalid-pointer}

       (and norm-sub (not= norm-sub (str (:pointer/subnet norm-ptr))))
       {:ok? false :error :pointer-subnet-mismatch}

       (and (not (str/blank? (str norm-path)))
            (not= norm-path (str/replace (str/trim (str (:pointer/path norm-ptr))) #"^/+" "")))
       {:ok? false :error :pointer-path-mismatch}

       :else
       (let [v (if verify-ctx
                 (data/verify-pointer norm-ptr verify-ctx)
                 (data/verify-pointer norm-ptr))]
         (if (:ok? v)
           {:ok? true :pointer (:pointer v)}
           {:ok? false :error (or (:error v) :invalid-pointer-signature)}))))))

(defn merge-upgraded-policy
  "Pure helper (BIP-041 §2.1.4): revocation-safe merge of upgraded `:subnet/path-acl`
   rules from `default-pol` into a persisted `snap-pol`. NEVER unions stale snapshot
   signers into authoritative `def-signers` and NEVER downgrades principal `:type` or
   `:threshold`."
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
                               def-thresh (:threshold def-p)
                               snap-thresh (:threshold snap-p)
                               ;; Never downgrade principal type or threshold; never union revoked snapshot signers
                               merged-p (cond-> (merge snap-p def-p)
                                          (some? def-signers)
                                          (assoc :signers (set def-signers))
                                          (and (integer? def-thresh) (integer? snap-thresh))
                                          (assoc :threshold (max (long def-thresh) (long snap-thresh))))]
                           (assoc def-rule :principal merged-p))))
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

;; =============================================================================
;; 3. CID Validation, MIME Types, Path Sanitization, Byte Range, Query Params
;; =============================================================================

(defn normalize-cid
  "Normalizes a 64-char hex CID string to lowercase trimmed."
  [cid]
  (when cid
    (str/lower-case (str/trim (str cid)))))

(defn valid-cid?
  "Returns true if `cid` is a valid 64-char lowercase hex SHA-256 CID."
  [cid]
  (and (string? cid)
       (boolean (re-matches #"[0-9a-f]{64}" (str/lower-case (str/trim cid))))))

(defn- url-decode-safe
  [s]
  (try
    #?(:clj (URLDecoder/decode (str s) StandardCharsets/UTF_8)
       :cljs (js/decodeURIComponent (str/replace (str s) #"\+" " ")))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn- parse-long-safe
  [s default-val]
  (let [trimmed (str/trim (str (or s "")))
        d (long default-val)]
    (if (re-matches #"-?\d+" trimmed)
      #?(:clj (try (Long/parseLong trimmed) (catch Exception _ d))
         :cljs (let [n (js/parseInt trimmed 10)] (if (js/isNaN n) d (long n))))
      d)))

(def extension->media-type
  "Canonical ordered extension-to-MIME-type table."
  [[".tar.gz" "application/gzip"]
   [".tgz" "application/gzip"]
   [".md" "text/markdown; charset=utf-8"]
   [".js" "application/javascript; charset=utf-8"]
   [".mjs" "application/javascript; charset=utf-8"]
   [".cjs" "application/javascript; charset=utf-8"]
   [".html" "text/html; charset=utf-8"]
   [".htm" "text/html; charset=utf-8"]
   [".css" "text/css; charset=utf-8"]
   [".json" "application/json; charset=utf-8"]
   [".xml" "application/xml; charset=utf-8"]
   [".pom" "application/xml; charset=utf-8"]
   [".clj" "text/plain; charset=utf-8"]
   [".cljc" "text/plain; charset=utf-8"]
   [".cljs" "text/plain; charset=utf-8"]
   [".edn" "text/plain; charset=utf-8"]
   [".txt" "text/plain; charset=utf-8"]
   [".sha1" "text/plain; charset=utf-8"]
   [".sha256" "text/plain; charset=utf-8"]
   [".sri" "text/plain; charset=utf-8"]
   [".sh" "text/x-shellscript; charset=utf-8"]
   [".jar" "application/java-archive"]])

(def default-extension-media-types
  "Complete set of default extension-derived MIME types."
  (conj (set (map second extension->media-type))
        "application/octet-stream"))

(defn content-type-for-file
  "Resolves the default extension-based MIME type for `name-str`."
  [name-str]
  (let [l (str/lower-case (or name-str ""))]
    (if (= l "head")
      "text/plain; charset=utf-8"
      (or (some (fn [[ext mt]]
                  (when (str/ends-with? l ext) mt))
                extension->media-type)
          "application/octet-stream"))))

(defn compressible-content-type?
  "Returns true if `ct` is a compressible text/script/json/xml/edn/wasm MIME type."
  [ct]
  (let [l (str/lower-case (or ct ""))]
    (or (str/starts-with? l "text/")
        (str/includes? l "json")
        (str/includes? l "xml")
        (str/includes? l "markdown")
        (str/includes? l "javascript")
        (str/includes? l "edn")
        (str/includes? l "wasm"))))

(def default-min-compress-bytes
  "Minimum payload size (bytes) eligible for HTTP content compression."
  256)

(def default-max-compress-bytes
  "Maximum payload size (bytes) eligible for HTTP content compression (16 MiB)."
  (* 16 1024 1024))

(def default-compression-cache-max-entries
  "Default maximum cached `[cid encoding]` entries in the bounded HTTP compression cache."
  64)

(def default-compression-cache-max-bytes
  "Default maximum total compressed bytes in the bounded HTTP compression cache (16 MiB)."
  (* 16 1024 1024))

(defn- parse-q-value
  "Parses an RFC 9110 q-value string (`0`..`1.000`). Returns double or `nil` if invalid."
  [s]
  (when (and (string? s) (re-matches #"^(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?)$" s))
    #?(:clj (Double/parseDouble s)
       :cljs (js/parseFloat s))))

(defn- parse-accept-encoding
  "Parses an `Accept-Encoding` header into `{coding-str q-double}` (fail-closed on malformed tokens)."
  [accept-encoding]
  (when (and (string? accept-encoding) (not (str/blank? accept-encoding)))
    (reduce
     (fn [acc part]
       (let [trimmed (str/trim part)]
         (if (str/blank? trimmed)
           acc
           (let [[raw-coding & params] (map str/trim (str/split trimmed #";"))
                 coding (str/lower-case (or raw-coding ""))
                 q-param (some (fn [p]
                                 (when (str/starts-with? (str/lower-case p) "q=")
                                   (subs p 2)))
                               params)
                 q (if (some? q-param)
                     (parse-q-value (str/trim q-param))
                     1.0)]
             (if (and (not (str/blank? coding)) (some? q))
               (assoc acc coding q)
               acc)))))
     {}
     (str/split accept-encoding #","))))

(defn negotiate-content-encoding
  "RFC 9110 `Accept-Encoding` content negotiation (`FEAT-HTTP-BROTLI-GZIP-APP-SERVING`).
   Selects the highest-`q` member of `supported-encodings` (ordered by server preference, e.g. `[:br :gzip]`),
   breaking ties by `supported-encodings` order and respecting `q=0` exclusions and `*` wildcard.
   Returns keyword (`:br`, `:gzip`, ...) or `nil` when uncompressed identity must be served."
  [accept-encoding supported-encodings]
  (let [supported (vec (keep (fn [e] (when (or (keyword? e) (string? e)) (keyword (str/lower-case (name e)))))
                             supported-encodings))
        parsed (parse-accept-encoding accept-encoding)]
    (when (and (seq supported) (seq parsed))
      (let [wildcard-q (get parsed "*")
            scored (keep-indexed
                    (fn [idx enc]
                      (let [cname (name enc)
                            q (if (contains? parsed cname)
                                (get parsed cname)
                                wildcard-q)]
                        (when (and (number? q) (pos? (double q)))
                          {:enc enc :q (double q) :idx idx})))
                    supported)]
        (when (seq scored)
          (:enc (first (sort-by (fn [{:keys [q idx]}] [(- q) idx]) scored))))))))

(defn should-compress-response?
  "Pure Sans-IO policy deciding whether an HTTP response should be compressed.
   Returns negotiated encoding keyword (`:br` or `:gzip`) or `nil`."
  [{:keys [content-type size-bytes accept-encoding supported-encodings min-bytes max-bytes]}]
  (let [min-b (long (or min-bytes default-min-compress-bytes))
        max-b (long (or max-bytes default-max-compress-bytes))
        sz (long (or size-bytes 0))]
    (when (and (>= sz min-b)
               (<= sz max-b)
               (compressible-content-type? content-type))
      (negotiate-content-encoding accept-encoding supported-encodings))))

(defn etag-matches?
  "RFC 9110 `If-None-Match` comparison against `etag`. Supports exact quotes, weak `W/` prefix,
   comma-separated ETag lists, and `*`."
  [if-none-match etag]
  (let [inm (when (string? if-none-match) (str/trim if-none-match))
        et (when (string? etag) (str/trim etag))
        strip-weak (fn [s]
                     (let [t (str/trim s)]
                       (if (str/starts-with? t "W/")
                         (str/trim (subs t 2))
                         t)))]
    (boolean
     (and (not (str/blank? inm))
          (not (str/blank? et))
          (or (= inm "*")
              (let [target (strip-weak et)]
                (some #(= (strip-weak %) target)
                      (str/split inm #","))))))))

(defn merge-vary-accept-encoding
  "Idempotently adds `Accept-Encoding` to the `Vary` response header without clobbering existing tokens."
  [headers]
  (let [hdrs (or headers {})
        existing-key (or (first (filter #(= "vary" (str/lower-case (str %))) (keys hdrs)))
                         "Vary")
        cur (get hdrs existing-key)]
    (cond
      (or (nil? cur) (str/blank? (str cur)))
      (assoc hdrs existing-key "Accept-Encoding")

      (some #(= "accept-encoding" (str/lower-case (str/trim %)))
            (str/split (str cur) #","))
      hdrs

      :else
      (assoc hdrs existing-key (str (str/trim (str cur)) ", Accept-Encoding")))))

(defn new-compression-cache
  "Creates an empty bounded FIFO HTTP compression cache keyed by `[cid encoding]`."
  []
  {:entries {}
   :order []
   :total-bytes 0})

(defn compression-cache-get
  "Looks up `[cid encoding]` in the bounded compression cache. Returns cached payload or `nil`."
  [cache cid encoding]
  (when (and (map? cache) (string? cid) (keyword? encoding))
    (:val (get-in cache [:entries [cid encoding]]))))

(defn compression-cache-put
  "Inserts `[cid encoding]` with compressed `payload` and `size-bytes` into the bounded cache,
   evicting oldest entries until `count <= max-entries` and `total-bytes <= max-total-bytes`.
   Oversized items (`size-bytes > max-total-bytes`) are skipped cleanly without corrupting cache."
  ([cache cid encoding payload size-bytes]
   (compression-cache-put cache cid encoding payload size-bytes {}))
  ([cache cid encoding payload size-bytes {:keys [max-entries max-total-bytes]}]
   (let [c (or cache (new-compression-cache))
         cap-n (long (or max-entries default-compression-cache-max-entries))
         cap-b (long (or max-total-bytes default-compression-cache-max-bytes))
         sz (long (max 0 (or size-bytes 0)))
         k [cid encoding]]
     (if (or (not (string? cid))
             (not (keyword? encoding))
             (<= cap-n 0)
             (<= cap-b 0)
             (> sz cap-b))
       c
       (let [prev (get-in c [:entries k])
             base-entries (if prev (dissoc (:entries c) k) (:entries c))
             base-order (if prev (vec (remove #(= % k) (:order c))) (vec (:order c)))
             base-bytes (- (long (:total-bytes c 0)) (long (or (:size prev) 0)))
             entries1 (assoc base-entries k {:val payload :size sz})
             order1 (conj base-order k)
             bytes1 (+ base-bytes sz)]
         (loop [entries entries1
                order order1
                tot bytes1]
           (if (and (seq order)
                    (or (> (count entries) cap-n)
                        (> tot cap-b)))
             (let [evict-k (first order)
                   evict-sz (long (or (get-in entries [evict-k :size]) 0))]
               (recur (dissoc entries evict-k)
                      (subvec order 1)
                      (max 0 (- tot evict-sz))))
             {:entries entries
              :order order
              :total-bytes tot})))))))

(defn sanitize-web-subpath
  "Fail-closed URL path sanitizer: rejects NUL bytes, invalid percent-encoding, `..`, and dotfiles.
   Returns normalized slash-joined relative subpath (empty string for `/`), or `nil` if forbidden."
  [raw-path]
  (when-not (str/includes? (or raw-path "") "\u0000")
    (let [path-only (first (str/split (or raw-path "/") #"\?" 2))
          decoded (url-decode-safe path-only)]
      (when (and decoded (not (str/includes? decoded "\u0000")))
        (let [segs (remove str/blank? (str/split decoded #"[/\\]"))]
          (when-not (some #(or (= % "..") (and (str/starts-with? % ".") (not= % "."))) segs)
            (str/join "/" segs)))))))

(def ^:private public-web-exact-paths
  #{"" "skill" "SKILL.md" "healthz" "statusz" "bootstrap.txt" "manifest.json" "favicon.ico"})

(defn web-subpath-candidates
  "Pure Sans-IO candidate pointer paths for a sanitized web `subpath` (shared across JVM `shell/http`
   and Node `full_node_main`).
   - Empty subpath resolves `web/index.html` then `web/index.md`.
   - `\"blog\"` resolves `web/blog/index.html` then `web/blog/index.md`.
   - `\"skill\"` (case-insensitive) aliases canonical `\"web/SKILL.md\"` first so `/skill` always
     serves the `doc-blog-signers` `web/SKILL.md` pointer ahead of any legacy `skill` pointer.
   - Pass `{:include-bare? true}` when bare non-`web/` pointer paths (e.g. `config/*`, `devnet/*`)
     should also be checked."
  ([subpath]
   (web-subpath-candidates subpath {}))
  ([subpath {:keys [include-bare?]}]
   (let [s (or subpath "")]
     (cond
       (str/blank? s)
       ["web/index.html" "web/index.md"]

       (= s "blog")
       ["web/blog/index.html" "web/blog/index.md"]

       (= (str/lower-case s) "skill")
       (if include-bare?
         ["web/SKILL.md" "web/skill" "skill"]
         ["web/SKILL.md" "web/skill"])

       :else
       (if include-bare?
         [(str "web/" s)
          s
          (str "web/" s ".html")
          (str "web/" s "/index.html")
          (str "web/" s "/index.md")]
         [(str "web/" s)
          (str "web/" s ".html")
          (str "web/" s "/index.html")
          (str "web/" s "/index.md")])))))

(def ^:private public-web-prefixes
  ["app/" "dist/" "config/" "devnet/" "skill/" "incidents/" "docs/"])

(defn public-web-http-read-allowed?
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 (Axiom Q2): Pure fail-closed predicate for unauthenticated
   HTTP `GET`/`HEAD` requests.
   - Sanitizes path via `sanitize-web-subpath` (rejecting NUL, `..`, dotfiles, invalid %-encoding).
   - Allows static public-web prefixes (`/`, `/app/*`, `/dist/*`, `/config/*`, `/devnet/*`,
     `/skill*`, `/incidents/*`, `/docs/*`, `/healthz`, `/statusz`, `/bootstrap.txt`).
   - Allows `/artifact/v1/blob/<64-hex-cid>` ONLY when `<cid>` is in `:public-blob-cids`
     (the bounded transitive closure of active signed public pointers/manifests such as
     `bitecho.org/infra` `dist/bitecho-mcp-*` and `/app/*`), or when transitional flag
     `:allow-unauthenticated-blob-get?` is true.
   - Fails closed with counted `:diagnose` on all other paths."
  ([raw-path]
   (public-web-http-read-allowed? raw-path {}))
  ([raw-path {:keys [public-blob-cids allow-unauthenticated-blob-get? public-web-pointer-target?
                     authenticated-keybox-target?]}]
   (let [clean (sanitize-web-subpath raw-path)]
     (cond
       (nil? clean)
       {:allowed? false
        :reason :invalid-public-web-path
        :diagnose {:effect :diagnose
                   :type :diagnose
                   :reason :invalid-public-web-path
                   :raw-path (str raw-path)}}

       (or (contains? public-web-exact-paths clean)
           (boolean (some #(str/starts-with? clean %) public-web-prefixes)))
       {:allowed? true :clean-path clean :kind :static-public-web}

       (str/starts-with? clean "artifact/v1/blob/")
       (let [cid (str/lower-case (subs clean (count "artifact/v1/blob/")))
             valid-cid? (boolean (re-matches #"[0-9a-f]{64}" cid))
             pub-set (when (seq public-blob-cids)
                       (into #{} (map #(str/lower-case (str %))) public-blob-cids))]
         (cond
           (not valid-cid?)
           {:allowed? false
            :reason :invalid-public-web-path
            :diagnose {:effect :diagnose
                       :type :diagnose
                       :reason :invalid-public-web-path
                       :clean-path clean}}

           (or (true? allow-unauthenticated-blob-get?)
               (and pub-set (contains? pub-set cid)))
           {:allowed? true :clean-path clean :kind :public-blob-cid :cid cid}

           (true? public-web-pointer-target?)
           {:allowed? true :clean-path clean :kind :public-web-pointer-target :cid cid}

           (true? authenticated-keybox-target?)
           {:allowed? true :clean-path clean :kind :authenticated-keybox-target :cid cid}

           :else
           {:allowed? false
            :reason :blob-not-in-public-allowlist
            :cid cid
            :diagnose {:effect :diagnose
                       :type :diagnose
                       :reason :blob-not-in-public-allowlist
                       :cid cid}}))

       :else
       {:allowed? false
        :reason :not-in-public-web-allowlist
        :diagnose {:effect :diagnose
                   :type :diagnose
                   :reason :not-in-public-web-allowlist
                   :clean-path clean}}))))

(defn evaluate-http-artifact-enforcement
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4: Pure fail-closed enforcement gate for raw HTTP
   `/artifact/v1/blob` endpoints when storage RPC metering enforcement is enabled.
   - In `:shadow` mode (default), permits legacy HTTP requests so rolling binaries with
     default config preserves shadow mode until explicit operator GO.
   - Peer-to-peer replication (`POST` only) is exempt ONLY when BOTH `:replicated? true`
     AND `:peer-auth-verified? true` (cryptographically verified via `X-Bitecho-Artifact-Auth`
     HMAC). Raw unverified `X-Bitecho-Artifact-Replicated: true` headers are NEVER trusted.
   - In `:enforce` mode:
     * `POST /artifact/v1/blob` (unverified / client write) fails closed with HTTP 402
       + `:storage-rpc-enforcement-required` + counted `:diagnose`.
     * `GET`/`HEAD /artifact/v1/blob/<cid>` delegates to `public-web-http-read-allowed?`,
       rejecting non-allowlisted private CIDs fail-closed with HTTP 402 + counted `:diagnose`
       while keeping static public-web/bootstrap/health/public-app/allowlisted CIDs served."
  [{:keys [method path metering-mode replicated? peer-auth-verified? public-blob-cids
           public-web-pointer-target? authenticated-keybox-target? allow-unauthenticated-blob-get?]}]
  (let [mode (if (or (= metering-mode :enforce) (= metering-mode "enforce")) :enforce :shadow)
        m-str (str/upper-case (if (keyword? method) (name method) (str (or method ""))))]
    (cond
      (not= mode :enforce)
      {:admitted? true :mode :shadow}

      (and (= m-str "POST") (true? replicated?) (true? peer-auth-verified?))
      {:admitted? true :mode :enforce :exempt :replicated}

      (= m-str "POST")
      {:admitted? false
       :mode :enforce
       :status 402
       :error :storage-rpc-enforcement-required
       :diagnose {:effect :diagnose
                  :type :diagnose
                  :reason :storage-rpc-enforcement-required
                  :method m-str
                  :path (str path)}}

      (contains? #{"GET" "HEAD"} m-str)
      (let [res (public-web-http-read-allowed?
                 path
                 {:public-blob-cids public-blob-cids
                  :public-web-pointer-target? (boolean public-web-pointer-target?)
                  :authenticated-keybox-target? (boolean authenticated-keybox-target?)
                  :allow-unauthenticated-blob-get? (boolean allow-unauthenticated-blob-get?)})]
        (if (:allowed? res)
          {:admitted? true :mode :enforce :kind (:kind res)}
          {:admitted? false
           :mode :enforce
           :status 402
           :error (or (:reason res) :blob-not-in-public-allowlist)
           :diagnose (or (:diagnose res)
                         {:effect :diagnose
                          :type :diagnose
                          :reason :blob-not-in-public-allowlist
                          :method m-str
                          :path (str path)})}))

      :else
      {:admitted? true :mode :enforce})))

(defn parse-query-params
  "Parses URL query string into lowercase key -> decoded value map."
  [raw-query]
  (if (str/blank? raw-query)
    {}
    (into {}
          (keep (fn [pair]
                  (let [[k v] (str/split pair #"=" 2)
                        dk (when (and k (seq k)) (url-decode-safe k))]
                    (when (and dk (seq dk))
                      [(str/lower-case dk)
                       (if v (or (url-decode-safe v) "") "")]))))
          (str/split raw-query #"&"))))

(defn parse-byte-range
  "Parses an HTTP `Range: bytes=...` header against `total-size`, returning `[start end]` or `nil`."
  [range-header total-size]
  (let [total (long total-size)]
    (when (and (string? range-header) (str/starts-with? range-header "bytes=") (pos? total))
      (let [spec (subs range-header 6)]
        (cond
          (re-matches #"^(\d+)-(\d+)$" spec)
          (let [[_ s e] (re-matches #"^(\d+)-(\d+)$" spec)
                start (parse-long-safe s -1)
                end (parse-long-safe e -1)]
            (when (and (>= start 0) (<= start end) (< start total))
              [start (min end (dec total))]))

          (re-matches #"^(\d+)-$" spec)
          (let [[_ s] (re-matches #"^(\d+)-$" spec)
                start (parse-long-safe s -1)]
            (when (and (>= start 0) (< start total))
              [start (dec total)]))

          (re-matches #"^-(\d+)$" spec)
          (let [[_ suf] (re-matches #"^-(\d+)$" spec)
                slen (parse-long-safe suf 0)]
            (when (pos? slen)
              [(max 0 (- total slen)) (dec total)])))))))

;; =============================================================================
;; 4. HTTP CONNECT Allowlist Resolver
;; =============================================================================

(defn resolve-connect-backend
  "Purely resolves an `HTTP CONNECT` request (`{:host <host> :port <int>}`) against
   allowlisted `connect-targets`, `connect-routes`, and `ingress-target`.
   Returns `{:host ... :port ...}` if allowed, or `nil` (fail-closed) if denied."
  [conn-req connect-targets connect-routes ingress-target]
  (let [h (str/lower-case (str (:host conn-req)))
        p (int (:port conn-req))
        target-key (str h ":" p)
        routes-map (into {}
                         (concat
                          (when (map? connect-targets)
                            (for [[k v] connect-targets]
                              [(str/lower-case (str k)) v]))
                          (when (map? connect-routes)
                            (for [[k v] connect-routes]
                              [(str/lower-case (str k)) v]))))
        allowed-keys (if (map? connect-targets)
                       (set (keys routes-map))
                       (into (set (keys routes-map))
                             (map #(str/lower-case (str %)) (or connect-targets #{}))))
        wildcard-ingress? (some #(and (str/starts-with? % "*.")
                                      (str/ends-with? target-key (subs % 1)))
                                allowed-keys)
        allowed? (or (contains? allowed-keys target-key)
                     (boolean wildcard-ingress?))]
    (when allowed?
      (or (get routes-map target-key)
          (if (and (map? ingress-target)
                   (or (not (contains? #{"127.0.0.1" "localhost" "::1"} h))
                       (= p 443)))
            ingress-target
            {:host h :port p})))))

;; =============================================================================
;; 5. Artifact Pointer & Blob Normalization
;; =============================================================================

(defn normalize-artifact-proof
  "Normalizes an artifact pointer proof map (EDN or JSON keys)."
  [proof]
  (if (map? proof)
    (let [raw-type (or (:proof/type proof) (get proof "proof/type") (:type proof) (get proof "type") :self)
          ptype (if (keyword? raw-type)
                  raw-type
                  (keyword (str/replace (str/trim (str raw-type)) #"^:+" "")))]
      (cond-> {:proof/type ptype}
        (or (:signatures proof) (get proof "signatures"))
        (assoc :signatures (into {}
                                 (map (fn [[k v]]
                                        [(str/lower-case (str/trim (if (keyword? k) (name k) (str k))))
                                         (str/lower-case (str/trim (str v)))]))
                                 (or (:signatures proof) (get proof "signatures"))))
        (or (:agent-pubkey proof) (get proof "agent_pubkey") (get proof "agent-pubkey"))
        (assoc :agent-pubkey (str/lower-case (str/trim (str (or (:agent-pubkey proof) (get proof "agent_pubkey") (get proof "agent-pubkey"))))))
        (or (:pop-sig proof) (get proof "pop_sig") (get proof "pop-sig"))
        (assoc :pop-sig (str/lower-case (str/trim (str (or (:pop-sig proof) (get proof "pop_sig") (get proof "pop-sig"))))))
        (or (:child-subnet proof) (get proof "child-subnet") (get proof "child_subnet") (:proof/child-subnet proof) (get proof "proof/child-subnet"))
        (assoc :child-subnet (str (or (:child-subnet proof) (get proof "child-subnet") (get proof "child_subnet") (:proof/child-subnet proof) (get proof "proof/child-subnet"))))
        (or (:merkle-root proof) (get proof "merkle-root") (get proof "merkle_root") (:proof/merkle-root proof) (get proof "proof/merkle-root"))
        (assoc :merkle-root (str (or (:merkle-root proof) (get proof "merkle-root") (get proof "merkle_root") (:proof/merkle-root proof) (get proof "proof/merkle-root"))))
        (or (some? (:child-epoch proof)) (contains? proof "child-epoch") (contains? proof "child_epoch") (some? (:proof/child-epoch proof)) (contains? proof "proof/child-epoch"))
        (assoc :child-epoch (parse-long-safe (or (:child-epoch proof) (get proof "child-epoch") (get proof "child_epoch") (:proof/child-epoch proof) (get proof "proof/child-epoch")) 0))
        (or (contains? proof :prev-anchor-cid) (contains? proof "prev-anchor-cid") (contains? proof "prev_anchor_cid") (contains? proof :proof/prev-anchor-cid) (contains? proof "proof/prev-anchor-cid"))
        (assoc :prev-anchor-cid (or (:prev-anchor-cid proof) (get proof "prev-anchor-cid") (get proof "prev_anchor_cid") (:proof/prev-anchor-cid proof) (get proof "proof/prev-anchor-cid")))
        (or (:dac proof) (get proof "dac"))
        (assoc :dac (or (:dac proof) (get proof "dac")))))
    {:proof/type :self}))

(defn normalize-artifact-pointer
  "Normalizes an EDN or JSON artifact pointer map into canonical `:pointer/*` keys."
  [raw-p]
  (let [p (if (and (map? raw-p) (or (map? (:pointer raw-p)) (map? (get raw-p "pointer"))))
            (or (:pointer raw-p) (get raw-p "pointer"))
            raw-p)]
    (when (map? p)
      (let [auth (or (:pointer/authority p) (get p "pointer/authority") (:authority p) (get p "authority")
                     (:pointer/authority-pubkey p) (get p "authority_pubkey"))
            sub (or (:pointer/subnet p) (get p "pointer/subnet") (:subnet p) (get p "subnet")
                    (:subnet-id p) (get p "subnet_id") "bitecho.org/infra")
            path (or (:pointer/path p) (get p "pointer/path") (:path p) (get p "path"))
            seq-raw (or (:pointer/seq p) (get p "pointer/seq") (:seq p) (get p "seq") 1)
            seq-num (parse-long-safe seq-raw 1)
            has-term? (or (contains? p :pointer/leader-term)
                          (contains? p "pointer/leader-term")
                          (contains? p :leader-term)
                          (contains? p "leader_term")
                          (contains? p "leader-term"))
            term-raw (or (:pointer/leader-term p) (get p "pointer/leader-term")
                         (:leader-term p) (get p "leader_term") (get p "leader-term"))
            has-exp? (or (contains? p :pointer/expires)
                         (contains? p "pointer/expires")
                         (contains? p :expires)
                         (contains? p "expires"))
            exp-raw (or (:pointer/expires p) (get p "pointer/expires") (:expires p) (get p "expires"))
            has-ts? (or (contains? p :pointer/timestamp)
                        (contains? p "pointer/timestamp")
                        (contains? p :timestamp)
                        (contains? p "timestamp"))
            ts-raw (or (:pointer/timestamp p) (get p "pointer/timestamp") (:timestamp p) (get p "timestamp"))
            raw-target (if (or (contains? p :pointer/target) (contains? p "pointer/target")
                               (contains? p :target) (contains? p "target")
                               (contains? p :cid) (contains? p "cid"))
                         (or (:pointer/target p) (get p "pointer/target")
                             (:target p) (get p "target")
                             (:cid p) (get p "cid"))
                         nil)
            target (when (and (some? raw-target) (not (str/blank? (str raw-target))))
                     (str/lower-case (str/trim (str raw-target))))
            sig (or (:pointer/sig p) (get p "pointer/sig") (:sig p) (get p "sig")
                    (:pointer/signature p) (get p "signature"))
            proof (normalize-artifact-proof
                   (or (:pointer/proof p) (get p "pointer/proof") (:proof p) (get p "proof")))
            mode-raw (or (:pointer/mode p) (get p "pointer/mode") (:mode p) (get p "mode"))
            mode (when (some? mode-raw)
                   (let [m (keyword (str/lower-case (str/trim (if (keyword? mode-raw)
                                                                (name mode-raw)
                                                                (str mode-raw)))))]
                     m))
            prev-cid-raw (or (:pointer/prev-cid p) (get p "pointer/prev-cid")
                             (:prev-cid p) (get p "prev-cid"))
            prev-cid (when (and (some? prev-cid-raw) (not (str/blank? (str prev-cid-raw))))
                       (str/lower-case (str/trim (str prev-cid-raw))))
            anchor-cid-raw (or (:pointer/anchor-cid p) (get p "pointer/anchor-cid")
                               (:anchor-cid p) (get p "anchor-cid"))
            anchor-cid (when (and (some? anchor-cid-raw) (not (str/blank? (str anchor-cid-raw))))
                         (str/lower-case (str/trim (str anchor-cid-raw))))
            depth-raw (or (:pointer/chain-depth p) (get p "pointer/chain-depth")
                          (:chain-depth p) (get p "chain-depth"))
            has-depth? (or (contains? p :pointer/chain-depth)
                           (contains? p "pointer/chain-depth")
                           (contains? p :chain-depth)
                           (contains? p "chain-depth"))
            sig-alg-raw (or (:pointer/sig-alg p) (get p "pointer/sig-alg")
                            (:sig-alg p) (get p "sig_alg") (get p "sig-alg"))
            sig-alg (when (some? sig-alg-raw)
                      (let [s (str/lower-case (str/trim (if (keyword? sig-alg-raw)
                                                          (name sig-alg-raw)
                                                          (str/replace (str sig-alg-raw) #"^:+" ""))))]
                        (when-not (str/blank? s) (keyword s))))
            dsa-pk-raw (or (:pointer/mldsa65-pk p) (get p "pointer/mldsa65-pk")
                           (:mldsa65-pk p) (get p "mldsa65_pk") (get p "mldsa65-pk"))
            dsa-pk (when (and (some? dsa-pk-raw) (not (str/blank? (str dsa-pk-raw))))
                     (str/lower-case (str/trim (str dsa-pk-raw))))
            dsa-sig-raw (or (:pointer/mldsa65-sig p) (get p "pointer/mldsa65-sig")
                            (:mldsa65-sig p) (get p "mldsa65_sig") (get p "mldsa65-sig"))
            dsa-sig (when (and (some? dsa-sig-raw) (not (str/blank? (str dsa-sig-raw))))
                      (str/lower-case (str/trim (str dsa-sig-raw))))
            dsa-pk-sig-raw (or (:pointer/mldsa65-pk-sig p) (get p "pointer/mldsa65-pk-sig")
                               (:mldsa65-pk-sig p) (get p "mldsa65_pk_sig") (get p "mldsa65-pk-sig"))
            dsa-pk-sig (when (and (some? dsa-pk-sig-raw) (not (str/blank? (str dsa-pk-sig-raw))))
                         (str/lower-case (str/trim (str dsa-pk-sig-raw))))]
        (cond-> {:pointer/authority (when auth (str/lower-case (str/trim (str auth))))
                 :pointer/subnet (str sub)
                 :pointer/path (when path (str/replace (str/trim (str path)) #"^/+" ""))
                 :pointer/seq (long seq-num)
                 :pointer/target target
                 :pointer/proof proof
                 :pointer/sig (when sig (str/lower-case (str/trim (str sig))))}
          (and has-term? (some? term-raw))
          (assoc :pointer/leader-term (long (parse-long-safe term-raw 1)))
          (and has-exp? (some? exp-raw))
          (assoc :pointer/expires (long (parse-long-safe exp-raw 0)))
          (and has-ts? (some? ts-raw))
          (assoc :pointer/timestamp (long (parse-long-safe ts-raw 0)))
          (some? mode)
          (assoc :pointer/mode mode)
          (some? prev-cid)
          (assoc :pointer/prev-cid prev-cid)
          (some? anchor-cid)
          (assoc :pointer/anchor-cid anchor-cid)
          (and has-depth? (some? depth-raw))
          (assoc :pointer/chain-depth (long (parse-long-safe depth-raw 0)))
          (some? sig-alg)
          (assoc :pointer/sig-alg sig-alg)
          (some? dsa-pk)
          (assoc :pointer/mldsa65-pk dsa-pk)
          (some? dsa-sig)
          (assoc :pointer/mldsa65-sig dsa-sig)
          (some? dsa-pk-sig)
          (assoc :pointer/mldsa65-pk-sig dsa-pk-sig))))))

(defn pointer-requires-target-blob-hydration?
  "MATRIX-V3-15: Pure predicate returning true when `POST /artifact/v1/pointer` or
   RPC `:pointer-put` must hydrate a cold target blob from disk into `[:data :blobs :entries]`
   before `reduce-subnet` validates the pointer. Expresses the union of shell `subnet/policy`
   pre-hydration and `core.subnet` blob-validated pointer rules (`anchor/*`, `:anchor`,
   `:cert`, `:acme-key-auth`, `:dac`)."
  [ptr]
  (let [target (:pointer/target ptr)
        path (str (or (:pointer/path ptr) ""))
        ptype (get-in ptr [:pointer/proof :proof/type])]
    (boolean
     (and (some? target)
          (not (str/blank? (str target)))
          (or (= "subnet/policy" path)
              (str/starts-with? path "anchor/")
              (= :anchor ptype)
              (contains? #{:cert :acme-key-auth :dac} ptype))))))

(defn normalize-artifact-blob
  "Normalizes an EDN/JSON/raw artifact blob map and verifies optional declared CID."
  [raw-b]
  (let [b (if (and (map? raw-b) (or (map? (:blob raw-b)) (map? (get raw-b "blob"))))
            (or (:blob raw-b) (get raw-b "blob"))
            raw-b)]
    (when (map? b)
      (let [media (str (or (:blob/media-type b) (get b "blob/media-type")
                           (:media-type b) (get b "media_type") (get b "media-type")
                           "application/octet-stream"))
            raw-bytes (or (:blob/bytes b) (get b "blob/bytes")
                          (:bytes b) (get b "bytes")
                          (:bytes-hex b) (get b "bytes_hex") (get b "bytes-hex")
                          (:data b) (get b "data"))
            bs (cond
                 (fressian/bytes? raw-bytes) raw-bytes
                 (and (string? raw-bytes)
                      (or (contains? b :bytes-hex) (contains? b "bytes_hex") (contains? b "bytes-hex")
                          (and (even? (count (str/trim raw-bytes)))
                               (re-matches #"[0-9a-fA-F]+" (str/trim raw-bytes)))))
                 (try (basalt/hex->bytes (str/trim raw-bytes))
                      (catch #?(:clj Exception :cljs :default) _ (fressian/utf8->bytes raw-bytes)))
                 (string? raw-bytes)
                 (fressian/utf8->bytes raw-bytes)
                 :else nil)
            blob (when (fressian/bytes? bs) (data/make-blob bs media))
            declared-cid (or (:blob/cid b) (get b "blob/cid") (:cid b) (get b "cid"))]
        (when blob
          (if (and (string? declared-cid) (not (str/blank? declared-cid))
                   (not= (str/lower-case (str/trim declared-cid)) (:blob/cid blob)))
            {:ok? false :error :blob-cid-mismatch :expected (str/lower-case (str/trim declared-cid)) :actual (:blob/cid blob)}
            {:ok? true :blob blob}))))))

;; =============================================================================
;; 6. SMTP Received Header Builder
;; =============================================================================

(defn build-received-eml
  "Prepends an RFC 5321 `Received:` trace header to `raw-eml` if not already present."
  [{:keys [id domain remote-ip helo date-str raw-eml]}]
  (let [hdr (str "Received: from " (or helo "unknown") " ([" (or remote-ip "127.0.0.1") "])\r\n"
                 "        by " (or domain "localhost") " with ESMTP\r\n"
                 "        id " (or id "msg") "; " (or date-str "Thu, 1 Jan 1970 00:00:00 +0000") "\r\n")]
    (if (str/starts-with? (str/trim (or raw-eml "")) "Received:")
      raw-eml
      (str hdr raw-eml))))

;; =============================================================================
;; 7. Artifact Blob Upload & Peer Replication Classification (BIP-018-SOAK-F3)
;; =============================================================================

(defn evaluate-artifact-blob-upload-response
  "Purely evaluates an HTTP `POST /artifact/v1/blob` result (Rule 2, Rule 5).
   Fails closed on any transport error, non-2xx HTTP status, missing/false `ok`,
   or CID mismatch so callers never report `ok=true` after a failed upload."
  [{:keys [status parsed-body transport-error expected-cid]}]
  (let [norm-expected (when (string? expected-cid) (normalize-cid expected-cid))
        body-ok? (when (map? parsed-body)
                   (or (true? (:ok parsed-body))
                       (true? (get parsed-body "ok"))))
        raw-cid (when (map? parsed-body)
                  (or (:cid parsed-body) (get parsed-body "cid")))
        norm-returned (when (string? raw-cid) (normalize-cid raw-cid))]
    (cond
      (some? transport-error)
      {:ok? false
       :error :transport-error
       :retryable? true
       :detail (str transport-error)}

      (not (and (integer? status) (<= 200 status 299)))
      {:ok? false
       :error (if (integer? status) :http-error :missing-status)
       :status status
       :retryable? (boolean (or (nil? status)
                                (= status 408)
                                (= status 429)
                                (and (integer? status) (>= status 500))))
       :detail (or (when (map? parsed-body) (or (:error parsed-body) (get parsed-body "error")))
                   (when (integer? status) (str "http-" status))
                   "missing-http-status")}

      (not (true? body-ok?))
      {:ok? false
       :error :invalid-response-body
       :status status
       :retryable? false
       :detail (or (when (map? parsed-body) (or (:error parsed-body) (get parsed-body "error")))
                   "missing-ok-true")}

      (and norm-expected (not= norm-expected norm-returned))
      {:ok? false
       :error :cid-mismatch
       :status status
       :retryable? false
       :expected norm-expected
       :actual norm-returned}

      :else
      {:ok? true
       :status status
       :cid (or norm-returned norm-expected)})))

(defn classify-peer-replication-response
  "Purely classifies an inter-node peer replication HTTP outcome (Rule 2, Rule 5).
   Every non-2xx status or transport error produces a counted `:diagnose` event."
  [{:keys [status error peer reason]}]
  (let [diag-reason (or reason :peer-artifact-replicate-failed)]
    (cond
      (some? error)
      {:ok? false
       :diagnose {:type :diagnose
                  :reason diag-reason
                  :peer peer
                  :detail (str error)}}

      (not (and (integer? status) (<= 200 status 299)))
      {:ok? false
       :diagnose {:type :diagnose
                  :reason diag-reason
                  :peer peer
                  :status status
                  :detail (if (integer? status) (str "http-" status) "missing-status")}}

      :else
      {:ok? true :status status})))

(defn evaluate-artifact-pointer-upload-response
  "Purely evaluates an HTTP `POST /artifact/v1/pointer` result (Rule 2, Rule 5, SOAK-F4).
   Fails closed on any transport error, non-2xx HTTP status, or missing/false `ok`."
  [{:keys [status parsed-body transport-error]}]
  (let [body-ok? (when (map? parsed-body)
                   (or (true? (:ok parsed-body))
                       (true? (get parsed-body "ok"))))]
    (cond
      (some? transport-error)
      {:ok? false
       :error :transport-error
       :retryable? true
       :detail (str transport-error)}

      (not (and (integer? status) (<= 200 status 299)))
      {:ok? false
       :error (if (integer? status) :http-error :missing-status)
       :status status
       :retryable? (boolean (or (nil? status)
                                (= status 408)
                                (= status 429)
                                (and (integer? status) (>= status 500))))
       :detail (or (when (map? parsed-body) (or (:error parsed-body) (get parsed-body "error")))
                   (when (integer? status) (str "http-" status))
                   "missing-http-status")}

      (not (true? body-ok?))
      {:ok? false
       :error :invalid-response-body
       :status status
       :retryable? false
       :detail (or (when (map? parsed-body) (or (:error parsed-body) (get parsed-body "error")))
                   "missing-ok-true")}

      :else
      {:ok? true :status status})))

(defn normalize-memory-telemetry
  "Purely normalizes Node.js `process.memoryUsage()` counters into the structured
   `/statusz` `:memory` map (`:rss-bytes`, `:heap-used-bytes`, `:heap-total-bytes`,
   `:external-bytes`, `:array-buffers-bytes`, plus derived `:off-heap-bytes`).
   Coerces missing/negative values safely to `0` (BIP-018-SOAK-F1)."
  [raw]
  (let [clamp-nonneg (fn [v] (if (number? v) (max 0 (long v)) 0))
        rss (clamp-nonneg (or (:rss-bytes raw) (:rss raw) (get raw "rss")))
        heap-used (clamp-nonneg (or (:heap-used-bytes raw) (:heapUsed raw) (get raw "heapUsed")))
        heap-total (clamp-nonneg (or (:heap-total-bytes raw) (:heapTotal raw) (get raw "heapTotal")))
        external (clamp-nonneg (or (:external-bytes raw) (:external raw) (get raw "external")))
        array-buffers (clamp-nonneg (or (:array-buffers-bytes raw) (:arrayBuffers raw) (get raw "arrayBuffers")))
        off-heap (max 0 (- rss heap-total))]
    {:rss-bytes rss
     :heap-used-bytes heap-used
     :heap-total-bytes heap-total
     :external-bytes external
     :array-buffers-bytes array-buffers
     :off-heap-bytes off-heap}))

(def default-offheap-gc-cooldown-ms
  "BIP-025 §4.2: Base cooldown (ms) between forced V8 off-heap GCs (raised from 30s to 120s)."
  120000)

(def max-offheap-gc-cooldown-ms
  "BIP-025 §4.2: Maximum exponential backoff cooldown (ms) after consecutive ineffective GCs (600s)."
  600000)

(def default-offheap-gc-max-array-buffers-bytes
  "BIP-025 §4.2: Trigger threshold for `arrayBuffers` (raised from 8 MiB to 32 MiB)."
  (* 32 1024 1024))

(def default-offheap-gc-low-water-array-buffers-bytes
  "BIP-025 §4.2: Hysteresis low-water reset threshold for `arrayBuffers` (16 MiB)."
  (* 16 1024 1024))

(def default-offheap-gc-max-external-bytes
  "BIP-025 §4.2: Trigger threshold for `external` (raised from 16 MiB to 64 MiB)."
  (* 64 1024 1024))

(def default-offheap-gc-low-water-external-bytes
  "BIP-025 §4.2: Hysteresis low-water reset threshold for `external` (32 MiB)."
  (* 32 1024 1024))

(defn init-offheap-gc-state
  "BIP-025 §4.2: Initializes pure off-heap GC monitor state with hysteresis & exponential backoff."
  ([] (init-offheap-gc-state {}))
  ([opts]
   {:last-gc-ms 0
    :base-cooldown-ms (long (or (:cooldown-ms opts) default-offheap-gc-cooldown-ms))
    :effective-cooldown-ms (long (or (:cooldown-ms opts) default-offheap-gc-cooldown-ms))
    :max-cooldown-ms (long (or (:max-cooldown-ms opts) max-offheap-gc-cooldown-ms))
    :max-array-buffers-bytes (long (or (:max-array-buffers-bytes opts) default-offheap-gc-max-array-buffers-bytes))
    :low-water-array-buffers-bytes (long (or (:low-water-array-buffers-bytes opts) default-offheap-gc-low-water-array-buffers-bytes))
    :max-external-bytes (long (or (:max-external-bytes opts) default-offheap-gc-max-external-bytes))
    :low-water-external-bytes (long (or (:low-water-external-bytes opts) default-offheap-gc-low-water-external-bytes))
    :consecutive-ineffective 0
    :triggered-count 0
    :ineffective-backoff-count 0
    :last-gc-pause-ms 0}))

(defn should-trigger-offheap-gc?
  "Purely decides whether a throttled V8 major GC should be triggered to reclaim
   uncounted off-heap `ArrayBuffer`/`Buffer` backing stores in Node.js v26 / V8 14.6
   (BIP-018-SOAK-F1, hardened by BIP-025 §4.2). Returns `true` only when `gc-available?`
   is true, at least `cooldown-ms` (default 120s) has elapsed since `last-gc-ms`, and either
   `array-buffers-bytes >= max-array-buffers-bytes` (default 32 MiB) or
   `external-bytes >= max-external-bytes` (default 64 MiB)."
  [{:keys [memory last-gc-ms now-ms gc-available? cooldown-ms max-array-buffers-bytes max-external-bytes]}]
  (let [m (normalize-memory-telemetry memory)
        cd (long (or cooldown-ms default-offheap-gc-cooldown-ms))
        ab-cap (long (or max-array-buffers-bytes default-offheap-gc-max-array-buffers-bytes))
        ext-cap (long (or max-external-bytes default-offheap-gc-max-external-bytes))
        last-t (long (or last-gc-ms 0))
        now-t (long (or now-ms 0))]
    (boolean
     (and (true? gc-available?)
          (>= (- now-t last-t) cd)
          (or (>= (:array-buffers-bytes m) ab-cap)
              (>= (:external-bytes m) ext-cap))))))

(defn record-offheap-gc-result
  "BIP-025 §4.2: Pure reducer updating `gc-state` after a forced `global.gc()` completes.
   If `< 10%` of `arrayBuffers + external` was reclaimed, doubles `effective-cooldown-ms`
   up to `max-cooldown-ms` (600s) and emits counted Rule 5 `:offheap-gc-ineffective-backoff`.
   If `>= 10%` was reclaimed or post-GC memory is below low-water hysteresis, resets cooldown to base (120s).
   Returns `[new-gc-state effects]`."
  [gc-state {:keys [now-ms pre-memory post-memory pause-ms]}]
  (let [st (merge (init-offheap-gc-state) gc-state)
        pre-m (normalize-memory-telemetry pre-memory)
        post-m (normalize-memory-telemetry post-memory)
        pre-total (+ (long (:array-buffers-bytes pre-m)) (long (:external-bytes pre-m)))
        post-total (+ (long (:array-buffers-bytes post-m)) (long (:external-bytes post-m)))
        reclaimed (max 0 (- pre-total post-total))
        reclaimed-ratio (if (pos? pre-total) (/ (double reclaimed) (double pre-total)) 1.0)
        below-low-water? (and (< (long (:array-buffers-bytes post-m)) (long (:low-water-array-buffers-bytes st)))
                              (< (long (:external-bytes post-m)) (long (:low-water-external-bytes st))))
        ineffective? (and (not below-low-water?) (< reclaimed-ratio 0.10))
        pause (max 0 (long (or pause-ms 0)))
        next-cd (if ineffective?
                  (min (long (:max-cooldown-ms st))
                       (* 2 (long (:effective-cooldown-ms st))))
                  (long (:base-cooldown-ms st)))
        st' (-> st
                (assoc :last-gc-ms (long (or now-ms 0))
                       :effective-cooldown-ms next-cd
                       :last-gc-pause-ms pause
                       :consecutive-ineffective (if ineffective? (inc (long (:consecutive-ineffective st 0))) 0))
                (update :triggered-count (fnil inc 0))
                (cond-> ineffective?
                  (update :ineffective-backoff-count (fnil inc 0))))
        trig-diag {:effect :diagnose
                   :reason :offheap-gc-triggered
                   :array-buffers-bytes (:array-buffers-bytes pre-m)
                   :external-bytes (:external-bytes pre-m)
                   :reclaimed-bytes reclaimed
                   :gc-pause-ms pause}
        effs (cond-> [trig-diag]
               ineffective?
               (conj {:effect :diagnose
                      :reason :offheap-gc-ineffective-backoff
                      :reclaimed-bytes reclaimed
                      :pre-bytes pre-total
                      :next-cooldown-ms next-cd
                      :gc-pause-ms pause}))]
    [st' effs]))

;; =============================================================================
;; 11. Pure Passthrough Socket Pair Lifecycle Reducer (BIP-018-SOAK-F1, Rules 4 & 5)
;; =============================================================================

(def default-passthrough-drain-timeout-ms
  "Idle-progress drain timeout (ms) to wait for a peer socket to flush final bytes after the other side
   closes cleanly before forcing `.destroy()` to prevent leaked paused sockets / ArrayBuffers."
  5000)

(def max-passthrough-drain-ms
  "Hard ceiling (ms) for active-progress `:443` passthrough draining (BIP-021 §2.6.1)."
  30000)

(def default-max-draining-pairs
  "Global bounded cap on concurrent draining `:443` passthrough pairs on 940 MiB e2-micro nodes (BIP-021 §2.6.1)."
  64)

(defn enforce-draining-pair-cap
  "Pure helper (BIP-021 §2.6.1): registers `pair-id` in FIFO `draining-order` bounded by `max-draining`.
   If adding `pair-id` exceeds `max-draining`, evicts the oldest draining pair and emits a counted
   `:diagnose {:reason :passthrough-drain-cap-evicted}` effect."
  ([draining-order pair-id]
   (enforce-draining-pair-cap draining-order pair-id default-max-draining-pairs))
  ([draining-order pair-id max-draining]
   (let [cap (max 1 (long (or max-draining default-max-draining-pairs)))
         cur (vec (remove #(= % pair-id) (or draining-order [])))
         next-order (conj cur pair-id)]
     (if (> (count next-order) cap)
       (let [evicted (first next-order)
             kept (vec (rest next-order))]
         {:draining-order kept
          :evicted-pair-id evicted
          :effects [{:effect :diagnose
                     :type :diagnose
                     :reason :passthrough-drain-cap-evicted
                     :evicted-pair-id evicted
                     :pair-id pair-id
                     :max-draining cap}
                    {:effect :force-destroy-pair
                     :pair-id evicted}]})
       {:draining-order next-order
        :evicted-pair-id nil
        :effects []}))))

(defn init-passthrough-pair
  "Initializes single-authority generation-tagged lifecycle state for a spliced
   `:443` passthrough `(client-sock, backend-sock)` pair."
  ([] (init-passthrough-pair nil))
  ([opts]
   {:generation (long (or (:generation opts) 1))
    :pair-id (:pair-id opts)
    :phase :spliced
    :client-closed? false
    :backend-closed? false
    :client-writable-finished? false
    :backend-writable-finished? false
    :drain-timer-active? false
    :drain-timeout-ms (long (or (:drain-timeout-ms opts) default-passthrough-drain-timeout-ms))
    :max-drain-ms (long (or (:max-drain-ms opts) max-passthrough-drain-ms))
    :ignored-stale 0}))

(defn- other-passthrough-side
  [side]
  (if (= side :client) :backend :client))

(defn- side-closed-key
  [side]
  (if (= side :client) :client-closed? :backend-closed?))

(defn- side-finished-key
  [side]
  (if (= side :client) :client-writable-finished? :backend-writable-finished?))

(defn transition-passthrough-pair
  "Pure generation-tagged reducer `(transition-passthrough-pair st event) -> [new-st effects]`
   guaranteeing that spliced `:443` passthrough socket pairs NEVER leak paused sockets,
   `TCPSocketWrap` handles, or unread TLS `close_notify` `ArrayBuffer` slabs when one side closes.

   BIP-021 §2.6.1:
   - Clean `:socket-close` (including `peer-fin? true` with `(not (:had-error? event))`) routes
     through `:draining` with `:end-socket` + `5,000 ms` idle-progress drain timeout.
   - `:drain-progress` resets the drain timer up to the `30,000 ms` hard ceiling.
   - All terminal transitions emit explicit `{:effect :cancel-drain-timeout :pair-id ... :generation ...}`.

   Events:
   - `{:type :socket-close :side (:client|:backend) :had-error? bool :peer-writable-finished? bool :generation g}`
   - `{:type :socket-finish :side (:client|:backend) :generation g}`
   - `{:type :drain-progress :side (:client|:backend) :elapsed-ms n :generation g}`
   - `{:type :socket-error :side (:client|:backend) :detail str :generation g}`
   - `{:type :drain-timeout :side (:client|:backend) :generation g}`"
  [st event]
  (let [st (merge (init-passthrough-pair) st)
        curr-gen (long (:generation st 1))
        pair-id (:pair-id st)
        ev-gen (:generation event)
        stale? (and (some? ev-gen) (< (long ev-gen) curr-gen))]
    (if stale?
      (let [diag {:effect :diagnose
                  :reason :stale-passthrough-callback
                  :event-type (:type event)
                  :event-generation ev-gen
                  :current-generation curr-gen}]
        [(update st :ignored-stale (fnil inc 0)) [diag]])
      (let [side (if (= :backend (:side event)) :backend :client)
            peer (other-passthrough-side side)
            side-ck (side-closed-key side)
            peer-ck (side-closed-key peer)
            side-fk (side-finished-key side)
            peer-fk (side-finished-key peer)
            cancel-eff {:effect :cancel-drain-timeout
                        :pair-id pair-id
                        :generation curr-gen}
            clear-effs (if (:drain-timer-active? st)
                         [cancel-eff {:effect :clear-drain-timeout :pair-id pair-id :generation curr-gen}]
                         [])]
        (case (:type event)
          :socket-finish
          (let [st1 (assoc st side-fk true)]
            (if (and (get st1 peer-ck) (not (get st1 side-ck)))
              [(assoc st1
                      :phase :closed
                      side-ck true
                      :drain-timer-active? false)
               (conj clear-effs {:effect :destroy-socket :side side})]
              [st1 []]))

          :socket-close
          (let [peer-fin? (or (boolean (:peer-writable-finished? event))
                              (boolean (get st peer-fk)))
                st1 (-> st
                        (assoc side-ck true)
                        (cond-> peer-fin? (assoc peer-fk true)))
                peer-closed? (boolean (get st1 peer-ck))]
            (cond
              peer-closed?
              [(assoc st1 :phase :closed :drain-timer-active? false)
               clear-effs]

              (boolean (:had-error? event))
              [(assoc st1
                      :phase :closed
                      peer-ck true
                      :drain-timer-active? false)
               (conj clear-effs {:effect :destroy-socket :side peer})]

              ;; BIP-021 §2.6.1: clean close (even when peer-fin? is true!) routes through :draining
              ;; so in-flight TLS close_notify / final bytes flush cleanly without premature TCP RST.
              :else
              [(assoc st1
                      :phase :draining
                      :drain-timer-active? true)
               [{:effect :end-socket :side peer}
                {:effect :schedule-drain-timeout
                 :pair-id pair-id
                 :side peer
                 :timeout-ms (:drain-timeout-ms st1)
                 :generation curr-gen}]]))

          :drain-progress
          (if (and (= :draining (:phase st)) (not (get st side-ck)))
            (let [elapsed (long (or (:elapsed-ms event) 0))
                  hard-cap (long (:max-drain-ms st max-passthrough-drain-ms))]
              (if (> elapsed hard-cap)
                [(assoc st
                        :phase :closed
                        side-ck true
                        :drain-timer-active? false)
                 [cancel-eff
                  {:effect :diagnose :reason :passthrough-drain-timeout :side side :elapsed-ms elapsed}
                  {:effect :destroy-socket :side side}]]
                [(assoc st :drain-timer-active? true)
                 [cancel-eff
                  {:effect :schedule-drain-timeout
                   :pair-id pair-id
                   :side side
                   :timeout-ms (:drain-timeout-ms st)
                   :generation curr-gen}]]))
            [st []])

          :socket-error
          (let [reason (if (= side :client)
                         :passthrough-client-error
                         :passthrough-backend-error)
                diag (cond-> {:effect :diagnose :reason reason}
                       (:detail event) (assoc :detail (:detail event)))
                already-closed? (= :closed (:phase st))
                effs (cond-> [diag]
                       (:drain-timer-active? st) (into clear-effs)
                       (not (get st peer-ck)) (conj {:effect :destroy-socket :side peer})
                       (and (not already-closed?) (not (get st side-ck))) (conj {:effect :destroy-socket :side side}))]
            [(assoc st
                    :phase :closed
                    :client-closed? true
                    :backend-closed? true
                    :drain-timer-active? false)
             effs])

          :drain-timeout
          (if (and (= :draining (:phase st)) (not (get st side-ck)))
            [(assoc st
                    :phase :closed
                    side-ck true
                    :drain-timer-active? false)
             [cancel-eff
              {:effect :diagnose :reason :passthrough-drain-timeout :side side}
              {:effect :destroy-socket :side side}]]
            [(assoc st :drain-timer-active? false) []])

          [st [{:effect :diagnose :reason :unknown-passthrough-event :event-type (:type event)}]])))))

;; =============================================================================
;; 12. BIP-027 S3: Shared Server Hardening Defaults & Pure Config Resolver
;; =============================================================================

(def default-http-server-hardening
  "BIP-027 S3: Default socket/timeout bounds for all HTTP/HTTPS listeners."
  {:keep-alive-timeout-ms 65000
   :headers-timeout-ms 66000
   :request-timeout-ms 120000
   :max-connections 256})

(def default-tcp-server-hardening
  "BIP-027 S3: Default connection & idle timeout bounds for TCP passthrough listeners."
  {:max-connections 256
   :socket-timeout-ms 120000})

(def default-smtp-server-hardening
  "BIP-027 S3: Default connection & idle timeout bounds for inbound SMTP listeners."
  {:max-connections 64
   :socket-timeout-ms 30000})

(defn server-hardening-config
  "BIP-027 S3: Purely resolves bounded server hardening settings for `kind`
   (`:http`, `:https`, `:validator-http`, `:diag-http`, `:tcp-passthrough`, `:tcp-smtp`)
   with optional `overrides`, enforcing positive bounds and Node.js HTTP timeout ordering
   (`1000 <= keep-alive-timeout-ms < headers-timeout-ms <= request-timeout-ms`)."
  ([kind]
   (server-hardening-config kind nil))
  ([kind overrides]
   (let [ov (or overrides {})
         http-kind? (contains? #{:http :https :validator-http :diag-http} kind)
         base (cond
                http-kind? default-http-server-hardening
                (= kind :tcp-smtp) default-smtp-server-hardening
                :else default-tcp-server-hardening)
         pos-long (fn [v fallback floor-val]
                    (let [n (if (number? v) (long v) (long fallback))]
                      (if (pos? n) (max (long floor-val) n) (max (long floor-val) (long fallback)))))
         max-conns (pos-long (:max-connections ov) (:max-connections base) 1)]
     (if http-kind?
       (let [ka (pos-long (:keep-alive-timeout-ms ov) (:keep-alive-timeout-ms base) 1000)
             hdr (max (inc ka) (pos-long (:headers-timeout-ms ov) (:headers-timeout-ms base) 1001))
             req (max hdr (pos-long (:request-timeout-ms ov) (:request-timeout-ms base) hdr))]
         {:keep-alive-timeout-ms ka
          :headers-timeout-ms hdr
          :request-timeout-ms req
          :max-connections max-conns})
       {:max-connections max-conns
        :socket-timeout-ms (pos-long (:socket-timeout-ms ov) (:socket-timeout-ms base) 1000)}))))

;; =============================================================================
;; 13. BIP-027 S6.4 (P0): Off-Heap ArrayBuffer Leak Prevention & Attribution
;; =============================================================================

(def default-anon-agent-idle-ms
  "BIP-027 S6.4: Max idle age (ms) for unauthenticated anonymous agent connections."
  10000)

(def default-auth-agent-idle-ms
  "BIP-027 S6.4: Max idle age (ms) for authenticated agent connections with zero traffic/heartbeat."
  300000)

(def default-max-peer-ice-pwds
  "BIP-027 S6.4: Bounded FIFO cap on `peer-ice-pwds` credential cache entries."
  512)

(def default-peer-http-agent-config
  "BIP-027 S6.4: Bounded outbound `http.Agent` settings for peer heartbeats & control plane."
  {:keep-alive? true
   :max-sockets 16
   :max-free-sockets 4
   :timeout-ms 15000})

(def default-peer-replication-http-agent-config
  "BUG-BIP044-EAGER-REPLICATION-BACKPRESSURE: Dedicated bounded outbound `http.Agent`
   for bulk peer artifact replication, strictly isolated from `default-peer-http-agent-config`
   so 1 MiB blob replication can never starve peer heartbeats."
  {:keep-alive? true
   :max-sockets 2
   :max-free-sockets 1
   :timeout-ms 15000})

(def ^:private permanent-peer-repl-4xx-statuses
  #{400 401 403 404 413 422})

(defn init-peer-replication-queue
  "Initializes a pure single-authority bounded per-peer artifact replication queue (Rules 2, 4, 5)."
  ([] (init-peer-replication-queue nil))
  ([opts]
   {:max-in-flight-per-peer (max 1 (long (or (:max-in-flight-per-peer opts) 1)))
    :max-queued-per-peer (max 1 (long (or (:max-queued-per-peer opts) 64)))
    :default-backoff-ms (max 250 (long (or (:default-backoff-ms opts) 2000)))
    :perm-4xx-backoff-ms (max 1000 (long (or (:perm-4xx-backoff-ms opts) 30000)))
    :max-backoff-ms (max 5000 (long (or (:max-backoff-ms opts) 60000)))
    :next-req-id 1
    :peers {}}))

(defn- dispatch-peer-ready
  [q peer now-ms]
  (let [max-inf (:max-in-flight-per-peer q)
        ps (get-in q [:peers peer] {:in-flight {} :pending [] :backoff-until-ms 0})
        backoff-until (long (or (:backoff-until-ms ps) 0))]
    (if (< (long now-ms) backoff-until)
      [q []]
      (loop [cur-q q
             cur-ps ps
             effs []]
        (if (and (< (count (:in-flight cur-ps)) max-inf)
                 (seq (:pending cur-ps)))
          (let [item (first (:pending cur-ps))
                req-id (:next-req-id cur-q)
                next-ps (-> cur-ps
                            (assoc :pending (vec (rest (:pending cur-ps))))
                            (assoc-in [:in-flight req-id] item))
                next-q (-> cur-q
                           (assoc :next-req-id (inc req-id))
                           (assoc-in [:peers peer] next-ps))]
            (recur next-q
                   next-ps
                   (conj effs {:effect :dispatch-peer-replication
                               :peer peer
                               :req-id req-id
                               :item item})))
          [cur-q effs])))))

(defn enqueue-peer-replication
  "Enqueues a replication item for `peer` under strict in-flight and queue bounds.
   Emits `:dispatch-peer-replication` when capacity is available and peer is not in backoff,
   or counted `:diagnose` `:peer-artifact-replicate-queue-full` on overflow (Rule 5)."
  [q peer item now-ms]
  (let [ps (get-in q [:peers peer] {:in-flight {} :pending [] :backoff-until-ms 0})
        max-inf (:max-in-flight-per-peer q)
        max-qd (:max-queued-per-peer q)
        backoff-until (long (or (:backoff-until-ms ps) 0))
        can-dispatch-now? (and (>= (long now-ms) backoff-until)
                               (< (count (:in-flight ps)) max-inf)
                               (empty? (:pending ps)))]
    (cond
      can-dispatch-now?
      (let [req-id (:next-req-id q)
            ps' (assoc-in ps [:in-flight req-id] item)
            q' (-> q
                   (assoc :next-req-id (inc req-id))
                   (assoc-in [:peers peer] ps'))]
        {:accepted? true
         :queue q'
         :effects [{:effect :dispatch-peer-replication
                    :peer peer
                    :req-id req-id
                    :item item}]})

      (< (count (:pending ps)) max-qd)
      (let [ps' (update ps :pending conj item)
            q' (assoc-in q [:peers peer] ps')
            [q'' effs] (dispatch-peer-ready q' peer now-ms)]
        {:accepted? true
         :queue q''
         :effects effs})

      :else
      {:accepted? false
       :queue q
       :effects [{:effect :diagnose
                  :type :diagnose
                  :reason :peer-artifact-replicate-queue-full
                  :peer peer
                  :queued (count (:pending ps))
                  :in-flight (count (:in-flight ps))}]})))

(defn complete-peer-replication
  "Completes an in-flight replication request `req-id` for `peer`, applying peer backoff
   on 429/503/timeout/error (exponential capped at `:max-backoff-ms`) or permanent-4xx
   cooldown (`:perm-4xx-backoff-ms`, emitting Rule 5 `:peer-artifact-replicate-perm-rejected`),
   and dispatching the next queued item when eligible."
  [q peer req-id {:keys [ok? status retry-after-ms error]} now-ms]
  (let [ps (get-in q [:peers peer] {:in-flight {} :pending [] :backoff-until-ms 0 :consecutive-errors 0})
        ps1 (update ps :in-flight dissoc req-id)
        perm-4xx? (and (not ok?) (contains? permanent-peer-repl-4xx-statuses status))
        transient-fail? (and (not perm-4xx?)
                             (or (not ok?)
                                 (= status 429)
                                 (= status 503)
                                 (some? error)))
        prev-errs (long (or (:consecutive-errors ps1) 0))
        next-errs (if (or perm-4xx? transient-fail?) (inc prev-errs) 0)
        default-b (long (or (:default-backoff-ms q) 2000))
        perm-b (long (or (:perm-4xx-backoff-ms q) 30000))
        max-b (long (or (:max-backoff-ms q) 60000))
        backoff-ms (cond
                     perm-4xx?
                     (max perm-b (long (or retry-after-ms 0)))

                     transient-fail?
                     (let [shift (min 5 (max 0 (dec next-errs)))
                           exp-b (min max-b (* default-b (bit-shift-left 1 shift)))]
                       (max exp-b (long (or retry-after-ms 0))))

                     :else 0)
        ps2 (if (or perm-4xx? transient-fail?)
              (-> ps1
                  (assoc :consecutive-errors next-errs)
                  (assoc :backoff-until-ms (max (long (or (:backoff-until-ms ps1) 0))
                                                (+ (long now-ms) backoff-ms))))
              (-> ps1
                  (assoc :consecutive-errors 0)
                  (assoc :backoff-until-ms 0)))
        perm-effs (if perm-4xx?
                    [{:effect :diagnose
                      :type :diagnose
                      :reason :peer-artifact-replicate-perm-rejected
                      :peer peer
                      :status status
                      :backoff-ms backoff-ms}]
                    [])
        q1 (assoc-in q [:peers peer] ps2)
        [q2 effs] (dispatch-peer-ready q1 peer now-ms)]
    {:queue q2
     :effects (into perm-effs effs)}))

(defn next-peer-replication-drain-delay-ms
  "Wave 37 (Lumen #1 / Prism L2): Returns the earliest runnable drain delay (ms, min 250)
   across all peers that have pending replication items, or `nil` if no peer has pending work.
   Ensures a single peer in 30s permanent-4xx cooldown never starves healthy peers."
  [q now-ms]
  (let [now (long now-ms)
        delays (keep (fn [[_peer ps]]
                       (when (seq (:pending ps))
                         (let [until-ms (long (or (:backoff-until-ms ps) 0))]
                           (max 250 (- until-ms now)))))
                     (:peers q))]
    (when (seq delays)
      (long (apply min delays)))))

(defn drain-peer-replication
  "Advances time to `now-ms` and dispatches any queued replication items whose peer backoff has expired."
  [q now-ms]
  (reduce (fn [{:keys [queue effects]} peer]
            (let [[q' effs'] (dispatch-peer-ready queue peer now-ms)]
              {:queue q' :effects (into effects effs')}))
          {:queue q :effects []}
          (keys (:peers q))))

(defn plan-peer-heartbeat-probe
  "Wave 37 (Fix 2.1, Prism L1): Pure adaptive peer `/healthz` heartbeat probe planner.
   - `:nominal` + `0` failures -> `base-interval-ms`.
   - `:elevated` -> `(max 10000 (* 2 base))`.
   - `:shedding` -> `(max 20000 (* 4 base))`.
   - Consecutive failures `f > 0` -> exponential backoff capped at 30s (never shrinking below
     pressure interval when `base > 7500`).
   - Negative clock deltas (`now-ms < last-probe-ms`) fail open (`:probe? true`) so NTP steps
     never stall heartbeats indefinitely."
  [{:keys [pressure-state consecutive-failures base-interval-ms last-probe-ms now-ms]}]
  (let [tier (or pressure-state :nominal)
        base (max 1000 (long (or base-interval-ms 5000)))
        fails (max 0 (long (or consecutive-failures 0)))
        pressure-int (case tier
                       :elevated (max 10000 (* 2 base))
                       :shedding (max 20000 (* 4 base))
                       base)
        fail-int (if (pos? fails)
                   (min 30000 (* base (bit-shift-left 1 (min 4 fails))))
                   base)
        eff-int (long (max pressure-int fail-int))
        now (long (or now-ms 0))
        probe? (or (nil? last-probe-ms)
                   (< now (long last-probe-ms))
                   (>= (- now (long last-probe-ms)) eff-int))]
    {:probe? probe?
     :effective-interval-ms eff-int
     :effects (if probe?
                []
                [{:effect :diagnose
                  :type :diagnose
                  :reason :peer-heartbeat-probe-backed-off
                  :pressure-state tier
                  :consecutive-failures fails
                  :effective-interval-ms eff-int}])}))

(defn effective-heartbeat-timeout-ms
  "Wave 37 (Vector 1891 H1 + 1892 H1-recovery): Computes the leader-election peer liveness timeout
   aligned with adaptive pressure probe backoff AND any outstanding `:max-backed-off-interval-ms`
   carried across a `:shedding -> :nominal` recovery tick until the post-recovery probe completes.
   Guarantees healthy peers never falsely expire or bump `:term` on recovery while genuinely dead
   peers still expire cleanly once their probe fails (clearing `:backed-off-interval-ms`)."
  [{:keys [pressure-state base-interval-ms base-timeout-ms max-backed-off-interval-ms]}]
  (let [tier (or pressure-state :nominal)
        base (max 1000 (long (or base-interval-ms 5000)))
        base-to (max 1000 (long (or base-timeout-ms (* 3 base))))
        pressure-int (case tier
                       :elevated (max 10000 (* 2 base))
                       :shedding (max 20000 (* 4 base))
                       0)
        eff-int (long (max pressure-int (max 0 (long (or max-backed-off-interval-ms 0)))))]
    (if (pos? eff-int)
      (long (max base-to (+ (* 2 eff-int) base)))
      base-to)))

(defn record-peer-heartbeat-backoff
  "Wave 37 (Vector 1892 H1-recovery): Records that `peer` skipped a probe due to pressure backoff
   so `effective-heartbeat-timeout-ms` stays widened across a `:shedding -> :nominal` recovery tick
   until an actual post-recovery probe completes."
  [hb-state peer effective-interval-ms]
  (let [st (or hb-state {})
        prev (get st peer {:consecutive-failures 0 :last-probe-ms 0 :backed-off-interval-ms 0})
        prev-b (long (or (:backed-off-interval-ms prev) 0))
        eff-b (max 0 (long (or effective-interval-ms 0)))]
    (assoc st peer (assoc prev :backed-off-interval-ms (max prev-b eff-b)))))

(defn record-peer-heartbeat-outcome
  "Wave 37 (Fix 2.1 + Vector 1892 H1-recovery): Pure state update for per-peer heartbeat probe
   outcomes inside `runtime-metrics-atom` (`0` new atoms). Resets `:consecutive-failures` on
   `ok? true` and always clears `:backed-off-interval-ms` to `0` once a probe completes."
  [hb-state peer ok? now-ms]
  (let [st (or hb-state {})
        prev (get st peer {:consecutive-failures 0 :last-probe-ms 0 :backed-off-interval-ms 0})
        next-fails (if ok? 0 (inc (long (or (:consecutive-failures prev) 0))))]
    (assoc st peer {:consecutive-failures next-fails
                    :last-probe-ms (long (or now-ms 0))
                    :backed-off-interval-ms 0})))

(defn init-cold-blob-write-queue
  "Wave 37 (Fix 2.4, `axiom-213`): Initializes a pure bounded-concurrency async cold-blob
   disk-write queue (`max-in-flight: 2`, `max-pending: 64`) with CID deduplication and
   waiter coalescing (Lumen 692 M1 / Vector 1891 M1)."
  ([] (init-cold-blob-write-queue nil))
  ([opts]
   {:max-in-flight (max 1 (long (or (:max-in-flight opts) 2)))
    :max-pending (max 1 (long (or (:max-pending opts) 64)))
    :in-flight {}
    :pending []
    :pending-cids #{}
    :waiters {}}))

(defn enqueue-cold-blob-write
  "Wave 37 (Fix 2.4): Enqueues a cold-blob disk write under strict concurrency/pending bounds
   with CID deduplication and waiter coalescing (`:waiter` on `item` is appended under `[:waiters cid]`
   so concurrent HTTP `POST`s never resolve prematurely before disk persistence completes).
   Overflow emits counted Rule 5 `:cold-blob-write-queue-full`."
  [q cid item]
  (let [q0 (or q (init-cold-blob-write-queue))
        max-inf (:max-in-flight q0)
        max-pend (:max-pending q0)
        in-flight (:in-flight q0)
        pending (:pending q0)
        pending-cids (:pending-cids q0)
        waiter (:waiter item)
        add-waiter (fn [st]
                     (if (some? waiter)
                       (update-in st [:waiters cid] (fnil conj []) waiter)
                       st))]
    (cond
      (or (contains? in-flight cid) (contains? pending-cids cid))
      {:accepted? true
       :deduped? true
       :coalesced? (some? waiter)
       :queue (add-waiter q0)
       :effects []}

      (and (< (count in-flight) max-inf) (empty? pending))
      {:accepted? true
       :started? true
       :queue (-> q0
                  (assoc-in [:in-flight cid] item)
                  (add-waiter))
       :effects [{:effect :write-cold-blob :cid cid :item item}]}

      (< (count pending) max-pend)
      {:accepted? true
       :queued? true
       :queue (-> q0
                  (update :pending conj {:cid cid :item item})
                  (update :pending-cids conj cid)
                  (add-waiter))
       :effects []}

      :else
      {:accepted? false
       :dropped? true
       :queue q0
       :effects [{:effect :diagnose
                  :type :diagnose
                  :reason :cold-blob-write-queue-full
                  :cid cid
                  :in-flight (count in-flight)
                  :pending (count pending)}]})))

(defn complete-cold-blob-write
  "Wave 37 (Fix 2.4, Vector L1 / Prism L3 / Lumen M1): Completes an in-flight cold-blob write
   (must be called unconditionally on both success and `fs` error paths), returns all coalesced
   `:completed-waiters` for `cid`, and dispatches the next queued write."
  [q cid]
  (let [q0 (or q (init-cold-blob-write-queue))
        waiters (vec (get-in q0 [:waiters cid] []))
        q1 (-> q0
               (update :in-flight dissoc cid)
               (update :waiters dissoc cid))
        max-inf (:max-in-flight q1)]
    (loop [cur-q q1
           effs []]
      (if (and (< (count (:in-flight cur-q)) max-inf)
               (seq (:pending cur-q)))
        (let [{next-cid :cid next-item :item} (first (:pending cur-q))
              next-q (-> cur-q
                         (assoc :pending (vec (rest (:pending cur-q))))
                         (update :pending-cids disj next-cid)
                         (assoc-in [:in-flight next-cid] next-item))]
          (recur next-q (conj effs {:effect :write-cold-blob :cid next-cid :item next-item})))
        {:queue cur-q
         :completed-waiters waiters
         :effects effs}))))

(defn- sanitize-fd-utilization-pct
  "Pure fail-closed finite `[0.0, 100.0]` clamp for FD utilization percentage (Wave 16B, Axiom 2972 L1).
   `nil` (omitted) -> `0.0`; non-numeric, `NaN`, `+/-Infinity`, or `< 0.0` -> `100.0` (fail closed)."
  [v]
  (cond
    (nil? v) 0.0
    (not (number? v)) 100.0
    :else
    (let [d (double v)
          finite? #?(:clj (Double/isFinite d)
                     :cljs (js/Number.isFinite d))]
      (cond
        (not finite?) 100.0
        (< d 0.0) 100.0
        (> d 100.0) 100.0
        :else d))))

(def ^:const default-peer-repl-shed-max-in-flight
  "Wave 37 (`axiom-212`): Default max concurrent peer-replication POSTs admitted under `:shedding`."
  1)

(def ^:const default-peer-repl-shed-min-interval-ms
  "Wave 37 (`axiom-212`): Default minimum interval (ms) between peer-replication POSTs admitted under `:shedding`."
  500)

(defn evaluate-artifact-http-pressure
  "Pure adaptive pressure gate for `POST`/`GET /artifact/v1/blob` (BUG-BIP044-EAGER-REPLICATION-BACKPRESSURE + Wave 15B + Wave 37 `axiom-212`):
   - `:nominal` -> admitted.
   - `:elevated` -> unverified/client `POST` returns `429` + `Retry-After`; authenticated peer
     replication (`replicated?` AND `peer-auth-verified?`) and reads proceed.
   - `:shedding` ->
     - Under severe FD exhaustion (`fd-utilization-pct >= 95.0` or non-finite/malformed): all requests fail closed (`503`).
     - Otherwise:
       - Authenticated peer replication (`POST` with `replicated?` AND `peer-auth-verified?`):
         - When pacing counters are supplied and either `peer-repl-in-flight >= max` OR
           `0 <= (now-ms - peer-repl-last-admitted-ms) < min-interval-ms`: returns `503` + `Retry-After`
           with counted `:artifact-http-shed-peer-replication-paced` diagnostic (Wave 37 `axiom-212`).
         - Otherwise admitted with counted `:artifact-http-shed-peer-replication-admitted` diagnostic
           (fail-closed: spoofed `replicated? true` without `peer-auth-verified? true` returns `503`).
       - Already-ACL-admitted public read-only `GET` (`public-read-tier? true`) is admitted
         with counted `:artifact-http-shed-read-tier-admitted` diagnostic (rate-bounded by
         per-source ingress defense; never widens ACL or read isolation).
       - All other writes/reads return `503` + `Retry-After` (`:artifact-http-shed-pressure`)."
  [{:keys [pressure-state backoff-ms method replicated? peer-auth-verified? public-read-tier? fd-utilization-pct
           peer-repl-in-flight peer-repl-shed-max-in-flight peer-repl-last-admitted-ms now-ms peer-repl-shed-min-interval-ms]}]
  (let [tier (or pressure-state :nominal)
        b-ms (max 1000 (long (or backoff-ms 1000)))
        retry-sec (long (max 1 (quot (+ b-ms 999) 1000)))
        fd-pct (sanitize-fd-utilization-pct fd-utilization-pct)
        severe-fd? (>= fd-pct 95.0)
        verified-peer-post? (and (= method :POST)
                                 (true? replicated?)
                                 (true? peer-auth-verified?))
        public-read-get? (and (= method :GET)
                              (true? public-read-tier?))
        max-inf (max 1 (long (or peer-repl-shed-max-in-flight default-peer-repl-shed-max-in-flight)))
        min-int (max 0 (long (or peer-repl-shed-min-interval-ms default-peer-repl-shed-min-interval-ms)))
        in-flight-paced? (and (some? peer-repl-in-flight)
                              (>= (long peer-repl-in-flight) max-inf))
        interval-paced? (and (some? peer-repl-last-admitted-ms)
                             (some? now-ms)
                             (pos? min-int)
                             (>= (long now-ms) (long peer-repl-last-admitted-ms))
                             (< (- (long now-ms) (long peer-repl-last-admitted-ms)) min-int))]
    (cond
      (= tier :shedding)
      (cond
        (and (not severe-fd?) verified-peer-post? (or in-flight-paced? interval-paced?))
        {:admitted? false
         :status 503
         :error "peer-replication-paced"
         :retry-after-ms b-ms
         :retry-after-sec retry-sec
         :diagnose {:effect :diagnose
                    :type :diagnose
                    :reason :artifact-http-shed-peer-replication-paced
                    :pressure-state tier
                    :method method
                    :in-flight (long (or peer-repl-in-flight 0))}}

        (and (not severe-fd?) verified-peer-post?)
        {:admitted? true
         :tier-exempt :authenticated-peer-replication
         :diagnose {:effect :diagnose
                    :type :diagnose
                    :reason :artifact-http-shed-peer-replication-admitted
                    :pressure-state tier
                    :method method}}

        (and (not severe-fd?) public-read-get?)
        {:admitted? true
         :tier-exempt :public-read-get
         :diagnose {:effect :diagnose
                    :type :diagnose
                    :reason :artifact-http-shed-read-tier-admitted
                    :pressure-state tier
                    :method method}}

        :else
        {:admitted? false
         :status 503
         :error "server-busy-shedding"
         :retry-after-ms b-ms
         :retry-after-sec retry-sec
         :diagnose {:effect :diagnose
                    :type :diagnose
                    :reason :artifact-http-shed-pressure
                    :pressure-state tier
                    :method method}})

      (and (= tier :elevated) (= method :POST) (not verified-peer-post?))
      {:admitted? false
       :status 429
       :error "server-busy-backpressure"
       :retry-after-ms b-ms
       :retry-after-sec retry-sec
       :diagnose {:effect :diagnose
                  :type :diagnose
                  :reason :artifact-http-backpressure
                  :pressure-state tier
                  :method method}}

      :else
      {:admitted? true})))

(defn evaluate-and-acquire-peer-repl-pressure
  "Wave 37 (Prism M1 / Lumen #2 / Vector L2): Pure atomic `[next-metrics gate-res]` step
   suitable for `swap!` on `runtime-metrics-atom`. Evaluates `evaluate-artifact-http-pressure`
   using live `:peer-repl-in-flight` and `:peer-repl-last-admitted-ms`, and atomically acquires
   a peer-replication slot when admitted for a verified peer `POST` (marking `:slot-acquired? true`)."
  [metrics-state params]
  (let [ms (or metrics-state {})
        verified-peer-post? (and (= (:method params) :POST)
                                 (true? (:replicated? params))
                                 (true? (:peer-auth-verified? params)))
        cur-inf (max 0 (long (or (:peer-repl-in-flight ms) 0)))
        last-ms (:peer-repl-last-admitted-ms ms)
        gate (evaluate-artifact-http-pressure
              (cond-> params
                verified-peer-post?
                (assoc :peer-repl-in-flight cur-inf
                       :peer-repl-last-admitted-ms last-ms)))
        acquire? (and (:admitted? gate) verified-peer-post?)
        next-ms (if acquire?
                  (-> ms
                      (assoc :peer-repl-in-flight (inc cur-inf))
                      (assoc :peer-repl-last-admitted-ms (long (or (:now-ms params) 0))))
                  ms)]
    [next-ms (assoc gate :slot-acquired? acquire?)]))

(defn release-peer-repl-slot
  "Wave 37 (Prism M1 / Vector L2): Clamps `:peer-repl-in-flight` decrement at 0 so duplicate
   or out-of-order release calls can never drive the counter negative."
  [metrics-state]
  (let [ms (or metrics-state {})
        cur (max 0 (long (or (:peer-repl-in-flight ms) 0)))]
    (assoc ms :peer-repl-in-flight (max 0 (dec cur)))))

(def ^:const http-blob-auth-max-skew-ms
  "Maximum allowed clock skew (5 minutes) for legacy v1 signed HTTP `POST /artifact/v1/blob` requests."
  300000)

(def ^:const http-blob-auth-max-skew-epochs
  "Maximum allowed consensus-epoch skew (~6 minutes at ~2s/epoch cadence) for Wave 10B v2
   epoch-bound HTTP `POST /artifact/v1/blob` requests (`X-Bitecho-Blob-Epoch`)."
  180)

(def ^:const max-safe-auth-epoch
  "Maximum safe cross-platform integer epoch (JS `Number.MAX_SAFE_INTEGER`)."
  9007199254740991)

(defn- parse-positive-epoch-str
  "Safely parses a positive integer epoch header string within `[1, max-safe-auth-epoch]`.
   Returns nil on blank, non-digit, zero, negative, or out-of-range inputs without throwing."
  [s]
  (when (some? s)
    (let [trimmed (str/trim (str s))]
      (when (and (not (str/blank? trimmed))
                 (<= (count trimmed) 16)
                 (re-matches #"^[0-9]+$" trimmed))
        (try
          (let [v #?(:clj (Long/parseLong trimmed)
                     :cljs (js/parseInt trimmed 10))]
            (when (and (integer? v) (pos? v) (<= v max-safe-auth-epoch))
              v))
          (catch #?(:clj Exception :cljs :default) _ nil))))))

(defn- positive-bounded-epoch
  "Returns `v` as a long iff `v` is a positive integer within `[1, max-safe-auth-epoch]`, else nil."
  [v]
  (when (and (integer? v) (pos? v) (<= v max-safe-auth-epoch))
    (long v)))

(defn verify-peer-artifact-hmac
  "Fail-closed constant-time HMAC comparator for peer-replicated `POST /artifact/v1/blob`.
   Always returns `false` when `expected` or `got` is nil, blank, or differs in length
   (never fails open when `:tls-secret` is absent)."
  [expected got]
  (if (and (string? expected)
           (string? got)
           (pos? (count expected))
           (= (count expected) (count got)))
    (let [n (count expected)]
      (loop [i 0
             diff 0]
        (if (< i n)
          (recur (inc i)
                 (bit-or diff (bit-xor #?(:clj (int (.charAt ^String expected i))
                                          :cljs (.charCodeAt expected i))
                                       #?(:clj (int (.charAt ^String got i))
                                          :cljs (.charCodeAt got i)))))
          (zero? diff))))
    false))

(defn http-blob-auth-signing-payload
  "Canonical Fressian signing payload for legacy v1 `POST /artifact/v1/blob` authentication."
  [cid ts-ms]
  ["bitecho-http-blob-v1" (normalize-cid cid) (long ts-ms)])

(defn http-blob-auth-signing-bytes
  "Canonical signing bytes for legacy v1 HTTP `POST /artifact/v1/blob` authentication."
  [cid ts-ms]
  (crypto/canonical-signing-bytes (http-blob-auth-signing-payload (normalize-cid cid) (long ts-ms))))

(defn http-blob-auth-v2-signing-payload
  "Canonical Fressian signing payload for Wave 10B v2 epoch-bound `POST /artifact/v1/blob`
   authentication (explicit domain separation from v1 wall-clock auth)."
  [cid epoch]
  ["bitecho-http-blob-auth-v2" (normalize-cid cid) (long epoch)])

(defn http-blob-auth-v2-signing-bytes
  "Canonical signing bytes for Wave 10B v2 epoch-bound HTTP `POST /artifact/v1/blob` auth."
  [cid epoch]
  (crypto/canonical-signing-bytes (http-blob-auth-v2-signing-payload (normalize-cid cid) (long epoch))))

(defn format-http-blob-auth-headers
  "Formats signed legacy v1 HTTP `POST /artifact/v1/blob` headers from raw signature bytes or hex."
  [pubkey-hex ts-ms sig-bytes]
  (let [sig-hex (str/lower-case (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes)))]
    {"X-Bitecho-Pubkey" (str/lower-case (str/trim (str pubkey-hex)))
     "X-Bitecho-Blob-Ts" (str (long ts-ms))
     "X-Bitecho-Blob-Sig" sig-hex}))

(defn format-http-blob-auth-v2-headers
  "Formats signed Wave 10B v2 epoch-bound HTTP `POST /artifact/v1/blob` headers
   (`X-Bitecho-Pubkey`, `X-Bitecho-Blob-Epoch`, `X-Bitecho-Blob-Sig`)."
  [pubkey-hex epoch sig-bytes]
  (let [sig-hex (str/lower-case (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes)))]
    {"X-Bitecho-Pubkey" (str/lower-case (str/trim (str pubkey-hex)))
     "X-Bitecho-Blob-Epoch" (str (long epoch))
     "X-Bitecho-Blob-Sig" sig-hex}))

(defn sign-http-blob-auth
  "Signs HTTP `POST /artifact/v1/blob` auth headers using raw private key bytes or a 1-arg
   signing function `(fn [payload-bytes] sig-bytes)`.
   When 5-arity `opts` supplies a positive bounded `:epoch` (and `:force-v1?` is not true),
   emits Wave 10B v2 epoch-bound headers (`X-Bitecho-Blob-Epoch`, domain `bitecho-http-blob-auth-v2`);
   otherwise emits legacy v1 wall-clock headers (`X-Bitecho-Blob-Ts`) for cold-boot / N-1 compatibility."
  ([signer pubkey-hex cid ts-ms]
   (sign-http-blob-auth signer pubkey-hex cid ts-ms nil))
  ([signer pubkey-hex cid ts-ms opts]
   (let [norm-cid (normalize-cid cid)
         ep (when-not (true? (:force-v1? opts))
              (positive-bounded-epoch (:epoch opts)))]
     (if ep
       (let [payload (http-blob-auth-v2-signing-payload norm-cid ep)
             sig-bytes (if (fn? signer)
                         (signer (crypto/canonical-signing-bytes payload))
                         (crypto/sign-canonical signer payload))]
         (format-http-blob-auth-v2-headers pubkey-hex ep sig-bytes))
       (let [ts (long ts-ms)
             payload (http-blob-auth-signing-payload norm-cid ts)
             sig-bytes (if (fn? signer)
                         (signer (crypto/canonical-signing-bytes payload))
                         (crypto/sign-canonical signer payload))]
         (format-http-blob-auth-headers pubkey-hex ts sig-bytes))))))

(defn verify-http-blob-auth
  "Fail-closed verifier for signed HTTP `POST /artifact/v1/blob` headers.
   - Wave 10B v2 path (whenever `epoch-str` is present and non-blank): validates strictly
     against `bitecho-http-blob-auth-v2` and `|server-epoch - epoch| <= max-skew-epochs`
     (ZERO wall-clock dependency!). NEVER falls back to v1 when `epoch-str` is present,
     failing closed with `:server-epoch-unsynced` (`:retryable? true`) if `server-epoch <= 0`.
   - N-1 legacy v1 path (only when `epoch-str` is absent): validates `X-Bitecho-Blob-Ts`
     and emits counted Rule 5 `:legacy-wallclock-blob-auth` diagnostic on success."
  [{:keys [pubkey sig-hex ts-str epoch-str cid now-ms server-epoch max-skew-ms max-skew-epochs]}]
  (let [pk (when (string? pubkey) (str/lower-case (str/trim pubkey)))
        sig (when (string? sig-hex) (str/lower-case (str/trim sig-hex)))
        norm-cid (normalize-cid cid)
        has-epoch? (and (some? epoch-str) (not (str/blank? (str epoch-str))))
        fail (fn fail-fn
               ([err] (fail-fn err nil))
               ([err extra]
                (merge {:ok? false
                        :error err
                        :diagnose (merge {:effect :diagnose
                                          :type :diagnose
                                          :reason :http-blob-auth-failed
                                          :error err
                                          :cid norm-cid}
                                         extra)}
                       extra)))]
    (cond
      (or (nil? pk) (str/blank? pk))
      (fail :missing-blob-pubkey)

      (or (nil? sig) (str/blank? sig))
      (fail :missing-blob-signature)

      (nil? norm-cid)
      (fail :invalid-blob-cid)

      has-epoch?
      (let [parsed-ep (parse-positive-epoch-str epoch-str)
            srv-ep (positive-bounded-epoch server-epoch)
            ep-skew-cap (max 0 (long (or max-skew-epochs http-blob-auth-max-skew-epochs)))]
        (cond
          (nil? parsed-ep)
          (fail :invalid-blob-epoch)

          (nil? srv-ep)
          (fail :server-epoch-unsynced {:retryable? true})

          (> (Math/abs (- (long srv-ep) (long parsed-ep))) ep-skew-cap)
          (fail :blob-epoch-skew-exceeded)

          :else
          (let [payload (http-blob-auth-v2-signing-payload norm-cid parsed-ep)
                valid? (try
                         (let [sig-bytes (basalt/hex->bytes sig)]
                           (true? (crypto/verify-canonical pk payload sig-bytes)))
                         (catch #?(:clj Exception :cljs :default) _ false))]
            (if valid?
              {:ok? true
               :auth-version :v2
               :legacy-wallclock? false
               :sender pk
               :epoch parsed-ep}
              (fail :invalid-blob-signature)))))

      :else
      (let [skew-cap (long (or max-skew-ms http-blob-auth-max-skew-ms))
            parsed-ts (when (and (some? ts-str) (not (str/blank? (str ts-str))))
                        (try
                          #?(:clj (Long/parseLong (str/trim (str ts-str)))
                             :cljs (let [s (str/trim (str ts-str))]
                                     (when (re-matches #"^-?\d+$" s)
                                       (js/parseInt s 10))))
                          (catch #?(:clj Exception :cljs :default) _ nil)))]
        (cond
          (nil? parsed-ts)
          (fail :invalid-blob-timestamp)

          (> (Math/abs (- (long now-ms) (long parsed-ts))) skew-cap)
          (fail :blob-timestamp-skew-exceeded)

          :else
          (let [payload (http-blob-auth-signing-payload norm-cid parsed-ts)
                valid? (try
                         (let [sig-bytes (basalt/hex->bytes sig)]
                           (true? (crypto/verify-canonical pk payload sig-bytes)))
                         (catch #?(:clj Exception :cljs :default) _ false))]
            (if valid?
              {:ok? true
               :auth-version :v1
               :legacy-wallclock? true
               :sender pk
               :ts-ms parsed-ts
               :diagnose {:effect :diagnose
                          :type :diagnose
                          :reason :legacy-wallclock-blob-auth
                          :cid norm-cid}}
              (fail :invalid-blob-signature))))))))

;; =============================================================================
;; 11. BIP A Wave 2 (U5): Signed HTTP Artifact Read-Auth & Read-ACL
;; =============================================================================

(def ^:const http-read-auth-max-skew-ms
  "Maximum allowed clock skew (5 minutes) for legacy v1 signed HTTP `/artifact/v1/*` read requests."
  300000)

(def ^:const http-read-auth-max-skew-epochs
  "Maximum allowed consensus-epoch skew (~6 minutes at ~2s/epoch cadence) for Wave 10B v2
   epoch-bound HTTP `/artifact/v1/*` read requests (`X-Bitecho-Read-Epoch`)."
  180)

(def ^:const default-http-read-max-nonces
  "Default bounded capacity for HTTP read-auth replay nonce table."
  4096)

(def ^:private public-web-artifact-exact-paths
  #{"web/SKILL.md" "config/canary.edn" "config/active.edn" "bootstrap.txt" "devnet/bootstrap.txt"})

(def ^:private public-web-artifact-prefixes
  ["web/app/" "config/" "dist/" "docs/" "incidents/" "devnet/" "skill/" "anchor/"])

(defn public-web-artifact-path?
  "Pure predicate returning true iff `(subnet-id, artifact-path)` is a public web asset path
   that unauthenticated browsers/clients may read (e.g. `web/app/*`, `config/*`, `web/SKILL.md`,
   `dist/*`, `docs/*`, `incidents/*`, `devnet/*`, `anchor/*` on `bitecho.org/infra` or a
   non-private subnet). Rejects path traversal via `sanitize-web-subpath`.
   Private Circle subnets (`bitecho.org/dev`, `bitecho.org/team`, `bitecho.org/ops`,
   `bitecho.org/observability`, `chat/*`) are NEVER public web paths."
  [subnet-id artifact-path]
  (boolean
   (when (and (string? artifact-path) (not (str/blank? artifact-path)))
     (let [norm-sub (when (and (string? subnet-id) (not (str/blank? subnet-id)))
                      (str/lower-case (str/trim subnet-id)))
           clean (sanitize-web-subpath artifact-path)]
       (and (some? clean)
            (or (= norm-sub "bitecho.org/infra")
                (and (some? norm-sub) (not (config/private-by-default-subnet? norm-sub))))
            (or (contains? public-web-artifact-exact-paths clean)
                (boolean (some #(str/starts-with? clean %) public-web-artifact-prefixes))))))))

(defn authoritative-hosted-pointers
  "Pure helper (`BIP-059 S3-internal`) returning the single authoritative hosted pointer map
   (`[:data :pointers]` when present, falling back to legacy `:pointers` only when `[:data :pointers]`
   is absent) so stale legacy `:pointers` can never resurrect tombstoned/revoked manifests."
  [inst]
  (if (contains? (:data inst) :pointers)
    (get-in inst [:data :pointers] {})
    (:pointers inst {})))

(defn matching-hosted-pointers-for-cid
  "Pure helper extracting all hosted pointers `[{:subnet s :path p} ...]` in `inst`
   whose normalized `:pointer/target` equals normalized `cid`."
  [inst cid]
  (when-let [ncid (normalize-cid cid)]
    (let [raw-ptrs (authoritative-hosted-pointers inst)]
      (into []
            (keep (fn [[k ptr]]
                    (when (= (normalize-cid (:pointer/target ptr)) ncid)
                      {:subnet (or (:pointer/subnet ptr)
                                   (when (vector? k) (str (first k)))
                                   (:subnet-id inst))
                       :path (or (:pointer/path ptr)
                                 (if (vector? k) (str (second k)) (str k)))})))
            raw-ptrs))))

(defn public-web-pointer-target-cid?
  "Pure predicate returning true iff `cid` is targeted by at least one hosted pointer in
   `inst` whose `(subnet, path)` satisfies `public-web-artifact-path?` (e.g. `dist/*`,
   `config/*`, `web/app/*`, `docs/*`, `incidents/*` on `bitecho.org/infra`)."
  [inst cid]
  (boolean
   (some #(public-web-artifact-path? (:subnet %) (:path %))
         (matching-hosted-pointers-for-cid inst cid))))

(def ^:private config-pointer-public-manifest-keys
  [:light-node-manifest-cid :full-node-manifest-cid :jvm-jar-manifest-cid
   :browser-manifest-cid :chunk-manifest-cid :manifest-cid])

(def ^:private config-pointer-public-asset-keys
  (into [:code-target-cid :light-node-cid :full-node-cid :jvm-jar-cid :browser-cid]
        config-pointer-public-manifest-keys))

(defn- extract-cids-for-keys
  [m ks]
  (if-not (map? m)
    #{}
    (into #{}
          (keep (fn [k]
                  (let [ncid (normalize-cid (get m k))]
                    (when (valid-cid? ncid) ncid))))
          ks)))

(defn extract-config-pointer-public-cids
  "Pure helper (`lumen-0198` + `FIX-PUBLIC-CHUNK-MANIFEST-BLOB-ACL`) extracting normalized
   64-hex deploy asset and chunk-manifest CIDs from a parsed `config/*` deploy manifest EDN map.
   Ignores nil/malformed values fail-closed."
  [manifest-map]
  (extract-cids-for-keys manifest-map config-pointer-public-asset-keys))

(defn extract-chunk-manifest-public-cids
  "Pure fail-closed extractor returning the set of normalized 64-hex chunk CIDs from a
   valid BIP-017a v1 chunk manifest JSON string (`raw-str`). Returns `#{}` for nil,
   non-manifest text, or malformed/invalid manifests without throwing."
  [raw-str]
  (if-not (and (string? raw-str) (not (str/blank? raw-str)))
    #{}
    (try
      (if-let [parsed (chunk-const/try-parse-chunk-manifest-bytes (fressian/utf8->bytes raw-str))]
        (let [chunks (get-in parsed [:manifest "chunks"])]
          (into #{}
                (keep (fn [c]
                        (let [ncid (normalize-cid (or (get c "cid") (:cid c)))]
                          (when (valid-cid? ncid) ncid))))
                chunks))
        #{})
      (catch #?(:clj Exception :cljs :default) _
        #{}))))

(defn public-config-pointer-targets
  "Pure helper (`lumen-0198`) returning the set of normalized manifest CIDs targeted by
   hosted pointers in `inst` whose `(subnet, path)` is a public `config/*` artifact
   (satisfying `public-web-artifact-path?` with clean path starting with `\"config/\"`).
   Uses authoritative `[:data :pointers]` when present (falling back to `:pointers` only
   when `[:data :pointers]` is absent) so stale entries can never resurrect revoked manifests.
   Steward-only write ACL on `bitecho.org/infra @ config/*` is enforced upstream."
  [inst]
  (into #{}
        (keep (fn [[k ptr]]
                (let [subnet (or (:pointer/subnet ptr)
                                 (when (vector? k) (str (first k)))
                                 (:subnet-id inst))
                      path (or (:pointer/path ptr)
                               (if (vector? k) (str (second k)) (str k)))
                      clean (sanitize-web-subpath path)
                      target (normalize-cid (:pointer/target ptr))]
                  (when (and (valid-cid? target)
                             (some? clean)
                             (str/starts-with? clean "config/")
                             (public-web-artifact-path? subnet clean))
                    target))))
        (authoritative-hosted-pointers inst)))

(defn public-web-manifest-pointer-targets
  "Pure helper returning normalized target CIDs of authoritative public hosted pointers
   on `bitecho.org/infra` outside `config/*` (e.g. `dist/*`, `docs/*`, `web/app/*`,
   `incidents/*`) whose targets may be BIP-017a chunk manifests."
  [inst]
  (into #{}
        (keep (fn [[k ptr]]
                (let [subnet (or (:pointer/subnet ptr)
                                 (when (vector? k) (str (first k)))
                                 (:subnet-id inst))
                      path (or (:pointer/path ptr)
                               (if (vector? k) (str (second k)) (str k)))
                      clean (sanitize-web-subpath path)
                      target (normalize-cid (:pointer/target ptr))]
                  (when (and (valid-cid? target)
                             (some? clean)
                             (not (str/starts-with? clean "config/"))
                             (public-web-artifact-path? subnet clean))
                    target))))
        (authoritative-hosted-pointers inst)))

(def ^:private max-config-manifest-cache-entries 128)

(defn- assoc-bounded-cache
  [cache k v]
  (let [base (if (and (not (contains? cache k))
                      (>= (count cache) max-config-manifest-cache-entries))
               (dissoc cache (first (keys cache)))
               cache)]
    (assoc base k v)))

(defn resolve-public-config-asset-cids-cached
  "Pure cached resolver (`lumen-0198` + Axiom/Prism M1 + `FIX-PUBLIC-CHUNK-MANIFEST-BLOB-ACL`)
   returning `{:cids #{...} :cache cache'}`.
   Resolves:
   1. Deploy asset and `:*-manifest-cid` references inside public `config/*` EDN pointers.
   2. BIP-017a v1 chunk CIDs referenced by those `:*-manifest-cid` blobs and by public
      `bitecho.org/infra` (`dist/*`, `docs/*`, `web/app/*`, `incidents/*`) chunk-manifest pointers.
   Because manifest CIDs are content-addressed and immutable, cache hits skip
   `read-blob-utf8-fn` and parsing completely (zero repeat disk IO on hot blob GETs).
   Missing/unreplicated blobs (`nil` read) are not cached so delayed replication succeeds."
  [inst cache-map read-blob-utf8-fn]
  (let [init-cache (if (map? cache-map) cache-map {})
        cfg-targets (public-config-pointer-targets inst)
        web-targets (public-web-manifest-pointer-targets inst)]
    (if-not (fn? read-blob-utf8-fn)
      {:cids #{} :cache init-cache}
      (let [{cfg-cids :cids
             cfg-man-cids :manifest-cids
             cache1 :cache}
            (reduce
             (fn [{:keys [cids manifest-cids cache]} cfg-cid]
               (let [ck [:cfg cfg-cid]]
                 (if (contains? cache ck)
                   (let [entry (get cache ck)]
                     {:cids (into cids (:cids entry))
                      :manifest-cids (into manifest-cids (:manifest-cids entry))
                      :cache cache})
                   (let [parsed-entry
                         (try
                           (let [raw (read-blob-utf8-fn cfg-cid)]
                             (when (and (string? raw) (not (str/blank? raw)))
                               (let [m (edn/read-string raw)]
                                 (when (map? m)
                                   {:cids (extract-config-pointer-public-cids m)
                                    :manifest-cids (extract-cids-for-keys m config-pointer-public-manifest-keys)}))))
                           (catch #?(:clj Exception :cljs :default) _
                             nil))]
                     (if (some? parsed-entry)
                       {:cids (into cids (:cids parsed-entry))
                        :manifest-cids (into manifest-cids (:manifest-cids parsed-entry))
                        :cache (assoc-bounded-cache cache ck parsed-entry)}
                       {:cids cids :manifest-cids manifest-cids :cache cache})))))
             {:cids #{} :manifest-cids #{} :cache init-cache}
             cfg-targets)
            chunk-man-targets (into web-targets cfg-man-cids)]
        (reduce
         (fn [{:keys [cids cache]} man-cid]
           (let [mk [:chunk-man man-cid]]
             (if (contains? cache mk)
               {:cids (into cids (get cache mk))
                :cache cache}
               (let [raw (try (read-blob-utf8-fn man-cid)
                              (catch #?(:clj Exception :cljs :default) _ nil))]
                 (if (string? raw)
                   (let [chunk-cids (extract-chunk-manifest-public-cids raw)]
                     {:cids (into cids chunk-cids)
                      :cache (assoc-bounded-cache cache mk chunk-cids)})
                   {:cids cids :cache cache})))))
         {:cids cfg-cids :cache cache1}
         chunk-man-targets)))))

(defn resolve-public-config-asset-cids
  "Pure helper (`lumen-0198`) resolving all deploy bundle CIDs referenced by public
   `config/*` pointers in `inst` using `read-blob-utf8-fn` (`(fn [cid] -> utf8-str-or-nil)`).
   Fails closed (returns empty/partial set, never throws) on missing or malformed EDN."
  [inst read-blob-utf8-fn]
  (:cids (resolve-public-config-asset-cids-cached inst {} read-blob-utf8-fn)))

(defn keybox-bundle-artifact-path?
  "Pure predicate returning true iff `artifact-path` is a canonical BIP B §6 epoch keybox
   bundle path (`keys/<32-hex>/<positive-epoch>/bundle.edn`), sanitized against traversal."
  [artifact-path]
  (boolean
   (when (and (string? artifact-path) (not (str/blank? artifact-path)))
     (when-let [clean (sanitize-web-subpath artifact-path)]
       (re-matches #"^keys/[0-9a-f]{32}/[1-9][0-9]*/bundle\.edn$" clean)))))

(defn authenticated-keybox-pointer-target?
  "Pure predicate returning true iff `read-auth-ok?` is true AND `matching-ptrs` contains
   a canonical BIP B keybox bundle pointer (`keys/<32-hex>/<epoch>/bundle.edn`) on the
   read-ACL-admitted subnet `admitted-subnet`."
  [matching-ptrs admitted-subnet read-auth-ok?]
  (boolean
   (when (and (true? read-auth-ok?)
              (string? admitted-subnet)
              (not (str/blank? admitted-subnet)))
     (let [norm-sub (str/lower-case (str/trim admitted-subnet))]
       (some (fn [{:keys [subnet path]}]
               (and (string? subnet)
                    (= norm-sub (str/lower-case (str/trim subnet)))
                    (keybox-bundle-artifact-path? path)))
             matching-ptrs)))))

(defn http-read-auth-signing-payload
  "Canonical Fressian signing payload for legacy v1 signed HTTP `/artifact/v1/*` read requests (`X-Bitecho-Read-Sig`)."
  [method path subnet ts-ms nonce]
  ["bitecho-http-read-v1"
   (str/upper-case (str (or method "GET")))
   (str (or path ""))
   (str/lower-case (str/trim (str (or subnet ""))))
   (long (or ts-ms 0))
   (str (or nonce ""))])

(defn http-read-auth-signing-bytes
  "Canonical signing bytes for legacy v1 HTTP `/artifact/v1/*` read requests (`X-Bitecho-Read-Sig`)."
  [method path subnet ts-ms nonce]
  (crypto/canonical-signing-bytes (http-read-auth-signing-payload method path subnet ts-ms nonce)))

(defn http-read-auth-v2-signing-payload
  "Canonical Fressian signing payload for Wave 10B v2 epoch-bound HTTP `/artifact/v1/*` read
   requests (explicit domain separation from v1 wall-clock auth)."
  [method path subnet epoch nonce]
  ["bitecho-http-read-auth-v2"
   (str/upper-case (str (or method "GET")))
   (str (or path ""))
   (str/lower-case (str/trim (str (or subnet ""))))
   (long epoch)
   (str (or nonce ""))])

(defn http-read-auth-v2-signing-bytes
  "Canonical signing bytes for Wave 10B v2 epoch-bound HTTP `/artifact/v1/*` read requests."
  [method path subnet epoch nonce]
  (crypto/canonical-signing-bytes (http-read-auth-v2-signing-payload method path subnet epoch nonce)))

(defn format-http-read-auth-headers
  "Formats signed legacy v1 HTTP `/artifact/v1/*` read auth headers from raw signature bytes or hex."
  [pubkey-hex ts-ms nonce sig-bytes]
  (let [sig-hex (str/lower-case (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes)))]
    {"X-Bitecho-Pubkey" (str/lower-case (str/trim (str pubkey-hex)))
     "X-Bitecho-Read-Ts" (str (long (or ts-ms 0)))
     "X-Bitecho-Read-Nonce" (str (or nonce ""))
     "X-Bitecho-Read-Sig" sig-hex}))

(defn format-http-read-auth-v2-headers
  "Formats signed Wave 10B v2 epoch-bound HTTP `/artifact/v1/*` read auth headers
   (`X-Bitecho-Pubkey`, `X-Bitecho-Read-Epoch`, `X-Bitecho-Read-Nonce`, `X-Bitecho-Read-Sig`)."
  [pubkey-hex epoch nonce sig-bytes]
  (let [sig-hex (str/lower-case (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes)))]
    {"X-Bitecho-Pubkey" (str/lower-case (str/trim (str pubkey-hex)))
     "X-Bitecho-Read-Epoch" (str (long epoch))
     "X-Bitecho-Read-Nonce" (str (or nonce ""))
     "X-Bitecho-Read-Sig" sig-hex}))

(defn sign-http-read-auth
  "Signs HTTP `/artifact/v1/*` read auth headers using raw Ed25519 private key bytes or a
   1-arg signing function `(fn [payload-bytes] sig-bytes)`.
   When `:epoch` is a positive bounded integer (and `:force-v1?` is not true), emits Wave 10B
   v2 epoch-bound headers (`X-Bitecho-Read-Epoch`, domain `bitecho-http-read-auth-v2`); otherwise
   emits legacy v1 wall-clock headers (`X-Bitecho-Read-Ts`) for cold-boot / N-1 compatibility."
  [signer pubkey-hex {:keys [method path subnet timestamp-ms epoch nonce force-v1?]}]
  (let [n (str (or nonce ""))
        ep (when-not (true? force-v1?)
             (positive-bounded-epoch epoch))]
    (if ep
      (let [payload (http-read-auth-v2-signing-payload method path subnet ep n)
            sig-bytes (if (fn? signer)
                        (signer (crypto/canonical-signing-bytes payload))
                        (crypto/sign-canonical signer payload))]
        (format-http-read-auth-v2-headers pubkey-hex ep n sig-bytes))
      (let [ts (long (or timestamp-ms 0))
            payload (http-read-auth-signing-payload method path subnet ts n)
            sig-bytes (if (fn? signer)
                        (signer (crypto/canonical-signing-bytes payload))
                        (crypto/sign-canonical signer payload))]
        (format-http-read-auth-headers pubkey-hex ts n sig-bytes)))))

(defn verify-http-read-auth
  "Fail-closed verifier for signed HTTP `/artifact/v1/*` read headers (`X-Bitecho-Read-Sig`).
   - Wave 10B v2 path (whenever `epoch-str` is present and non-blank): validates strictly
     against `bitecho-http-read-auth-v2` and `|server-epoch - epoch| <= max-skew-epochs`
     (ZERO wall-clock dependency!). NEVER falls back to v1 when `epoch-str` is present,
     failing closed with `:server-epoch-unsynced` (`:retryable? true`) if `server-epoch <= 0`.
   - N-1 legacy v1 path (only when `epoch-str` is absent): validates `X-Bitecho-Read-Ts`
     and emits counted Rule 5 `:legacy-wallclock-read-auth` diagnostic on success."
  [{:keys [pubkey sig-hex ts-str epoch-str nonce method path subnet now-ms server-epoch max-skew-ms max-skew-epochs]}]
  (let [pk (relay/normalize-pubkey-hex pubkey)
        sig (when (string? sig-hex) (str/lower-case (str/trim sig-hex)))
        n (when (and (some? nonce) (not (str/blank? (str nonce)))) (str/trim (str nonce)))
        has-epoch? (and (some? epoch-str) (not (str/blank? (str epoch-str))))
        fail (fn fail-fn
               ([err] (fail-fn err nil))
               ([err extra]
                (merge {:ok? false
                        :error err
                        :diagnose (merge {:effect :diagnose
                                          :type :diagnose
                                          :reason :http-read-auth-failed
                                          :error err
                                          :path (str (or path ""))
                                          :subnet (str (or subnet ""))}
                                         extra)}
                       extra)))]
    (cond
      (nil? pk)
      (fail :missing-read-pubkey)

      (or (nil? sig) (str/blank? sig))
      (fail :missing-read-signature)

      (or (nil? n) (> (count n) 128))
      (fail :invalid-read-nonce)

      has-epoch?
      (let [parsed-ep (parse-positive-epoch-str epoch-str)
            srv-ep (positive-bounded-epoch server-epoch)
            ep-skew-cap (max 0 (long (or max-skew-epochs http-read-auth-max-skew-epochs)))]
        (cond
          (nil? parsed-ep)
          (fail :invalid-read-epoch)

          (nil? srv-ep)
          (fail :server-epoch-unsynced {:retryable? true})

          (> (Math/abs (- (long srv-ep) (long parsed-ep))) ep-skew-cap)
          (fail :read-epoch-skew-exceeded)

          :else
          (let [payload (http-read-auth-v2-signing-payload method path subnet parsed-ep n)
                valid? (try
                         (let [sig-bytes (basalt/hex->bytes sig)]
                           (true? (crypto/verify-canonical pk payload sig-bytes)))
                         (catch #?(:clj Exception :cljs :default) _ false))]
            (if valid?
              {:ok? true
               :auth-version :v2
               :legacy-wallclock? false
               :reader pk
               :epoch parsed-ep
               :nonce n}
              (fail :invalid-read-signature)))))

      :else
      (let [skew-cap (long (or max-skew-ms http-read-auth-max-skew-ms))
            parsed-ts (when (and (some? ts-str) (not (str/blank? (str ts-str))))
                        (try
                          #?(:clj (Long/parseLong (str/trim (str ts-str)))
                             :cljs (let [s (str/trim (str ts-str))]
                                     (when (re-matches #"^-?\d+$" s)
                                       (js/parseInt s 10))))
                          (catch #?(:clj Exception :cljs :default) _ nil)))]
        (cond
          (nil? parsed-ts)
          (fail :invalid-read-timestamp)

          (> (Math/abs (- (long now-ms) (long parsed-ts))) skew-cap)
          (fail :read-timestamp-skew-exceeded)

          :else
          (let [payload (http-read-auth-signing-payload method path subnet parsed-ts n)
                valid? (try
                         (let [sig-bytes (basalt/hex->bytes sig)]
                           (true? (crypto/verify-canonical pk payload sig-bytes)))
                         (catch #?(:clj Exception :cljs :default) _ false))]
            (if valid?
              {:ok? true
               :auth-version :v1
               :legacy-wallclock? true
               :reader pk
               :ts-ms parsed-ts
               :nonce n
               :diagnose {:effect :diagnose
                          :type :diagnose
                          :reason :legacy-wallclock-read-auth
                          :path (str (or path ""))
                          :subnet (str (or subnet ""))}}
              (fail :invalid-read-signature))))))))

(defn check-and-record-http-read-nonce
  "Pure Sans-IO epoch/time-bounded replay nonce gate for HTTP `/artifact/v1/*` read auth.
   Retains every recorded `[reader nonce]` across the full accepted skew window (`epoch >=
   server-epoch - max-skew-epochs` for v2, `ts-ms >= now-ms - max-skew-ms` for v1), prunes
   expired entries only when at/above `max-nonces`, and NEVER evicts unexpired nonces:
   - Duplicate fresh nonce -> `{:ok? false :error :http-read-nonce-replayed :nonces ... :diagnose ...}`
   - Full table of unexpired nonces -> `{:ok? false :error :http-read-nonce-rate-limited :nonces ... :diagnose ...}`
   - Fresh accepted nonce -> `{:ok? true :nonces updated-table}`."
  [nonces-map {:keys [reader nonce auth-version epoch ts-ms server-epoch now-ms max-skew-epochs max-skew-ms max-nonces]}]
  (let [table (or nonces-map {})
        cap (max 1 (long (or max-nonces default-http-read-max-nonces)))
        v2? (= :v2 auth-version)
        ep-skew (max 0 (long (or max-skew-epochs http-read-auth-max-skew-epochs)))
        ms-skew (max 0 (long (or max-skew-ms http-read-auth-max-skew-ms)))
        ep-cutoff (when (integer? server-epoch) (- (long server-epoch) ep-skew))
        ms-cutoff (when (integer? now-ms) (- (long now-ms) ms-skew))
        fresh-entry? (fn [entry]
                       (if (= :v2 (:ver entry))
                         (or (nil? ep-cutoff) (>= (long (:val entry)) ep-cutoff))
                         (or (nil? ms-cutoff) (>= (long (:val entry)) ms-cutoff))))
        k [reader nonce]
        existing (get table k)]
    (if (and (some? existing) (fresh-entry? existing))
      {:ok? false
       :error :http-read-nonce-replayed
       :nonces table
       :diagnose {:effect :diagnose
                  :type :diagnose
                  :reason :http-read-nonce-replayed
                  :reader reader}}
      (let [base (if (and (nil? existing) (>= (count table) cap))
                   (persistent!
                    (reduce-kv (fn [acc nk nv]
                                 (if (fresh-entry? nv)
                                   (assoc! acc nk nv)
                                   acc))
                               (transient {})
                               table))
                   table)]
        (if (and (nil? (get base k)) (>= (count base) cap))
          {:ok? false
           :error :http-read-nonce-rate-limited
           :nonces base
           :diagnose {:effect :diagnose
                      :type :diagnose
                      :reason :http-read-nonce-rate-limited
                      :cap cap}}
          {:ok? true
           :nonces (assoc base k (if v2?
                                   {:ver :v2 :val (max (long (or epoch 0))
                                                       (long (or server-epoch 0)))}
                                   {:ver :v1 :val (max (long (or ts-ms 0))
                                                       (long (or now-ms 0)))}))})))))

(defn- extract-json-str-field
  [s field-name]
  (when (and (string? s) (not (str/blank? s)))
    (let [pat (re-pattern (str "\"" field-name "\"\\s*:\\s*\"([^\"]+)\""))]
      (second (re-find pat s)))))

(defn should-fallback-http-auth-v1?
  "Wave 10B-r2 pure N-1 rolling-upgrade fallback predicate for Wave 10+ HTTP clients talking to
   Wave 9 N-1 relays that do not understand `X-Bitecho-{Read,Blob}-Epoch` yet.
   Returns `true` ONLY for exact Wave 9 N-1 HTTP 403 rejection signatures:
   - `:kind :read`: HTTP 403 with `error == \"invalid-read-timestamp\"`, OR bare Wave 9
     `error == \"subnet-read-denied\"` with NO `auth_v2: true`, NO `reason`, and NO `auth_error`
     (Wave 10B-r2+ relays always emit uniform anti-oracle `auth_v2: true` on `403 subnet-read-denied`,
     preventing both membership oracles and v2->v1 downgrade).
   - `:kind :blob`: HTTP 403 with `error == \"invalid-blob-timestamp\"`.
   Returns strictly `false` (fail-closed, ZERO downgrade) on all non-403 statuses (including 503
   `server-epoch-unsynced`) and all Wave 10+ epoch/skew/signature/nonce/ACL errors."
  [{:keys [kind status error reason auth-error auth-v2? body-str]}]
  (let [st (when (number? status) (long status))
        err-s (some-> (or (when (keyword? error) (name error))
                          (when (string? error) error)
                          (extract-json-str-field body-str "error"))
                      str/trim str/lower-case)
        reason-s (some-> (or (when (keyword? reason) (name reason))
                             (when (string? reason) reason)
                             (extract-json-str-field body-str "reason"))
                         str/trim str/lower-case)
        auth-err-s (some-> (or (when (keyword? auth-error) (name auth-error))
                               (when (string? auth-error) auth-error)
                               (extract-json-str-field body-str "auth_error"))
                           str/trim str/lower-case)
        body-auth-v2? (boolean (and (string? body-str)
                                    (re-find #"\"auth_v2\"\s*:\s*true" body-str)))
        w10-server? (boolean (or (true? auth-v2?)
                                 body-auth-v2?
                                 (and (string? reason-s) (not (str/blank? reason-s)))
                                 (and (string? auth-err-s) (not (str/blank? auth-err-s)))))]
    (and (= 403 st)
         (case kind
           :read (or (= "invalid-read-timestamp" err-s)
                     (and (= "subnet-read-denied" err-s)
                          (not w10-server?)))
           :blob (= "invalid-blob-timestamp" err-s)
           false))))

(defn bump-diagnostic-counter
  "Pure helper to increment a counted Rule 5 diagnostic key inside `(:diagnostics state)`."
  [state diag-key]
  (if (map? state)
    (let [diags (if (map? (:diagnostics state)) (:diagnostics state) {})]
      (assoc state :diagnostics (update diags diag-key (fnil inc 0))))
    state))

(defn self-storage-path-owner?
  "Pure predicate returning true iff `artifact-path` is a traversal-free `storage/<owner-pk>/...`
   path whose `<owner-pk>` matches `reader-pubkey` under canonical 64-char raw Ed25519 key
   comparison (supporting both 64-char raw and 88-char SPKI hex formats)."
  [artifact-path reader-pubkey]
  (boolean
   (when-let [reader-raw (relay/canonical-raw32-pubkey-hex reader-pubkey)]
     (when-let [clean (sanitize-web-subpath artifact-path)]
       (when (str/starts-with? clean "storage/")
         (let [rest-path (subs clean (count "storage/"))
               slash-idx (str/index-of rest-path "/")
               owner-seg (if slash-idx (subs rest-path 0 slash-idx) rest-path)
               owner-raw (relay/canonical-raw32-pubkey-hex owner-seg)]
           (and (some? owner-raw) (= owner-raw reader-raw))))))))

(defn evaluate-artifact-read-acl
  "Pure Sans-IO BIP A Wave 2 (U5) read-ACL evaluator for `/artifact/v1/{list,pointer,blob}`.
   - Public web artifact paths (`web/app/*`, `config/*`, `web/SKILL.md`, `dist/*`, `docs/*`,
     `incidents/*`, `devnet/*`, `anchor/*` on `bitecho.org/infra`) and CIDs in `public-blob-cids`
     are admitted without authentication.
   - Public subnets (`:read-policy :public` and not `config/private-by-default-subnet?`) are admitted.
   - Private subnets (`bitecho.org/dev`, `bitecho.org/team`, `bitecho.org/ops`, `bitecho.org/observability`,
     `chat/*`, or any subnet with `:read-policy :allowlist`/`:dac`) require verified `read-auth-ok?`
     AND `relay/check-subnet-read-admission` admission; otherwise returns uniform `403`
     `:subnet-read-denied` BEFORE pointer/blob lookup (zero existence oracle).
   - When `:enforce-read-acl?` is explicitly `false`, logs shadow `:diagnose` and admits (for Wave 2a
     compat/rollback only; defaults to `true` fail-closed)."
  [{:keys [subnet-id artifact-path cid subnet-policies reader-pubkey read-auth-ok? read-auth-error
           public-blob-cids dac current-epoch revoked-dac-ids enforce-read-acl?]}]
  (let [norm-cid (normalize-cid cid)
        pub-cids (when (seq public-blob-cids)
                   (into #{} (keep normalize-cid) public-blob-cids))
        enforce? (if (nil? enforce-read-acl?) true (boolean enforce-read-acl?))]
    (cond
      (public-web-artifact-path? subnet-id artifact-path)
      {:admitted? true :policy :public-web}

      (and norm-cid pub-cids (contains? pub-cids norm-cid))
      {:admitted? true :policy :public-blob-cid}

      :else
      (let [relay-st {:subnet-policies (or subnet-policies {})
                      :current-epoch (long (or current-epoch 0))
                      :revoked-dac-ids (or revoked-dac-ids #{})}
            ;; Probe public-vs-private first (with nil reader): if :public, no auth needed.
            pub-probe (relay/check-subnet-read-admission relay-st subnet-id nil nil current-epoch)]
        (if (:admitted? pub-probe)
          {:admitted? true :policy (:policy pub-probe)}
          (let [self-owner? (and (true? read-auth-ok?)
                                 (self-storage-path-owner? artifact-path reader-pubkey))
                adm (when (and (not self-owner?) (true? read-auth-ok?))
                      (relay/check-subnet-read-admission relay-st subnet-id reader-pubkey dac current-epoch))]
            (cond
              self-owner?
              {:admitted? true :policy :self-path-owner :reader reader-pubkey}

              (:admitted? adm)
              {:admitted? true :policy (:policy adm) :reader reader-pubkey}

              :else
              (let [diag {:effect :diagnose
                          :type :diagnose
                          :reason :subnet-read-denied
                          :subnet (str (or subnet-id ""))
                          :path (str (or artifact-path ""))
                          :cid norm-cid
                          :reader reader-pubkey
                          :auth-error read-auth-error}]
                (if enforce?
                  (if (= :server-epoch-unsynced read-auth-error)
                    {:admitted? false
                     :status 503
                     :retryable? true
                     :error :server-epoch-unsynced
                     :auth-error :server-epoch-unsynced
                     :diagnose (assoc diag :reason :server-epoch-unsynced)}
                    {:admitted? false
                     :status 403
                     :error :subnet-read-denied
                     :auth-error read-auth-error
                     :diagnose diag})
                  {:admitted? true
                   :shadow-denied? true
                   :policy :shadow-compat
                   :diagnose (assoc diag :shadow? true)})))))))))

(defn evaluate-blob-read-acl
  "Pure Sans-IO BIP A Wave 2 (U5 / H1 fix) read-ACL evaluator for `GET/HEAD /artifact/v1/blob/<cid>`.
   Closes BOTH global CAS bypasses:
   1. Query-param `?subnet=` spoofing: never trusts caller-supplied `?subnet=` to downgrade a CID
      pointed to by a private subnet; inspects actual `matching-ptrs` (`[{:subnet s :path p} ...]`).
   2. Unpointed blobs: when `matching-ptrs` is empty and `cid` is NOT in `public-blob-cids`,
      fails closed against `default-subnet` (never short-circuits to `:public-web`)."
  [{:keys [cid matching-ptrs requested-subnet default-subnet subnet-policies
           reader-pubkey read-auth-ok? read-auth-error public-blob-cids
           dac current-epoch revoked-dac-ids enforce-read-acl?]}]
  (let [norm-cid (normalize-cid cid)
        pub-cids (when (seq public-blob-cids)
                   (into #{} (keep normalize-cid) public-blob-cids))
        enforce? (if (nil? enforce-read-acl?) true (boolean enforce-read-acl?))
        ptrs (vec (or matching-ptrs []))
        public-ptr? (boolean (some #(public-web-artifact-path? (:subnet %) (:path %)) ptrs))
        relay-st {:subnet-policies (or subnet-policies {})
                  :current-epoch (long (or current-epoch 0))
                  :revoked-dac-ids (or revoked-dac-ids #{})}
        public-subnet-ptr? (boolean
                            (some (fn [{:keys [subnet]}]
                                    (and (string? subnet)
                                         (not (str/blank? subnet))
                                         (:admitted? (relay/check-subnet-read-admission
                                                      relay-st subnet nil nil current-epoch))))
                                  ptrs))
        norm-req-sub (when (and (string? requested-subnet) (not (str/blank? requested-subnet)))
                       (str/lower-case (str/trim requested-subnet)))
        candidate-subnets (if (seq ptrs)
                            (let [ptr-subs (into #{}
                                                 (keep (fn [{:keys [subnet]}]
                                                         (when (and (string? subnet) (not (str/blank? subnet)))
                                                           (str/lower-case (str/trim subnet)))))
                                                 ptrs)]
                              (if norm-req-sub
                                (if (contains? ptr-subs norm-req-sub)
                                  #{norm-req-sub}
                                  #{})
                                ptr-subs))
                            (let [dsub (or (when (and (string? default-subnet) (not (str/blank? default-subnet)))
                                             (str/lower-case (str/trim default-subnet)))
                                           "bitecho.org/infra")]
                              #{dsub}))]
    (cond
      (and norm-cid pub-cids (contains? pub-cids norm-cid))
      {:admitted? true :policy :public-blob-cid}

      public-ptr?
      {:admitted? true :policy :public-web}

      public-subnet-ptr?
      {:admitted? true :policy :public}

      :else
      (let [self-owner-ptr? (boolean
                             (and (true? read-auth-ok?)
                                  (some (fn [{:keys [subnet path]}]
                                          (let [s (when (and (string? subnet) (not (str/blank? subnet)))
                                                    (str/lower-case (str/trim subnet)))]
                                            (and s
                                                 (contains? candidate-subnets s)
                                                 (self-storage-path-owner? path reader-pubkey))))
                                        ptrs)))
            admitted-sub (when (and (not self-owner-ptr?) (true? read-auth-ok?))
                           (some (fn [sub]
                                   (when (:admitted? (relay/check-subnet-read-admission
                                                      relay-st sub reader-pubkey dac current-epoch))
                                     sub))
                                 candidate-subnets))]
        (cond
          self-owner-ptr?
          {:admitted? true :policy :self-path-owner :reader reader-pubkey}

          admitted-sub
          {:admitted? true :policy :allowlist :subnet admitted-sub :reader reader-pubkey}

          :else
          (let [diag {:effect :diagnose
                      :type :diagnose
                      :reason :subnet-read-denied
                      :cid norm-cid
                      :requested-subnet norm-req-sub
                      :candidate-subnets (vec (sort candidate-subnets))
                      :unpointed? (empty? ptrs)
                      :reader reader-pubkey
                      :auth-error read-auth-error}]
            (if enforce?
              (if (= :server-epoch-unsynced read-auth-error)
                {:admitted? false
                 :status 503
                 :retryable? true
                 :error :server-epoch-unsynced
                 :auth-error :server-epoch-unsynced
                 :diagnose (assoc diag :reason :server-epoch-unsynced)}
                {:admitted? false
                 :status 403
                 :error :subnet-read-denied
                 :auth-error read-auth-error
                 :diagnose diag})
              {:admitted? true
               :shadow-denied? true
               :policy :shadow-compat
               :diagnose (assoc diag :shadow? true)})))))))

(defn compute-retry-after-delay-ms
  "Pure Retry-After delay calculator for HTTP 429/503 chunk upload backoff.
   Honors numeric `Retry-After` seconds header clamped to `[250, 30000]`,
   or falls back to bounded exponential backoff `min(30000, 250 * (attempt + 1))`."
  [retry-after-header attempt]
  (let [parsed-sec (when (and (some? retry-after-header)
                              (not (str/blank? (str retry-after-header))))
                     (let [s (str/trim (str retry-after-header))]
                       (when (re-matches #"^\d+$" s)
                         #?(:clj (try (Long/parseLong s) (catch Exception _ nil))
                            :cljs (let [n (js/parseInt s 10)]
                                    (when-not (js/isNaN n) n))))))
        raw-ms (if (some? parsed-sec)
                 (* 1000 (long parsed-sec))
                 (* 250 (inc (max 0 (long (or attempt 0))))))]
    (long (max 250 (min 30000 raw-ms)))))

(defn plan-idle-agent-reap
  "BIP-027 S6.4: Purely plans reaping of BOTH idle anonymous (`>= anon-idle-ms`, default 10s)
   AND stale authenticated (`>= auth-idle-ms`, default 300s) `agent-conns` without touching
   active or already-down/failed connections.
   Returns `{:reap-keys [...] :effects [{:effect :diagnose :reason :agent-conn-idle-reaped ...} ...]}`."
  ([agent-conns now-ms]
   (plan-idle-agent-reap agent-conns now-ms nil))
  ([agent-conns now-ms opts]
   (let [now (long (or now-ms 0))
         anon-max (max 1 (long (or (:anon-idle-ms opts) default-anon-agent-idle-ms)))
         auth-max (max 1 (long (or (:auth-idle-ms opts) default-auth-agent-idle-ms)))
         entries (for [[k c] (or agent-conns {})
                       :when (and (map? c)
                                  (not= :down (:phase c))
                                  (not= :failed (:phase c))
                                  (not (or (and (keyword? k) (str/starts-with? (name k) "colocated-bridge-"))
                                           (and (string? k) (str/starts-with? k "colocated-bridge-")))))
                       :let [anon? (or (and (vector? k) (= :anon (first k)))
                                       (and (string? k) (str/starts-with? k "anon-")))
                             ts (max (long (or (:last-rx-at c) 0))
                                     (long (or (:last-tx-at c) 0))
                                     (long (or (:connected-at c) 0))
                                     (long (or (:created-at c) 0)))
                             idle-ms (if (pos? ts) (max 0 (- now ts)) 0)
                             limit (if anon? anon-max auth-max)]
                       :when (and (pos? ts) (>= idle-ms limit))]
                   {:key k
                    :authenticated? (not anon?)
                    :idle-ms idle-ms})]
     {:reap-keys (mapv :key entries)
      :effects (mapv (fn [{:keys [key authenticated? idle-ms]}]
                       {:effect :diagnose
                        :reason :agent-conn-idle-reaped
                        :conn-key key
                        :authenticated? authenticated?
                        :idle-ms idle-ms})
                     entries)})))

(defn put-bounded-peer-ice-pwd
  "BIP-027 S6.4: Purely inserts `ufrag -> pwd` and `[:owner ufrag] -> sender` into a bounded
   FIFO map (capped at `max-entries`, default 512) while preserving direct `(get m ufrag)` and
   `(get m [:owner ufrag])` lookup shape. Evicts oldest entries when capacity is exceeded.
   Returns `[new-map effects]`."
  ([m ufrag pwd sender]
   (put-bounded-peer-ice-pwd m ufrag pwd sender default-max-peer-ice-pwds))
  ([m ufrag pwd sender max-entries]
   (let [cap (max 1 (long (or max-entries default-max-peer-ice-pwds)))
         base (or m {})
         prev-order (vec (remove #(= % ufrag) (or (:order base) [])))
         order1 (conj prev-order ufrag)
         m1 (-> base
                (assoc ufrag pwd)
                (assoc [:owner ufrag] sender))]
     (if (> (count order1) cap)
       (let [overflow (- (count order1) cap)
             evicted (subvec order1 0 overflow)
             kept (subvec order1 overflow)
             m2 (reduce (fn [acc old-u]
                          (dissoc acc old-u [:owner old-u]))
                        m1
                        evicted)
             effs (mapv (fn [old-u]
                          {:effect :diagnose
                           :reason :peer-ice-pwds-evicted
                           :evicted-ufrag old-u
                           :max-entries cap})
                        evicted)]
         [(assoc m2 :order kept) effs])
       [(assoc m1 :order order1) []]))))

(defn build-off-heap-attribution
  "BIP-027 S6.4: Normalizes off-heap attribution metrics into canonical snake_case wire map
   so every off-heap retention class is explicitly named and observable in `/statusz`."
  [raw]
  (let [r (or raw {})
        nn (fn [& ks]
             (max 0 (long (or (some (fn [k]
                                      (let [v (get r k)]
                                        (when (number? v) v)))
                                    ks)
                              0))))]
    {"agent_conns_count" (nn :agent-conns-count "agent_conns_count")
     "peer_ice_pwds_count" (nn :peer-ice-pwds-count "peer_ice_pwds_count")
     "passthrough_active_pairs" (nn :passthrough-active-pairs "passthrough_active_pairs")
     "hot_blob_cache_bytes" (nn :hot-blob-cache-bytes "hot_blob_cache_bytes")
     "relay_queue_bytes" (nn :relay-queue-bytes "relay_queue_bytes")
     "array_buffers_bytes" (nn :array-buffers-bytes "array_buffers_bytes")
     "external_bytes" (nn :external-bytes "external_bytes")}))

(defn resolve-directory-authority
  "Resolves the signing authority `{:auth-priv bytes :auth-pub hex}` for a
   `POST /directory/v1/` submission from runtime map `rt`.
   Prefers `(:peer-identity rt)` (JVM/CLJS parity with `shell/infra.clj`),
   falling back to `(:node-privkey rt)` + `(:default-sender rt)` before
   returning nil."
  [rt]
  (let [peer-id (:peer-identity rt)
        priv (or (:privkey-bytes peer-id) (:node-privkey rt))
        pub (or (:pubkey-hex peer-id) (:default-sender rt))]
    (when (and priv (string? pub) (not (str/blank? pub)))
      {:auth-priv priv
       :auth-pub (str/lower-case (str/trim pub))})))

(defn hydrate-infra-subnet-instance
  "Pure Sans-IO helper shared by `start-infra-node!` across full-node shells.
   Builds the canonical `bitecho.org/infra` policy, initializes the subnet instance
   with bounded hot-blob cache parameters, and hydrates any persisted pointer snapshot
   (pinning targets and merging upgraded policy)."
  [config node-id self-pubkey snap]
  (let [cluster-nodes (get-in config [:cluster :nodes] {})
        all-nodes (if (seq cluster-nodes) (set (keys cluster-nodes)) #{node-id})
        trust-anchors (into #{self-pubkey} (keep :pubkey (vals cluster-nodes)))
        default-pol (default-infra-policy {:trust-anchors trust-anchors
                                           :cold-pubkey (:cold-pubkey config)
                                           :publish-policy (:publish-policy config)
                                           :threshold (max 1 (min 2 (count trust-anchors)))})
        http-cfg (get config :http {})
        init-res (subnet/init-subnet-instance
                  default-pol
                  {:node-id node-id
                   :all-nodes all-nodes
                   :max-hot-bytes (or (:max-hot-bytes http-cfg) (* 16 1024 1024))
                   :hot-evict-low-water-ratio (or (:hot-evict-low-water-ratio http-cfg) 0.85)
                   :scan-resistant-admission? (if (contains? http-cfg :scan-resistant-admission?)
                                                (boolean (:scan-resistant-admission? http-cfg))
                                                true)
                   :max-hot-blob-bytes (or (:max-hot-blob-bytes http-cfg)
                                           data/default-infra-max-hot-blob-bytes)
                   :max-pinned-app-bytes (or (:max-pinned-app-bytes http-cfg)
                                             data/default-pinned-app-max-bytes)})
        sid (or (:subnet/id default-pol) "bitecho.org/infra")
        persisted-pol-ptr (when (and snap (= sid (:subnet-id snap)))
                            (get-in snap [:pointers [sid "subnet/policy"]]))
        persisted-floor (long (or (when (and snap (= sid (:subnet-id snap)))
                                    (:policy-seq-floor snap))
                                  0))
        policy-boot (wave-c/evaluate-policy-boot
                     {:infra-enabled? (boolean (:strict-policy-boot? config))
                      :persisted-policy persisted-pol-ptr
                      :persisted-floor persisted-floor
                      :seed-genesis-policy (:seed-genesis-policy config)})
        op-params-res (wave-c/validate-operational-params
                       (or (when (and snap (= sid (:subnet-id snap))) (:operational-params snap))
                           (:operational-params config)
                           wave-c/default-devnet-operational-params))
        inst0 (let [base-inst (if (and snap (= (:subnet-id (:instance init-res)) (:subnet-id snap)))
                                (reduce (fn [acc [k ptr]]
                                          (-> acc
                                              (assoc-in [:data :pointers k] ptr)
                                              (update-in [:data :blobs] #(if (:pointer/target ptr)
                                                                           (data/pin-blob % (:pointer/target ptr))
                                                                           %))))
                                        (cond-> (:instance init-res)
                                          (:policy snap)
                                          (assoc :policy
                                                 (let [auth-by-pat (into {}
                                                                         (keep (fn [r]
                                                                                 (when (set? (get-in r [:principal :signers]))
                                                                                   [(:pattern r) (get-in r [:principal :signers])])))
                                                                         (:subnet/path-acl default-pol))
                                                       purged (bip041/purge-stale-snapshot-signers (:policy snap) auth-by-pat)]
                                                   (merge-upgraded-policy default-pol (:policy purged)))))
                                        (:pointers snap))
                                (:instance init-res))
                    inst1 (cond-> (assoc base-inst
                                         :policy-seq-floor (long (or (:policy-seq-floor policy-boot) persisted-floor 0)))
                            (:ok? op-params-res) (assoc :operational-params (:params op-params-res)))]
                (assoc inst1
                       :effective-sci-escrow-ttl-epochs (wave-c/resolve-operational-param inst1 :sci-escrow-ttl-epochs)
                       :effective-settled-escrow-ids-cap (wave-c/resolve-operational-param inst1 :settled-escrow-ids-cap)))]
    {:all-nodes all-nodes
     :trust-anchors trust-anchors
     :default-policy default-pol
     :policy-boot policy-boot
     :operational-params op-params-res
     :instance inst0}))

(defn build-infra-state-root-specs
  "Pure builder for the 7 canonical full-node `state-root` resource registry specs,
   parameterized by bounds (`default-bounds`) and platform destroy callbacks (`destroy-fns`)."
  [{:keys [max-waiters max-agent-conns max-chunk-handlers max-smtp-line-bytes]}
   {:keys [http-waiters http-passthrough mesh-agent-conns mesh-peer-ice-pwds
           mesh-chunk-handlers smtp-line-buffer persistence-writers]}]
  [{:registry/name :shell/http-waiters
    :registry/bound {:max-entries max-waiters :max-bytes nil :eviction :reject-503}
    :registry/reaper {:timeout-ms 30000 :on-close true}
    :registry/destroy! http-waiters}
   {:registry/name :shell/http-passthrough
    :registry/bound {:max-entries 256 :max-bytes nil :eviction :drain-oldest}
    :registry/reaper {:drain-timeout-ms 5000}
    :registry/destroy! http-passthrough}
   {:registry/name :shell/mesh-agent-conns
    :registry/bound {:max-entries max-agent-conns :max-bytes nil :eviction :oldest-idle}
    :registry/reaper {:interval-ms 10000 :anon-idle-ms 10000 :auth-idle-ms 300000}
    :registry/destroy! mesh-agent-conns}
   {:registry/name :shell/mesh-peer-ice-pwds
    :registry/bound {:max-entries 512 :max-bytes nil :eviction :fifo}
    :registry/reaper {:on-insert-evict true}
    :registry/destroy! mesh-peer-ice-pwds}
   {:registry/name :shell/mesh-chunk-handlers
    :registry/bound {:max-entries max-chunk-handlers :max-bytes nil :eviction :timeout}
    :registry/reaper {:timeout-ms 15000}
    :registry/destroy! mesh-chunk-handlers}
   {:registry/name :shell/smtp-line-buffer
    :registry/bound {:max-entries nil :max-bytes max-smtp-line-bytes :eviction :destroy-socket}
    :registry/reaper {:socket-timeout-ms 30000}
    :registry/destroy! smtp-line-buffer}
   {:registry/name :shell/persistence-writers
    :registry/bound {:max-entries 16 :max-bytes nil :eviction :coalesce}
    :registry/reaper {:on-flush-complete true}
    :registry/destroy! persistence-writers}])

;; =============================================================================
;; Authority-Signed Bootstrap Descriptor Verification (BIP-059-S5 §5.7 Acyclic Edge)
;; =============================================================================

(defn normalize-nodes-for-bootstrap
  "Deterministically sorts and canonicalizes a collection or map of validator node descriptors."
  [nodes]
  (let [node-seq (cond
                   (map? nodes) (map (fn [[k v]] (assoc v :node-id (name k))) nodes)
                   (sequential? nodes) nodes
                   :else [])
        canon (mapv (fn [n]
                      (cond-> {:node-id (str (or (:node-id n) (:id n) "node"))
                               :ip (str (:ip n "127.0.0.1"))
                               :port (long (or (:port n) 9000))
                               :agent-port (long (or (:agent-port n) 9001))
                               :pubkey (str (or (:pubkey n) ""))
                               :fingerprint (str (or (:fingerprint n) ""))
                               :ice-ufrag (str (or (:ice-ufrag n) ""))
                               :ice-pwd (str (or (:ice-pwd n) ""))}
                        (:agent-tcp-port n) (assoc :agent-tcp-port (long (:agent-tcp-port n)))
                        (:ingress-host n) (assoc :ingress-host (str (:ingress-host n)))
                        (:ingress-port n) (assoc :ingress-port (long (:ingress-port n)))))
                    node-seq)]
    (vec (sort-by (fn [n] (str (:node-id n) "|" (:pubkey n))) canon))))

(defn canonical-bootstrap-payload
  "Constructs the canonical tuple for Ed25519 / ML-DSA-65 signing and verification of a bootstrap descriptor."
  [descriptor]
  ["bitecho-bootstrap-descriptor-v1"
   (str (:domain descriptor))
   (normalize-nodes-for-bootstrap (:nodes descriptor))
   (str (:authority-pubkey descriptor))
   (long (or (:issued-epoch descriptor) 0))
   (long (or (:expires-epoch descriptor) 0))])

(defn- bootstrap-valid-long?
  [x]
  (and (integer? x)
       #?(:clj (<= Long/MIN_VALUE x Long/MAX_VALUE)
          :cljs (and (>= x -9007199254740991) (<= x 9007199254740991)))))

(defn- normalize-bootstrap-authority
  "Normalizes classical hex authority pubkeys to lowercase, and strictly validates
   v1 `echp1...` Principal IDs (failing closed on uppercase or bad checksum)."
  [s]
  (when (string? s)
    (let [tr (str/trim s)]
      (when-not (str/blank? tr)
        (if (str/starts-with? (str/lower-case tr) "echp1")
          (let [r (principal/normalize-id tr {:allow-v0? false})]
            (when (:ok? r) (:principal-id r)))
          (str/lower-case tr))))))

(defn sign-bootstrap-descriptor
  "Signs a bootstrap descriptor map using either:
   - a classical Ed25519 private key (bytes/hex), returning `:signature`, OR
   - a PQC signer-ctx map (`{:signer-alg :mldsa65|:multisig-mldsa65 ...}`),
     returning `:principal-proof` (`:context :pointer`)."
  [authority-signer descriptor]
  (if (map? authority-signer)
    (let [canon-bytes (crypto/canonical-signing-bytes (canonical-bootstrap-payload descriptor))
          proof (if (= :multisig-mldsa65 (:signer-alg authority-signer))
                  (let [ms-desc (or (:multisig-descriptor authority-signer) (:descriptor authority-signer))
                        ms-id-res (principal/derive-principal-id :multisig-mldsa65 ms-desc)
                        member-proofs (mapv (fn [s]
                                              (let [r (principal/sign-principal-proof
                                                       {:signer-alg :mldsa65
                                                        :signer-pk (:signer-pk s)
                                                        :signer-sk (:signer-sk s)
                                                        :context :pointer}
                                                       canon-bytes
                                                       (pqc/default-mldsa65-provider))]
                                                (when-not (:ok? r)
                                                  (throw (ex-info (str "Failed to sign multisig bootstrap member proof: " (:error r))
                                                                  {:error (:error r)})))
                                                (:proof r)))
                                            (:signers authority-signer))]
                    (when-not (:ok? ms-id-res)
                      (throw (ex-info (str "Failed to derive multisig bootstrap principal ID: " (:error ms-id-res))
                                      {:error (:error ms-id-res)})))
                    {:principal-id (:principal-id ms-id-res)
                     :signer-alg :multisig-mldsa65
                     :multisig-descriptor ms-desc
                     :member-proofs member-proofs
                     :context :pointer})
                  (let [proof-res (principal/sign-principal-proof
                                   (assoc authority-signer :context :pointer)
                                   canon-bytes
                                   (pqc/default-mldsa65-provider))]
                    (when-not (:ok? proof-res)
                      (throw (ex-info (str "Failed to sign bootstrap descriptor principal-proof: " (:error proof-res))
                                      {:error (:error proof-res)})))
                    (:proof proof-res)))]
      (assoc descriptor :principal-proof proof))
    (let [payload (canonical-bootstrap-payload descriptor)
          sig (crypto/sign-canonical authority-signer payload)
          sig-hex (if (string? sig) sig (basalt/bytes->hex sig))]
      (assoc descriptor :signature sig-hex))))

(defn verify-bootstrap-descriptor
  "Cryptographically verifies an authority-signed bootstrap descriptor against
   `expected-authority-pubkey` (single authority string or non-empty collection of
   trusted authorities — Ed25519 SPKI/raw hex or `echp1...` Principal ID) and `current-epoch`.
   Supports optional 4th `opts` `{:require-pqc-identity? <bool>}`.
   Fails closed on classical Ed25519 when `:require-pqc-identity?` is true or authority is `echp1...`."
  ([expected-authority-pubkey descriptor current-epoch]
   (verify-bootstrap-descriptor expected-authority-pubkey descriptor current-epoch nil))
  ([expected-authority-pubkey descriptor current-epoch opts]
   (let [[expected-auths desc epoch]
         (if (and (map? expected-authority-pubkey)
                  (or (string? descriptor) (set? descriptor) (sequential? descriptor)))
           [descriptor expected-authority-pubkey current-epoch]
           [expected-authority-pubkey descriptor current-epoch])]
     (try
       (let [raw-auth-seq (cond
                            (string? expected-auths) [expected-auths]
                            (or (set? expected-auths) (sequential? expected-auths)) (seq expected-auths)
                            :else nil)
             valid-expected? (when raw-auth-seq
                               (every? #(some? (normalize-bootstrap-authority %)) raw-auth-seq))
             trusted-auths (when (and raw-auth-seq valid-expected?)
                             (into #{} (keep normalize-bootstrap-authority) raw-auth-seq))]
         (cond
           (or (nil? raw-auth-seq) (not valid-expected?) (empty? trusted-auths))
           {:ok? false :valid? false :error :missing-expected-authority-pubkey}

           (not (map? desc))
           {:ok? false :valid? false :error "invalid-descriptor-map"}

           :else
           (let [raw-auth-pub (:authority-pubkey desc)
                 auth-pub (when (some? raw-auth-pub)
                            (normalize-bootstrap-authority (str raw-auth-pub)))
                 sig (:signature desc)
                 pproof (or (:principal-proof desc) (get desc "principal_proof"))
                 single-trusted (when (= 1 (count trusted-auths)) (first trusted-auths))
                 eff-auth (or auth-pub single-trusted)]
             (cond
               (and (not (map? pproof)) (str/blank? (str sig)))
               {:ok? false :valid? false :error "missing-signature"}

               (and (some? raw-auth-pub) (nil? auth-pub))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (and (some? auth-pub) (not (contains? trusted-auths auth-pub)))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (some? (:principal-proof-error desc))
               {:ok? false :valid? false :error "invalid-principal-proof"}

               (and (nil? auth-pub) (nil? single-trusted))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (and (some? epoch) (not (bootstrap-valid-long? epoch)))
               {:ok? false :valid? false :error "verification-failed: invalid-current-epoch"}

               (and (some? (:expires-epoch desc)) (not (bootstrap-valid-long? (:expires-epoch desc))))
               {:ok? false :valid? false :error "verification-failed: invalid-expires-epoch"}

               (and (some? (:issued-epoch desc)) (not (bootstrap-valid-long? (:issued-epoch desc))))
               {:ok? false :valid? false :error "verification-failed: invalid-issued-epoch"}

               (and (some? epoch) (integer? (:expires-epoch desc))
                    (> (long epoch) (long (:expires-epoch desc))))
               {:ok? false :valid? false :error "descriptor-expired"}

               (and (some? epoch) (integer? (:issued-epoch desc))
                    (< (long epoch) (long (:issued-epoch desc))))
               {:ok? false :valid? false :error "descriptor-not-yet-valid"}

               :else
               (let [req-pqc? (boolean (:require-pqc-identity? opts))
                     pqc-auth? (boolean (and (string? eff-auth) (str/starts-with? eff-auth "echp1")))
                     allow-v0? (and (not req-pqc?) (not pqc-auth?))
                     payload (canonical-bootstrap-payload desc)
                     valid? (cond
                              (map? pproof)
                              (let [canon-bytes (crypto/canonical-signing-bytes payload)
                                    ver (principal/verify-principal-proof
                                         eff-auth canon-bytes pproof
                                         (pqc/default-mldsa65-provider)
                                         {:context :pointer :allow-v0? allow-v0?})]
                                (and (true? (:ok? ver))
                                     (or allow-v0?
                                         (principal/pqc-signer-alg? (:signer-alg ver)))))

                              (and allow-v0? (string? sig) (not (str/blank? sig)))
                              (crypto/verify-canonical eff-auth payload sig)

                              :else false)]
                 (if valid?
                   {:ok? true :valid? true :descriptor desc}
                   {:ok? false :valid? false :error "invalid-authority-signature"}))))))
       (catch #?(:clj Exception :cljs :default) e
         {:ok? false :valid? false :error (str "verification-failed: " #?(:clj (.getMessage e) :cljs (.-message e)))})))))

;; =============================================================================
;; Wave 17A: Finalized Stage Admission Epoch & Live Envelope v2 Policy Resolver
;; =============================================================================

(defn resolve-full-node-stage-admission-epoch
  "Pure Wave 17A helper (`CHORE-STAGE-CONFIG-POINTER-L1-ADMISSION-EPOCH`, Axiom 2980 16A L1):
   binds HTTP `POST /config/v1/stage` pre-admission validation strictly to the consensus finalized
   epoch (`max` of `:last-executed-finalized-epoch`, `[:streamlet :finalized-epoch]`, `:epoch`, `0`)."
  [state]
  (let [s (if (map? state) state {})
        safe-ep (fn [v] (if (and (integer? v) (not (neg? v))) (long v) 0))
        eff-ep (max (safe-ep (:last-executed-finalized-epoch s))
                    (safe-ep (get-in s [:streamlet :finalized-epoch]))
                    (safe-ep (:epoch s)))]
    {:bft? true
     :block-epoch eff-ep}))

(defn resolve-full-node-effective-env2-policy
  "Pure Wave 17A helper uniting full-node static CLI/boot config (`rt-or-cli`), live consensus state
   `(:config state)` (`:domains :envelope-v2` / flattened config-pointer overrides), and explicit
   CLI precedence via `flags/resolve-effective-envelope-v2-policy`.
   Fails closed (`:ok? false`, all holds OFF) on any invalid config-pointer override."
  [rt-or-cli live-state boot-cfg]
  (let [rt (if (map? rt-or-cli) rt-or-cli {})
        cfg (if (map? boot-cfg) boot-cfg {})
        live-cfg (if (map? (:config live-state)) (:config live-state) {})
        env2-keys [:envelope-v2-read? :envelope-v2-emit?
                   :envelope-v2-pin-enforce? :envelope-v2-pin-persist?
                   :envelope-v2-unpin-epoch]
        cli-flags (reduce (fn [m k]
                            (cond
                              (contains? rt k) (assoc m k (get rt k))
                              (contains? cfg k) (assoc m k (get cfg k))
                              :else m))
                          {}
                          env2-keys)
        explicit-keys (set (or (:explicit-cli-keys rt)
                               (:explicit-cli-keys cfg)
                               #{}))
        live-domain-ovr (let [d (get-in live-cfg [:domains :envelope-v2])]
                          (cond
                            (map? d) d
                            (some #(contains? live-cfg %) env2-keys) (select-keys live-cfg env2-keys)
                            :else nil))
        resolved (flags/resolve-effective-envelope-v2-policy
                  cli-flags
                  {:explicit-cli-keys explicit-keys
                   :config-pointer-override live-domain-ovr})]
    (if (:ok? resolved)
      resolved
      (assoc resolved
             :envelope-v2-read? true
             :envelope-v2-emit? false
             :envelope-v2-pin-enforce? false
             :envelope-v2-pin-persist? false))))
