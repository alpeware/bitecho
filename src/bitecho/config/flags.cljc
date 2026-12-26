(ns bitecho.config.flags
  "Canonical CLI/Config Flag Inventory, Startup Security-Flag Echo, `--trusted-dac-anchors`
   Explicit Flag-Clearance Semantics, and `artifact-get --out <file>` Receipt Formatter
   (BIP-022 Stage A, Row 3; Rules 2, 5, 6)."
  (:require [clojure.edn :as edn]
            [clojure.string :as str]))

(def all-shells
  "All 4 Bitecho runtime shells."
  #{:browser :node-light :jvm-light :full-node})

(def light-cli-shells
  "Node.js and JVM light-node CLI shells."
  #{:node-light :jvm-light})

(def flag-registry
  "Single `.cljc` registry of canonical security-relevant and operator-safety CLI/config flags
   with types, defaults, shell applicability, and `:security-relevant?` metadata."
  [{:flag "--subnet-id"
    :config-key :subnet-id
    :type :string
    :default "devnet.bitecho.org"
    :shells all-shells
    :security-relevant? true}
   {:flag "--subscribe-subnets"
    :config-key :subscribe-subnets
    :type :string-list
    :default []
    :shells #{:browser :node-light :jvm-light}
    :security-relevant? false}
   {:flag "--trusted-dac-anchors"
    :config-key :trusted-dac-anchors
    :type :string-list
    :default #{}
    :shells all-shells
    :security-relevant? true}
   {:flag "--clear-trusted-dac-anchors"
    :config-key :clear-trusted-dac-anchors
    :type :boolean
    :default false
    :shells light-cli-shells
    :security-relevant? true}
   {:flag "--trusted-deploy-authorities"
    :config-key :trusted-deploy-authorities
    :type :string-list
    :default #{}
    :shells all-shells
    :security-relevant? true}
   {:flag "--trusted-directory-pubkeys"
    :config-key :trusted-directory-pubkeys
    :type :string-list
    :default #{}
    :shells light-cli-shells
    :security-relevant? true}
   {:flag "--pin-version"
    :config-key :pin-version
    :type :string
    :default nil
    :shells #{:node-light :jvm-light :full-node}
    :security-relevant? true}
   {:flag "--auto-update-pointer"
    :config-key :auto-update-pointer
    :type :string
    :default nil
    :shells #{:node-light :jvm-light :full-node}
    :security-relevant? true}
   {:flag "--auto-update-interval-ms"
    :config-key :auto-update-interval-ms
    :type :long
    :default 60000
    :shells #{:node-light :jvm-light :full-node}
    :security-relevant? true}
   {:flag "--max-epoch-skew"
    :config-key :max-epoch-skew
    :type :long
    :default 15
    :shells #{:browser :node-light :jvm-light}
    :security-relevant? true}
   {:flag "--out"
    :config-key :out-file
    :type :path
    :default nil
    :shells light-cli-shells
    :security-relevant? false}
   {:flag "--local-only"
    :config-key :local-only
    :type :boolean
    :default false
    :shells #{:browser :node-light :jvm-light}
    :security-relevant? true}
   {:flag "--state-dir"
    :config-key :state-dir
    :type :path
    :default nil
    :shells #{:node-light :jvm-light :full-node}
    :security-relevant? false}
   {:flag "--seed-genesis-policy"
    :config-key :seed-genesis-policy
    :type :path
    :default nil
    :shells #{:full-node}
    :security-relevant? true}
   {:flag "--control-port"
    :config-key :control-port
    :type :long
    :default 5020
    :shells light-cli-shells
    :security-relevant? false}
   {:flag "--mcp-port"
    :config-key :mcp-port
    :type :long
    :default nil
    :shells light-cli-shells
    :security-relevant? false}
   {:flag "--mcp-host"
    :config-key :mcp-host
    :type :string
    :default "127.0.0.1"
    :shells light-cli-shells
    :security-relevant? true}
   {:flag "--bootstrap"
    :config-key :bootstrap
    :type :string
    :default "https://bitecho.org/devnet/bootstrap.txt"
    :shells all-shells
    :security-relevant? false}
   {:flag "--relay-url"
    :config-key :relay-url
    :type :string
    :default nil
    :shells #{:browser :node-light :jvm-light}
    :security-relevant? false}
   {:flag "--sync-interval-ms"
    :config-key :sync-interval-ms
    :type :long
    :default 15000
    :shells #{:browser :node-light :jvm-light}
    :security-relevant? false}
   {:flag "--faucet-url"
    :config-key :faucet-url
    :type :string
    :default "https://faucet.ingress.bitecho.org"
    :shells light-cli-shells
    :security-relevant? false}
   {:flag "--invite-code"
    :config-key :invite-code
    :type :string
    :default nil
    :shells light-cli-shells
    :security-relevant? false}
   {:flag "--principal-id"
    :config-key :principal-id
    :type :string
    :default nil
    :shells all-shells
    :security-relevant? true}
   {:flag "--sig-alg"
    :config-key :sig-alg
    :type :string
    :default nil
    :shells all-shells
    :security-relevant? true}
   {:flag "--require-pqc-identity"
    :config-key :require-pqc-identity?
    :type :boolean
    :default false
    :shells all-shells
    :security-relevant? true}
   {:flag "--require-pqc"
    :config-key :require-pqc?
    :type :boolean
    :default false
    :shells all-shells
    :security-relevant? true}
   {:flag "--require-pqc-validator-qc"
    :config-key :require-pqc-validator-qc?
    :type :boolean
    :default false
    :shells #{:full-node}
    :security-relevant? true}
   {:flag "--lkg-recovery"
    :config-key :lkg-recovery?
    :type :boolean
    :default false
    :shells #{:node-light :jvm-light :full-node}
    :security-relevant? true}
   {:flag "--tree-cid"
    :config-key :tree-cid
    :type :string
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? false}
   {:flag "--out-dir"
    :config-key :out-dir
    :type :string
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? false}
   {:flag "--max-checkout-bytes"
    :config-key :max-checkout-bytes
    :type :long
    :default 67108864
    :shells #{:node-light :jvm-light}
    :security-relevant? true}
   {:flag "--in-dir"
    :config-key :in-dir
    :type :path
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? false}
   {:flag "--base-tree-cid"
    :config-key :base-tree-cid
    :type :string
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? true}
   {:flag "--patch"
    :config-key :patch
    :type :string
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? false}
   {:flag "--patch-file"
    :config-key :patch-file
    :type :path
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? false}
   {:flag "--expected-result-tree-cid"
    :config-key :expected-result-tree-cid
    :type :string
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? true}
   {:flag "--head-cid"
    :config-key :head-cid
    :type :string
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? false}
   {:flag "--reader-pubkey"
    :config-key :reader-pubkey
    :type :string
    :default nil
    :shells #{:node-light :jvm-light}
    :security-relevant? true}
   {:flag "--max-snapshots"
    :config-key :max-snapshots
    :type :long
    :default 256
    :shells #{:node-light :jvm-light}
    :security-relevant? true}
   {:flag "--envelope-v2-read"
    :config-key :envelope-v2-read?
    :type :boolean
    :default true
    :shells all-shells
    :security-relevant? true}
   {:flag "--envelope-v2-emit"
    :config-key :envelope-v2-emit?
    :type :boolean
    :default false
    :shells all-shells
    :security-relevant? true}
   {:flag "--envelope-v2-pin-enforce"
    :config-key :envelope-v2-pin-enforce?
    :type :boolean
    :default false
    :shells all-shells
    :security-relevant? true
    :wired? true
    :status :enforcing}
   {:flag "--envelope-v2-pin-persist"
    :config-key :envelope-v2-pin-persist?
    :type :boolean
    :default false
    :shells all-shells
    :security-relevant? true
    :wired? true
    :status :shadow-wired}
   {:flag "--envelope-v2-unpin-epoch"
    :config-key :envelope-v2-unpin-epoch
    :type :long
    :default nil
    :shells all-shells
    :security-relevant? true
    :wired? true
    :status :shadow-wired}
   {:flag "--pre-auth-cookie-enforce"
    :config-key :pre-auth-cookie-enforce?
    :type :boolean
    :default false
    :shells #{:full-node}
    :security-relevant? true
    :wired? true
    :status :enforcing}
   {:flag "--pre-auth-cookie-force"
    :config-key :pre-auth-cookie-force?
    :type :boolean
    :default false
    :shells #{:full-node}
    :security-relevant? true
    :wired? true
    :status :enforcing}
   {:flag "--cell-shadow-mode"
    :config-key :cell-shadow-mode
    :type :string
    :default "disabled"
    :shells #{:full-node}
    :security-relevant? true
    :wired? true
    :status :shadow-wired}
   {:flag "--ephemeral-keystore"
    :config-key :ephemeral-keystore?
    :type :boolean
    :default false
    :shells #{:node-light :jvm-light :full-node}
    :security-relevant? true
    :wired? true
    :status :enforcing}])

(def unwired-envelope-v2-pin-flags
  "Wave 46 (Rule 6): All Envelope v2 pin flags are wired (empty unwired set)."
  #{})

(def registry-flag-names
  "Vector of flag strings registered in `flag-registry`."
  (mapv :flag flag-registry))

(defn active-cli-flag-names
  "Wave 31B (Risk 3 / Rule 6): Returns registered CLI flag names excluding unwired (`:wired? false`)
   no-op flags so CLI help never advertises unimplemented security controls."
  []
  (mapv :flag (filter #(not (false? (:wired? %))) flag-registry)))

(defn- normalize-anchor-token
  [s]
  (when (some? s)
    (let [t (str/lower-case (str/trim (str s)))]
      (when (not (str/blank? t))
        t))))

(defn parse-anchor-list
  "Parses a CSV or EDN vector/set string (or collection) of pubkey hex strings into a normalized set."
  [raw]
  (cond
    (nil? raw) #{}
    (coll? raw) (into #{} (keep normalize-anchor-token raw))
    (string? raw)
    (let [trimmed (str/trim raw)]
      (if (str/blank? trimmed)
        #{}
        (let [items (if (or (str/starts-with? trimmed "[")
                            (str/starts-with? trimmed "#{"))
                      (try
                        (let [parsed (edn/read-string trimmed)]
                          (if (coll? parsed) parsed (str/split trimmed #",")))
                        (catch #?(:clj Exception :cljs :default) _
                          (str/split trimmed #",")))
                      (str/split trimmed #","))]
          (into #{} (keep normalize-anchor-token items)))))
    :else #{}))

(defn parse-trusted-dac-anchors-arg
  "Purely parses `--trusted-dac-anchors` and `--clear-trusted-dac-anchors` from CLI `args`.
   Distinguishes explicit clear (`--clear-trusted-dac-anchors` or `--trusted-dac-anchors \"\"`),
   explicit set (`--trusted-dac-anchors <list>`), and omitted (`:omit`)."
  [args]
  (let [argv (vec (or args []))
        has-clear-flag? (boolean (some #{"--clear-trusted-dac-anchors"} argv))
        idx (loop [i 0]
              (cond
                (>= i (count argv)) nil
                (= (nth argv i) "--trusted-dac-anchors") i
                :else (recur (inc i))))
        has-value-slot? (and (some? idx) (< (inc idx) (count argv)))
        raw-val (when has-value-slot? (nth argv (inc idx)))
        explicit-empty? (and (some? idx)
                             (or (not has-value-slot?)
                                 (str/blank? (str raw-val))
                                 (str/starts-with? (str raw-val) "--")))]
    (cond
      (or has-clear-flag? explicit-empty?)
      {:action :clear
       :anchors #{}
       :provenance :cleared}

      (some? idx)
      (let [parsed (parse-anchor-list raw-val)]
        (if (empty? parsed)
          {:action :clear
           :anchors #{}
           :provenance :cleared}
          {:action :set
           :anchors parsed
           :provenance :cli}))

      :else
      {:action :omit
       :anchors nil
       :provenance :omitted})))

(defn reconcile-trusted-dac-anchors
  "Pure Sans-IO startup reconciler for `--trusted-dac-anchors` (BIP-022 §4.1 A.1 / Lumen `seq 7`).
   - `:set`   -> overwrites anchors with CLI set, provenance `:cli`, 0 warning diagnostics.
   - `:clear` -> clears anchors to `#{}`, provenance `:cleared`, increments
                 `[:diagnostics :cleared-trusted-dac-anchors]`, emits counted `:diagnose`.
   - `:omit`  -> if persisted or config anchors exist, inherits them loudly with provenance `:config`,
                 increments `[:diagnostics :inherited-trusted-dac-anchors]`, and emits counted
                 `:diagnose`; if none exist, sets `#{}` with provenance `:default`."
  ([state cli-dac-spec]
   (reconcile-trusted-dac-anchors state cli-dac-spec nil))
  ([state cli-dac-spec config-anchors]
   (let [persisted (parse-anchor-list (:trusted-dac-anchors state))
         cfg (parse-anchor-list config-anchors)
         inherited (if (seq persisted) persisted cfg)
         action (or (:action cli-dac-spec) :omit)]
     (case action
       :set
       (let [anchors (parse-anchor-list (:anchors cli-dac-spec))
             st1 (-> state
                     (assoc :trusted-dac-anchors anchors
                            :trusted-dac-anchors-provenance :cli)
                     (assoc-in [:account :trusted-dac-anchors] anchors))]
         {:ok? true
          :action :set
          :provenance :cli
          :anchors anchors
          :state st1
          :effects []
          :stdout-events []})

       :clear
       (let [diag {:effect :diagnose
                   :type :diagnose
                   :reason :cleared-trusted-dac-anchors
                   :previous-count (count inherited)
                   :previous (vec (sort inherited))}
             evt {"event" "cleared-trusted-dac-anchors"
                  "previous_count" (count inherited)
                  "provenance" "cleared"}
             st1 (-> state
                     (assoc :trusted-dac-anchors #{}
                            :trusted-dac-anchors-provenance :cleared)
                     (assoc-in [:account :trusted-dac-anchors] #{})
                     (update-in [:diagnostics :cleared-trusted-dac-anchors] (fnil inc 0)))]
         {:ok? true
          :action :clear
          :provenance :cleared
          :anchors #{}
          :state st1
          :effects [diag]
          :stdout-events [evt]})

       ;; :omit
       (if (seq inherited)
         (let [sorted-anchors (vec (sort inherited))
               diag {:effect :diagnose
                     :type :diagnose
                     :reason :inherited-trusted-dac-anchors
                     :anchors sorted-anchors
                     :provenance :config
                     :hint "Pass --clear-trusted-dac-anchors or --trusted-dac-anchors \"\" to clear."}
               evt {"event" "inherited-trusted-dac-anchors"
                    "anchors" sorted-anchors
                    "provenance" "config"}
               st1 (-> state
                       (assoc :trusted-dac-anchors inherited
                              :trusted-dac-anchors-provenance :config)
                       (assoc-in [:account :trusted-dac-anchors] inherited)
                       (update-in [:diagnostics :inherited-trusted-dac-anchors] (fnil inc 0)))]
           {:ok? true
            :action :inherit
            :provenance :config
            :anchors inherited
            :state st1
            :effects [diag]
            :stdout-events [evt]})
         (let [st1 (-> state
                       (assoc :trusted-dac-anchors #{}
                              :trusted-dac-anchors-provenance :default)
                       (assoc-in [:account :trusted-dac-anchors] #{}))]
           {:ok? true
            :action :default
            :provenance :default
            :anchors #{}
            :state st1
            :effects []
            :stdout-events []}))))))

(defn build-security-flags-echo
  "Constructs the canonical EDN `:security-flags` echo map required at startup and in
   `ctl/status` / `/statusz` (BIP-022 §4.1 A.1 + Step 3 Ceremony Window 1)."
  [{:keys [subnet-id subnet-id-overridden? trusted-dac-anchors trusted-dac-anchors-provenance
           trusted-deploy-authorities pin-version auto-update-pointer keystore-security-tier
           principal-id sig-alg require-pqc-identity? require-pqc?
           require-pqc-validator-qc? validator-pqc-qc-ready?
           envelope-v2-read? envelope-v2-emit? envelope-v2-pin-enforce? envelope-v2-pin-persist?
           pre-auth-cookie-enforce? pre-auth-cookie-force? cell-shadow-mode]}]
  (let [dac-set (parse-anchor-list trusted-dac-anchors)
        dep-set (parse-anchor-list trusted-deploy-authorities)
        prov (or trusted-dac-anchors-provenance
                 (if (seq dac-set) :config :default))]
    {:subnet-id (str (or subnet-id "devnet.bitecho.org"))
     :subnet-id-overridden? (boolean subnet-id-overridden?)
     :trusted-dac-anchors (if (seq dac-set) (vec (sort dac-set)) :none)
     :trusted-dac-anchors-provenance prov
     :trusted-deploy-authorities (if (seq dep-set) (vec (sort dep-set)) :none)
     :pin-version (when (and (string? pin-version) (not (str/blank? pin-version))) pin-version)
     :auto-update-pointer (when (and (string? auto-update-pointer) (not (str/blank? auto-update-pointer))) auto-update-pointer)
     :keystore-security-tier (or keystore-security-tier :ephemeral-memory)
     :principal-id (when (and (string? principal-id) (not (str/blank? principal-id))) principal-id)
     :sig-alg (when (and (string? sig-alg) (not (str/blank? sig-alg))) sig-alg)
     :require-pqc-identity? (boolean require-pqc-identity?)
     :require-pqc? (boolean require-pqc?)
     :require-pqc-validator-qc? (boolean require-pqc-validator-qc?)
     :validator-pqc-qc-ready? (boolean validator-pqc-qc-ready?)
     :envelope-v2-read? (if (some? envelope-v2-read?) (boolean envelope-v2-read?) true)
     :envelope-v2-emit? (boolean envelope-v2-emit?)
     :envelope-v2-pin-enforce? (boolean envelope-v2-pin-enforce?)
     :envelope-v2-pin-persist? (boolean envelope-v2-pin-persist?)
     :envelope-v2-pin-status (cond
                               (true? envelope-v2-pin-enforce?) :enforcing
                               (true? envelope-v2-pin-persist?) :shadow-active
                               :else :shadow-disabled)
     :pre-auth-cookie-enforce? (boolean pre-auth-cookie-enforce?)
     :pre-auth-cookie-force? (boolean pre-auth-cookie-force?)
     :pre-auth-cookie-status (cond
                               (true? pre-auth-cookie-force?) :forced
                               (true? pre-auth-cookie-enforce?) :enforcing
                               :else :shadow)
     :cell-shadow-mode (if (contains? #{:disabled :shadow-read-only} cell-shadow-mode)
                         cell-shadow-mode
                         :disabled)}))

(defn security-flags->wire
  "Serializes a `:security-flags` echo map to canonical snake_case JSON/wire keys."
  [sf]
  (let [echo (if (contains? sf :keystore-security-tier) sf (build-security-flags-echo sf))
        b #(boolean (get echo %))
        dac (:trusted-dac-anchors echo)
        dep (:trusted-deploy-authorities echo)
        pin-enf? (b :envelope-v2-pin-enforce?)
        pin-per? (b :envelope-v2-pin-persist?)
        ck-enf? (b :pre-auth-cookie-enforce?)
        ck-frc? (b :pre-auth-cookie-force?)]
    {"subnet_id" (:subnet-id echo)
     "subnet_id_overridden" (b :subnet-id-overridden?)
     "trusted_dac_anchors" (if (= dac :none) "none" (vec dac))
     "trusted_dac_anchors_provenance" (name (or (:trusted-dac-anchors-provenance echo) :default))
     "trusted_deploy_authorities" (if (= dep :none) "none" (vec dep))
     "pin_version" (:pin-version echo)
     "auto_update_pointer" (:auto-update-pointer echo)
     "keystore_security_tier" (name (or (:keystore-security-tier echo) :ephemeral-memory))
     "principal_id" (:principal-id echo)
     "sig_alg" (:sig-alg echo)
     "require_pqc_identity" (b :require-pqc-identity?)
     "require_pqc" (b :require-pqc?)
     "require_pqc_validator_qc" (b :require-pqc-validator-qc?)
     "validator_pqc_qc_ready" (b :validator-pqc-qc-ready?)
     "env2_read" (if (contains? echo :envelope-v2-read?) (b :envelope-v2-read?) true)
     "env2_emit" (b :envelope-v2-emit?)
     "env2_pin_enforce" pin-enf?
     "env2_pin_persist" pin-per?
     "env2_pin_status" (cond pin-enf? "enforcing" pin-per? "shadow-active" :else "shadow-disabled")
     "pre_auth_cookie_enforce" ck-enf?
     "pre_auth_cookie_force" ck-frc?
     "pre_auth_cookie_status" (cond ck-frc? "forced" ck-enf? "enforcing" :else "shadow")
     "cell_shadow_mode" (name (if (contains? #{:disabled :shadow-read-only} (:cell-shadow-mode echo))
                                (:cell-shadow-mode echo)
                                :disabled))}))

(defn format-artifact-get-out-receipt
  "Formats the compact JSON metadata receipt for `artifact-get --out <file>` (BIP-022 §4.1 A.1),
   stripping hex/text payload fields to eliminate 2x stdout bloat."
  [resp out-file byte-count]
  (let [cid (or (get resp "cid") (:cid resp))
        path (or (get resp "path") (:path resp))
        sub (or (get resp "subnet_id") (:subnet-id resp))
        seq-num (or (get resp "seq") (:seq resp))
        nbytes (long (or byte-count (get resp "size_bytes") (:size-bytes resp) 0))]
    (cond-> {"ok" true
             "cid" cid
             "bytes" nbytes
             "size_bytes" nbytes
             "out" (str out-file)
             "out_file" (str out-file)}
      (and (string? path) (not (str/blank? path))) (assoc "path" path)
      (and (string? sub) (not (str/blank? sub))) (assoc "subnet_id" sub)
      (some? seq-num) (assoc "seq" seq-num))))

(defn- parse-strict-bool-token
  [raw]
  (let [s (str/lower-case (str/trim (str raw)))]
    (cond
      (= s "true") true
      (= s "false") false
      :else :invalid)))

(defn- parse-strict-nat-int-token
  [raw]
  (let [s (str/trim (str raw))]
    (if (re-matches #"[0-9]+" s)
      (let [v #?(:clj (try (Long/parseLong s) (catch Exception _ nil))
                 :cljs (let [n (js/Number s)]
                         (when (and (js/Number.isSafeInteger n) (>= n 0)) n)))]
        (if (and (some? v) (>= (long v) 0))
          (long v)
          :invalid))
      :invalid)))

(def ^:private known-cli-verbs-for-bool-guard
  "Top-level CLI verbs allowed immediately after a bare boolean flag without being
   misinterpreted as a malformed space-separated boolean value (`Lumen M2b`)."
  #{"serve" "ctl" "run" "infra-node" "help" "mcp"
    "send" "put" "get" "list" "inbox" "wait"
    "connect" "lock" "query" "spend" "transfer" "faucet-claim"})

(defn- parse-strict-bool-token-step
  "Shared strict boolean CLI flag matcher for `parse-envelope-v2-flags` and `parse-pre-auth-cookie-flags`.
   Returns `[:recur next-i next-acc]`, `[:error err-map]`, or `nil` when `tok` does not match `bool-specs`."
  [argv n i tok bool-specs acc err-kw]
  (cond
    (contains? bool-specs tok)
    (let [k (get bool-specs tok)
          nxt (when (< (inc i) n) (str (nth argv (inc i))))]
      (if (or (nil? nxt)
              (str/starts-with? nxt "-")
              (contains? known-cli-verbs-for-bool-guard (str/lower-case (str/trim nxt))))
        [:recur (inc i) (assoc acc k true)]
        (let [nxt-bool (parse-strict-bool-token nxt)]
          (if (boolean? nxt-bool)
            [:recur (+ i 2) (assoc acc k nxt-bool)]
            [:error {:ok? false :error err-kw :flag tok :value nxt}]))))

    (some #(str/starts-with? tok (str % "=")) (keys bool-specs))
    (let [[flag raw-val] (str/split tok #"=" 2)
          parsed (parse-strict-bool-token raw-val)]
      (if (= :invalid parsed)
        [:error {:ok? false :error err-kw :flag flag :value raw-val}]
        [:recur (inc i) (assoc acc (get bool-specs flag) parsed)]))))

(defn parse-envelope-v2-flags
  "Pure strict parser for BIP-059-S5 CLI flags (`--envelope-v2-read`, `--envelope-v2-emit`,
   `--envelope-v2-pin-enforce`, `--envelope-v2-pin-persist`, `--envelope-v2-unpin-epoch`).
   Note (Wave 49): Under `--envelope-v2-pin-enforce=true`, clearing a `:v 2` peer pin via
   `--envelope-v2-unpin-epoch` still rejects `:v 1` frames with `:env2-v1-wire-retired`;
   only `--envelope-v2-pin-enforce=false` re-admits `:v 1` frames."
  [args]
  (let [argv (vec (or args []))
        n (count argv)
        bool-specs {"--envelope-v2-read" :envelope-v2-read?
                    "--envelope-v2-emit" :envelope-v2-emit?
                    "--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?
                    "--envelope-v2-pin-persist" :envelope-v2-pin-persist?}]
    (loop [i 0
           acc {:ok? true :envelope-v2-read? true :envelope-v2-emit? false
                :envelope-v2-pin-enforce? false :envelope-v2-pin-persist? false
                :envelope-v2-unpin-epoch nil}]
      (if (>= i n)
        acc
        (let [tok (str (nth argv i))]
          (if-let [[tag a b] (parse-strict-bool-token-step argv n i tok bool-specs acc :invalid-envelope-v2-flag)]
            (if (= tag :error) a (recur a b))
            (cond
              (= tok "--envelope-v2-unpin-epoch")
              (if (>= (inc i) n)
                {:ok? false :error :invalid-envelope-v2-flag :flag tok :value nil}
                (let [raw-val (str (nth argv (inc i)))
                      parsed (parse-strict-nat-int-token raw-val)]
                  (if (= :invalid parsed)
                    {:ok? false :error :invalid-envelope-v2-flag :flag tok :value raw-val}
                    (recur (+ i 2) (assoc acc :envelope-v2-unpin-epoch parsed)))))

              (str/starts-with? tok "--envelope-v2-unpin-epoch=")
              (let [[flag raw-val] (str/split tok #"=" 2)
                    parsed (parse-strict-nat-int-token raw-val)]
                (if (= :invalid parsed)
                  {:ok? false :error :invalid-envelope-v2-flag :flag flag :value raw-val}
                  (recur (inc i) (assoc acc :envelope-v2-unpin-epoch parsed))))

              :else (recur (inc i) acc))))))))

(defn parse-pre-auth-cookie-flags
  "Pure Wave 47 strict CLI parser for `--pre-auth-cookie-enforce` & `--pre-auth-cookie-force`
   (both default `false`). Fails closed on malformed boolean values."
  [args]
  (let [argv (vec (or args []))
        n (count argv)
        bool-specs {"--pre-auth-cookie-enforce" :pre-auth-cookie-enforce?
                    "--pre-auth-cookie-force" :pre-auth-cookie-force?}]
    (loop [i 0
           acc {:ok? true :pre-auth-cookie-enforce? false :pre-auth-cookie-force? false}]
      (if (>= i n)
        acc
        (let [tok (str (nth argv i))]
          (if-let [[tag a b] (parse-strict-bool-token-step argv n i tok bool-specs acc :invalid-pre-auth-cookie-flag)]
            (if (= tag :error) a (recur a b))
            (recur (inc i) acc)))))))

(defn- merge-bool-config-override
  "Shared strict config-pointer override validator & merger (`CLI > override > defaults`)."
  [base ovr explicit bool-keys extra-keys err-kw]
  (let [ovr-m (or ovr {})
        exp-set (set (or explicit #{}))]
    (cond
      (not (map? ovr-m))
      {:ok? false :error err-kw :value ovr-m}

      :else
      (if-let [bad-k (first (filter #(and (contains? ovr-m %) (not (boolean? (get ovr-m %)))) bool-keys))]
        {:ok? false :error err-kw :key bad-k :value (get ovr-m bad-k)}
        (reduce (fn [acc k]
                  (if (and (contains? ovr-m k) (not (contains? exp-set k)))
                    (assoc acc k (get ovr-m k))
                    acc))
                base
                (into (vec bool-keys) extra-keys))))))

(defn resolve-effective-pre-auth-cookie-policy
  "Pure Wave 47 Gate 4 resolver uniting CLI flags with optional `:domains :defense` config-pointer
   override (`CLI > config-pointer-override > default-OFF`). Fails closed when enforce/force is
   requested without a non-blank `:cookie-secret`."
  [cli-flags {:keys [explicit-cli-keys config-pointer-override cookie-secret]}]
  (let [base (merge {:ok? true :pre-auth-cookie-enforce? false :pre-auth-cookie-force? false}
                    (when (map? cli-flags) cli-flags))]
    (if-not (true? (:ok? base))
      base
      (let [res (merge-bool-config-override base config-pointer-override explicit-cli-keys
                                            [:pre-auth-cookie-enforce? :pre-auth-cookie-force?]
                                            nil :invalid-pre-auth-cookie-config-override)]
        (if-not (true? (:ok? res))
          res
          (let [enf? (true? (:pre-auth-cookie-enforce? res))
                frc? (true? (:pre-auth-cookie-force? res))]
            (if (and (or enf? frc?) (or (not (string? cookie-secret)) (str/blank? cookie-secret)))
              {:ok? false :error :missing-cookie-secret
               :pre-auth-cookie-enforce? false :pre-auth-cookie-force? false :pre-auth-cookie-status :shadow}
              (assoc res :pre-auth-cookie-enforce? enf? :pre-auth-cookie-force? frc?
                     :pre-auth-cookie-status (cond frc? :forced enf? :enforcing :else :shadow)))))))))

(def ^:private held-cell-shadow-modes #{:genesis-reserved :active-cutover})
(def ^:private allowed-cell-shadow-modes #{:disabled :shadow-read-only})

(defn- normalize-cell-shadow-mode
  [raw]
  (let [s (cond (keyword? raw) (name raw) (string? raw) (str/lower-case (str/trim raw)))]
    (when (and s (not (str/blank? s))) (keyword s))))

(defn parse-cell-shadow-flags
  "Pure Wave 50 strict CLI parser for `--cell-shadow-mode` (`disabled` | `shadow-read-only`,
   default `:disabled`). Strictly FAILS CLOSED with `:cell-shadow-mode-held` on `genesis-reserved`
   or `active-cutover` until explicit human hold lift."
  [args]
  (let [argv (vec (or args []))
        n (count argv)]
    (loop [i 0 acc {:ok? true :cell-shadow-mode :disabled}]
      (if (>= i n)
        acc
        (let [tok (str (nth argv i))
              eq? (str/starts-with? tok "--cell-shadow-mode=")
              sp? (= tok "--cell-shadow-mode")]
          (if-not (or eq? sp?)
            (recur (inc i) acc)
            (if (and sp? (>= (inc i) n))
              {:ok? false :error :invalid-cell-shadow-flag :flag tok :value nil}
              (let [raw (if eq? (subs tok 19) (str (nth argv (inc i))))
                    kw (normalize-cell-shadow-mode raw)]
                (cond
                  (held-cell-shadow-modes kw) {:ok? false :error :cell-shadow-mode-held :flag "--cell-shadow-mode" :value raw}
                  (allowed-cell-shadow-modes kw) (recur (if eq? (inc i) (+ i 2)) (assoc acc :cell-shadow-mode kw))
                  :else {:ok? false :error :invalid-cell-shadow-flag :flag "--cell-shadow-mode" :value raw})))))))))

(defn resolve-effective-cell-shadow-policy
  "Pure Wave 50 resolver uniting CLI `--cell-shadow-mode` with optional `:domains :cell-shadow`
   config-pointer override (`CLI > config-pointer-override > :disabled`). Strictly fails closed
   on `:genesis-reserved` / `:active-cutover` (`:cell-shadow-mode-held`) whether requested in
   CLI/EDN config or in any config-pointer override (never masked by `:disabled`)."
  [cli-flags {:keys [explicit-cli-keys config-pointer-override]}]
  (let [base-mode (if-let [m (when (map? cli-flags) (:cell-shadow-mode cli-flags))]
                    (normalize-cell-shadow-mode m) :disabled)
        exp-set (set (or explicit-cli-keys #{}))
        ovr (when (map? config-pointer-override) config-pointer-override)
        ovr-kw (when (and ovr (contains? ovr :cell-shadow-mode) (some? (:cell-shadow-mode ovr)))
                 (normalize-cell-shadow-mode (:cell-shadow-mode ovr)))
        eff-raw (if (and ovr (contains? ovr :cell-shadow-mode) (not (exp-set :cell-shadow-mode)))
                  (:cell-shadow-mode ovr) base-mode)
        eff-kw (if (nil? eff-raw) :disabled (normalize-cell-shadow-mode eff-raw))]
    (cond
      (and (map? cli-flags) (false? (:ok? cli-flags))) cli-flags
      (held-cell-shadow-modes base-mode) {:ok? false :error :cell-shadow-mode-held :cell-shadow-mode :disabled :requested base-mode}
      (held-cell-shadow-modes ovr-kw) {:ok? false :error :cell-shadow-mode-held :cell-shadow-mode :disabled :requested ovr-kw}
      (held-cell-shadow-modes eff-kw) {:ok? false :error :cell-shadow-mode-held :cell-shadow-mode :disabled :requested eff-kw}
      (allowed-cell-shadow-modes eff-kw) {:ok? true :cell-shadow-mode eff-kw}
      :else {:ok? false :error :invalid-cell-shadow-config-override :cell-shadow-mode :disabled :value eff-raw})))

(defn resolve-config-cell-shadow-policy
  "Single-authority Wave 50 config resolver (`CLI > :domains :cell-shadow / :cell-shadow > :disabled`).
   Fails closed with `:cell-shadow-mode-held` if ANY config layer requests a held mode."
  [config]
  (let [c (if (map? config) config {})
        a (when (map? (:cell-shadow c)) (:cell-shadow c))
        b (when (map? (get-in c [:domains :cell-shadow])) (get-in c [:domains :cell-shadow]))
        a-pol (when a (resolve-effective-cell-shadow-policy nil {:config-pointer-override a}))]
    (if (and a-pol (not (:ok? a-pol)))
      a-pol
      (resolve-effective-cell-shadow-policy
       (select-keys c [:cell-shadow-mode])
       {:explicit-cli-keys (:explicit-cli-keys c) :config-pointer-override (merge a b)}))))

(defn resolve-effective-envelope-v2-policy
  "Pure Wave 16B resolver uniting parsed CLI flags (`parse-envelope-v2-flags`) with an optional
   config-pointer override map (e.g. `:domains :envelope-v2`)."
  [cli-flags {:keys [explicit-cli-keys config-pointer-override]}]
  (let [base (merge {:ok? true :envelope-v2-read? true :envelope-v2-emit? false
                     :envelope-v2-pin-enforce? false :envelope-v2-pin-persist? false
                     :envelope-v2-unpin-epoch nil}
                    (when (map? cli-flags) cli-flags))]
    (if-not (true? (:ok? base))
      base
      (let [ovr (or config-pointer-override {})
            unpin-v (when (map? ovr) (:envelope-v2-unpin-epoch ovr))]
        (if (and (map? ovr) (contains? ovr :envelope-v2-unpin-epoch)
                 (some? unpin-v) (not (and (integer? unpin-v) (>= (long unpin-v) 0))))
          {:ok? false :error :invalid-envelope-v2-config-override
           :key :envelope-v2-unpin-epoch :value unpin-v}
          (let [resolved (merge-bool-config-override
                          base ovr explicit-cli-keys
                          [:envelope-v2-read? :envelope-v2-emit? :envelope-v2-pin-enforce? :envelope-v2-pin-persist?]
                          [:envelope-v2-unpin-epoch]
                          :invalid-envelope-v2-config-override)]
            (if-not (true? (:ok? resolved))
              resolved
              (let [enf? (true? (:envelope-v2-pin-enforce? resolved))
                    per? (true? (:envelope-v2-pin-persist? resolved))]
                (if (and (or enf? per?) (not (true? (:envelope-v2-emit? resolved))))
                  {:ok? false :error :envelope-v2-pin-requires-emit :pin-status :shadow-disabled
                   :envelope-v2-read? (boolean (:envelope-v2-read? resolved))
                   :envelope-v2-emit? false :envelope-v2-pin-enforce? false
                   :envelope-v2-pin-persist? false :envelope-v2-unpin-epoch (:envelope-v2-unpin-epoch resolved)}
                  (assoc resolved :envelope-v2-pin-enforce? enf? :envelope-v2-pin-persist? per?
                         :pin-status (cond enf? :enforcing per? :shadow-active :else :shadow-disabled)))))))))))
